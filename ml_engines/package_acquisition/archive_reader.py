"""
In-memory archive readers. Nothing is ever extracted to disk, and no
archive content is executed.

SafeArchiveReader reads .tgz / .tar.gz / .tar.bz2 / .tar.xz (Phase 9:
xz, for release tarballs such as XZ Utils; same limits). SafeZipReader reads
.whl / .zip. Both produce an ArchiveSnapshot and enforce:

- a limit on decompressed bytes (MAX_EXTRACTED_BYTES) and on the
  decompression ratio (MAX_RATIO, checked once more than
  RATIO_FLOOR_BYTES are out, so tiny archives with tar padding pass)
- a member-count limit (MAX_ARCHIVE_FILES)
- regular files only: symlinks, hardlinks, devices and FIFOs are
  recorded as anomalies and skipped
- member names: absolute paths, drive letters, backslashes, ".."
  segments and NUL bytes are recorded as anomalies and skipped
- a single top-level directory is detected (never assumed) and
  stripped

Tar decompression is done here, incrementally, instead of
tarfile.open(mode="r:gz"): tarfile's built-in gzip layer cannot stop
part-way through a decompression bomb, while this bounded stream
raises as soon as a limit is crossed. tarfile then reads the
decompressed bytes in stream mode ("r|"), one member at a time;
extract() / extractall() are never called.

Exceptions never carry file contents.
"""

import bz2
import hashlib
import io
import json
import lzma
import posixpath
import re
import stat
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field

from ml_engines.package_acquisition.documents import scrub_emails


MAX_RATIO = 100

RATIO_FLOOR_BYTES = 1024 * 1024

MAX_TEXT_BYTES = 2 * 1024 * 1024

MAX_MANIFEST_BYTES = 1024 * 1024

SNIFF_BYTES = 8192

READ_CHUNK = 64 * 1024

DRIVE_LETTER = re.compile(r"^[A-Za-z]:")

BINARY_MAGIC = (
    b"\x7fELF",                 # ELF
    b"MZ",                      # PE / DOS
    b"\xfe\xed\xfa\xce",        # Mach-O 32
    b"\xfe\xed\xfa\xcf",        # Mach-O 64
    b"\xce\xfa\xed\xfe",        # Mach-O 32 (little-endian)
    b"\xcf\xfa\xed\xfe",        # Mach-O 64 (little-endian)
    b"\xca\xfe\xba\xbe",        # Mach-O fat / Java class
    b"\x00asm",                 # WebAssembly
)

EXTENSION_KINDS = {
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
    ".ts": "ts", ".tsx": "ts", ".mts": "ts", ".cts": "ts",
    ".json": "json",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell",
    ".bat": "shell", ".cmd": "shell",
    ".py": "py", ".pyi": "pyi", ".pth": "pth", ".toml": "toml",
    ".cfg": "cfg", ".pyc": "pyc", ".pyo": "pyc",
    ".so": "binary", ".pyd": "binary", ".dll": "binary", ".dylib": "binary",
    ".node": "binary", ".exe": "binary", ".wasm": "binary", ".a": "binary",
    ".o": "binary", ".lib": "binary",
}

TEXTLESS_KINDS = ("binary", "pyc")


class ArchiveError(Exception):
    """
    Base class; messages describe the problem, never the content.
    """


class ArchiveLimitExceeded(ArchiveError):
    pass


class ArchiveFormatError(ArchiveError):
    pass


@dataclass(frozen=True)
class ArchiveLimits:

    max_extracted_bytes: int = 100 * 1024 * 1024
    max_files: int = 5000
    max_ratio: int = MAX_RATIO
    ratio_floor_bytes: int = RATIO_FLOOR_BYTES
    max_text_bytes: int = MAX_TEXT_BYTES


@dataclass
class FileEntry:

    size: int
    sha256: str
    kind: str

    def to_dict(self) -> dict:
        return {"size": self.size, "sha256": self.sha256, "kind": self.kind}


@dataclass
class ArchiveAnomaly:
    """
    Something unusual about the archive. path is the member name as a
    printable, truncated string (a name, never content).
    """

    kind: str
    path: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict:
        return {"kind": self.kind, "path": self.path, "detail": self.detail}


@dataclass
class ArchiveSnapshot:
    """
    The analyzable view of one archive. Paths are relative to the
    stripped root directory.
    """

    archive_format: str
    root: str | None
    files: dict = field(default_factory=dict)
    text_contents: dict = field(default_factory=dict, repr=False)
    anomalies: list = field(default_factory=list)
    total_size: int = 0
    file_count: int = 0
    package_json: dict | None = None

    def to_dict(self, include_text: bool = False) -> dict:

        data = {
            "archive_format": self.archive_format,
            "root": self.root,
            "files": {path: entry.to_dict() for path, entry in self.files.items()},
            "anomalies": [anomaly.to_dict() for anomaly in self.anomalies],
            "total_size": self.total_size,
            "file_count": self.file_count,
            "package_json": self.package_json,
        }

        if include_text:
            data["text_contents"] = dict(self.text_contents)

        return data


# ============================================================
# HELPERS
# ============================================================

def printable_name(name: str, limit: int = 200) -> str:
    """
    A member name safe to show: control characters escaped, truncated.
    """

    escaped = name.encode("unicode_escape", errors="backslashreplace").decode("ascii")

    return escaped if len(escaped) <= limit else escaped[: limit - 1] + "…"


def unsafe_name_reason(name: str) -> str | None:
    """
    Why a member name is unsafe, or None if it is a normal relative
    path.
    """

    if not name:
        return "empty name"

    if "\x00" in name:
        return "NUL byte in name"

    if "\\" in name:
        return "backslash in name"

    if name.startswith("/"):
        return "absolute path"

    if DRIVE_LETTER.match(name):
        return "drive letter"

    if ".." in name.split("/"):
        return "parent directory segment"

    normalized = posixpath.normpath(name)

    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        return "escapes the archive root"

    return None


def classify(path: str, head: bytes) -> str:
    """
    File kind from the extension AND the first bytes (NUL bytes or an
    executable magic number make any file "binary").
    """

    if b"\x00" in head or head.startswith(BINARY_MAGIC):
        return "binary"

    lower = path.lower()
    basename = posixpath.basename(lower)

    if lower.endswith(".d.ts"):
        return "ts"

    for extension, kind in EXTENSION_KINDS.items():
        if basename.endswith(extension):
            return kind

    if head.startswith(b"#!") and any(shell in head[:80] for shell in (b"sh", b"bash", b"zsh")):
        return "shell"

    if head.startswith(b"#!") and b"python" in head[:80]:
        return "py"

    if head.startswith(b"#!") and b"node" in head[:80]:
        return "js"

    return "other"


class SnapshotBuilder:
    """
    Collects members (by full archive path) and finishes the snapshot:
    root detection and stripping, package.json parsing.
    """

    def __init__(self, archive_format: str, limits: ArchiveLimits):

        self.archive_format = archive_format
        self.limits = limits
        self.files = {}
        self.text = {}
        self.anomalies = []
        self.members = 0
        self.total_size = 0

    def anomaly(self, kind: str, name: str | None = None, detail: str | None = None):

        self.anomalies.append(
            ArchiveAnomaly(kind, printable_name(name) if name is not None else None, detail)
        )

    def count_member(self):

        self.members += 1

        if self.members > self.limits.max_files:
            raise ArchiveLimitExceeded(
                f"archive has more than {self.limits.max_files} members"
            )

    def check_name(self, name: str) -> str | None:
        """
        Normalized path, or None (anomaly recorded) if unsafe.
        """

        reason = unsafe_name_reason(name)

        if reason is not None:
            self.anomaly("unsafe_path", name, reason)
            return None

        normalized = posixpath.normpath(name)

        return None if normalized in (".", "") else normalized

    def add_file(self, path: str, chunks):
        """
        Hash and classify one regular file read from chunks.
        """

        digest = hashlib.sha256()
        head = b""
        kept = []
        size = 0

        for chunk in chunks:

            size += len(chunk)
            digest.update(chunk)

            if len(head) < SNIFF_BYTES:
                head += chunk[: SNIFF_BYTES - len(head)]

            if kept is not None:
                if size <= self.limits.max_text_bytes:
                    kept.append(chunk)
                else:
                    kept = None

        self.total_size += size

        if path in self.files:
            self.anomaly("duplicate_member", path, "a later member replaced an earlier one")

        kind = classify(path, head)
        self.files[path] = FileEntry(size, digest.hexdigest(), kind)
        self.text.pop(path, None)

        if kind not in TEXTLESS_KINDS and kept is not None and size <= self.limits.max_text_bytes:

            raw = b"".join(kept)

            try:
                self.text[path] = raw.decode("utf-8")
            except UnicodeDecodeError:
                self.text[path] = raw.decode("utf-8", errors="replace")
                self.anomaly("non_utf8_text", path, "decoded with replacement characters")

    def finish(self, strip_root: bool, manifest: str | None, expected_root: str | None = None) -> ArchiveSnapshot:

        root = None
        files, text = self.files, self.text
        roots = {path.split("/", 1)[0] for path in files}

        single_root = (
            len(roots) == 1
            and all("/" in path for path in files)
        )

        if strip_root and files:

            if single_root:
                root = roots.pop()
                cut = len(root) + 1
                files = {path[cut:]: entry for path, entry in files.items()}
                text = {path[cut:]: value for path, value in text.items()}

                if expected_root is not None and not root_matches(root, expected_root):
                    self.anomaly("unexpected_root_name", root, f"expected a folder like {expected_root}")
            else:
                self.anomaly("no_single_root", None, "files are not inside one top-level folder")

        snapshot = ArchiveSnapshot(
            archive_format=self.archive_format,
            root=root,
            files=files,
            text_contents=text,
            anomalies=self.anomalies,
            total_size=self.total_size,
            file_count=len(files),
        )

        if manifest is not None:
            snapshot.package_json = parse_manifest(snapshot, manifest)

        return snapshot


def root_matches(root: str, expected: str) -> bool:
    """
    "<name>-<version>" sdist roots vary in case and separators.
    """

    def canonical(value):
        return re.sub(r"[-_.]+", "-", value).lower()

    return canonical(root).startswith(canonical(expected))


def parse_manifest(snapshot: ArchiveSnapshot, manifest: str) -> dict | None:
    """
    Parsed package.json (size-limited, email-free) or None plus an
    anomaly.
    """

    entry = snapshot.files.get(manifest)

    if entry is None:
        snapshot.anomalies.append(ArchiveAnomaly("manifest_missing", manifest))
        return None

    if entry.size > MAX_MANIFEST_BYTES or manifest not in snapshot.text_contents:
        snapshot.anomalies.append(ArchiveAnomaly("manifest_too_large", manifest))
        return None

    try:
        data = json.loads(snapshot.text_contents[manifest])
    except (json.JSONDecodeError, RecursionError):
        snapshot.anomalies.append(ArchiveAnomaly("malformed_manifest", manifest, "not valid JSON"))
        return None

    if not isinstance(data, dict):
        snapshot.anomalies.append(ArchiveAnomaly("malformed_manifest", manifest, "root is not an object"))
        return None

    return scrub_emails(data)


# ============================================================
# BOUNDED DECOMPRESSION
# ============================================================

class BoundedStream(io.RawIOBase):
    """
    Read-only file object over a decompressing generator that stops
    with ArchiveLimitExceeded when the output gets too large.
    """

    def __init__(self, chunks, compressed_size: int, limits: ArchiveLimits):

        self._chunks = chunks
        self._buffer = b""
        self._compressed = max(compressed_size, 1)
        self._limits = limits
        self.produced = 0

    def readable(self):
        return True

    def _check(self):

        if self.produced > self._limits.max_extracted_bytes:
            raise ArchiveLimitExceeded(
                f"archive expands past {self._limits.max_extracted_bytes} bytes"
            )

        if (
            self.produced > self._limits.ratio_floor_bytes
            and self.produced > self._limits.max_ratio * self._compressed
        ):
            raise ArchiveLimitExceeded(
                f"archive decompression ratio exceeds {self._limits.max_ratio}x"
            )

    def readinto(self, buffer):

        while not self._buffer:
            try:
                chunk = next(self._chunks)
            except StopIteration:
                return 0

            self.produced += len(chunk)
            self._check()
            self._buffer = chunk

        count = min(len(buffer), len(self._buffer))
        buffer[:count] = self._buffer[:count]
        self._buffer = self._buffer[count:]

        return count


def gzip_chunks(data: bytes):
    """
    Decompressed output of a (possibly multi-member) gzip stream, at
    most READ_CHUNK bytes per step.
    """

    offset = 0
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)

    while True:

        if decompressor.eof:
            rest = data[offset:]

            if not rest.strip(b"\x00"):
                return

            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)

        chunk = data[offset: offset + READ_CHUNK]

        if not chunk:
            raise ArchiveFormatError("compressed stream is truncated")

        try:
            output = decompressor.decompress(chunk, READ_CHUNK)
        except zlib.error:
            raise ArchiveFormatError("not a valid gzip stream") from None

        consumed = len(chunk) - len(decompressor.unconsumed_tail)

        if decompressor.eof:
            consumed -= len(decompressor.unused_data)

        if not output and consumed == 0 and not decompressor.eof:
            raise ArchiveFormatError("gzip stream made no progress")

        offset += consumed

        if output:
            yield output


def bz2_chunks(data: bytes):

    offset = 0
    decompressor = bz2.BZ2Decompressor()

    while True:

        if decompressor.eof:
            offset -= len(decompressor.unused_data)
            rest = data[offset:]

            if not rest.strip(b"\x00"):
                return

            decompressor = bz2.BZ2Decompressor()

        try:
            if decompressor.needs_input:
                chunk = data[offset: offset + READ_CHUNK]

                if not chunk:
                    raise ArchiveFormatError("compressed stream is truncated")

                offset += len(chunk)
                output = decompressor.decompress(chunk, READ_CHUNK)
            else:
                output = decompressor.decompress(b"", READ_CHUNK)
        except (OSError, EOFError):
            raise ArchiveFormatError("not a valid bzip2 stream") from None

        if output:
            yield output


XZ_MAGIC = b"\xfd7zXZ\x00"


def xz_chunks(data: bytes):
    """
    Decompressed output of a (possibly multi-stream) .xz file, at most
    READ_CHUNK bytes per step (the same bounded pattern as bz2_chunks).
    """

    offset = 0
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)

    while True:

        if decompressor.eof:
            offset -= len(decompressor.unused_data)
            rest = data[offset:]

            if not rest.strip(b"\x00"):
                return

            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)

        try:
            if decompressor.needs_input:
                chunk = data[offset: offset + READ_CHUNK]

                if not chunk:
                    raise ArchiveFormatError("compressed stream is truncated")

                offset += len(chunk)
                output = decompressor.decompress(chunk, READ_CHUNK)
            else:
                output = decompressor.decompress(b"", READ_CHUNK)
        except (lzma.LZMAError, EOFError):
            raise ArchiveFormatError("not a valid xz stream") from None

        if output:
            yield output


# ============================================================
# TAR
# ============================================================

class SafeArchiveReader:
    """
    Reads .tgz / .tar.gz / .tar.bz2 / .tar.xz archives in memory.
    """

    def __init__(self, limits: ArchiveLimits | None = None):
        self.limits = limits or ArchiveLimits()

    def read(
        self,
        data: bytes,
        archive_format: str = "tgz",
        manifest: str | None = "package.json",
        strip_root: bool = True,
        expected_root: str | None = None,
    ) -> ArchiveSnapshot:
        """
        ArchiveSnapshot of a tar archive. Raises ArchiveLimitExceeded
        or ArchiveFormatError.
        """

        if archive_format in ("tgz", "tar.gz"):
            if not data.startswith(b"\x1f\x8b"):
                raise ArchiveFormatError("not a gzip file")
            chunks = gzip_chunks(data)
        elif archive_format == "tar.bz2":
            if not data.startswith(b"BZh"):
                raise ArchiveFormatError("not a bzip2 file")
            chunks = bz2_chunks(data)
        elif archive_format == "tar.xz":
            if not data.startswith(XZ_MAGIC):
                raise ArchiveFormatError("not an xz file")
            chunks = xz_chunks(data)
        else:
            raise ArchiveFormatError("unsupported tar format")

        stream = BoundedStream(chunks, len(data), self.limits)
        builder = SnapshotBuilder(archive_format, self.limits)

        try:
            with tarfile.open(fileobj=io.BufferedReader(stream, READ_CHUNK), mode="r|") as archive:
                for member in archive:
                    self._member(archive, member, builder)
        except tarfile.TarError:
            raise ArchiveFormatError("not a valid tar archive") from None

        return builder.finish(strip_root, manifest, expected_root)

    def _member(self, archive, member, builder: SnapshotBuilder):

        builder.count_member()

        if member.isdir():
            builder.check_name(member.name)
            return

        if member.issym():
            builder.anomaly("symlink", member.name, "skipped")
            return

        if member.islnk():
            builder.anomaly("hardlink", member.name, "skipped")
            return

        if member.ischr() or member.isblk():
            builder.anomaly("device", member.name, "skipped")
            return

        if member.isfifo():
            builder.anomaly("fifo", member.name, "skipped")
            return

        if not member.isfile():
            builder.anomaly("special_member", member.name, "skipped")
            return

        path = builder.check_name(member.name)

        if path is None:
            return

        if builder.total_size + member.size > self.limits.max_extracted_bytes:
            raise ArchiveLimitExceeded(
                f"archive expands past {self.limits.max_extracted_bytes} bytes"
            )

        handle = archive.extractfile(member)

        def chunks():
            while True:
                chunk = handle.read(READ_CHUNK)
                if not chunk:
                    return
                yield chunk

        builder.add_file(path, chunks())


# ============================================================
# ZIP (.whl, .zip sdists)
# ============================================================

class SafeZipReader:
    """
    Reads .whl / .zip archives in memory with the same guarantees.
    """

    def __init__(self, limits: ArchiveLimits | None = None):
        self.limits = limits or ArchiveLimits()

    def read(
        self,
        data: bytes,
        archive_format: str = "whl",
        manifest: str | None = None,
        strip_root: bool = False,
        expected_root: str | None = None,
    ) -> ArchiveSnapshot:
        """
        ArchiveSnapshot of a zip archive. Raises ArchiveLimitExceeded
        or ArchiveFormatError.
        """

        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, OSError, ValueError):
            raise ArchiveFormatError("not a valid zip archive") from None

        builder = SnapshotBuilder(archive_format, self.limits)
        infos = archive.infolist()

        if len(infos) > self.limits.max_files:
            raise ArchiveLimitExceeded(f"archive has more than {self.limits.max_files} members")

        declared = sum(info.file_size for info in infos)

        if declared > self.limits.max_extracted_bytes:
            raise ArchiveLimitExceeded(
                f"archive expands past {self.limits.max_extracted_bytes} bytes"
            )

        if declared > self.limits.ratio_floor_bytes and declared > self.limits.max_ratio * max(len(data), 1):
            raise ArchiveLimitExceeded(
                f"archive decompression ratio exceeds {self.limits.max_ratio}x"
            )

        produced = 0

        with archive:
            for info in infos:

                builder.count_member()
                mode = (info.external_attr >> 16) & 0o170000

                # zipfile turns "\\" into "/" on Windows; check the
                # name as stored in the archive.
                raw_name = info.orig_filename

                if "\\" in raw_name:
                    builder.anomaly("unsafe_path", raw_name, "backslash in name")
                    continue

                if info.is_dir() or mode == stat.S_IFDIR:
                    builder.check_name(info.filename.rstrip("/"))
                    continue

                if mode == stat.S_IFLNK:
                    builder.anomaly("symlink", info.filename, "skipped")
                    continue

                if mode not in (0, stat.S_IFREG):
                    builder.anomaly("special_member", info.filename, "skipped")
                    continue

                if info.flag_bits & 0x1:
                    builder.anomaly("encrypted_member", info.filename, "skipped")
                    continue

                path = builder.check_name(info.filename)

                if path is None:
                    continue

                def chunks(info=info):
                    nonlocal produced
                    read = 0

                    with archive.open(info) as handle:
                        while True:
                            chunk = handle.read(READ_CHUNK)
                            if not chunk:
                                return

                            read += len(chunk)
                            produced += len(chunk)

                            # Headers can lie; the bytes actually
                            # produced are what count.
                            if read > info.file_size or produced > self.limits.max_extracted_bytes:
                                raise ArchiveLimitExceeded(
                                    "archive member expands past its declared size"
                                )

                            yield chunk

                try:
                    builder.add_file(path, chunks())
                except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError):
                    builder.anomaly("unreadable_member", info.filename, "corrupt or unsupported compression")

        return builder.finish(strip_root, manifest, expected_root)


# ============================================================
# DISPATCH
# ============================================================

def archive_format_for(filename: str) -> str | None:
    """
    "tgz" | "tar.gz" | "tar.bz2" | "zip" | "whl", or None for
    unsupported artifact types (.egg, .exe, .msi, ...).
    """

    lower = filename.lower()

    for suffix, archive_format in (
        (".tgz", "tgz"),
        (".tar.gz", "tar.gz"),
        (".tar.bz2", "tar.bz2"),
        (".whl", "whl"),
        (".zip", "zip"),
    ):
        if lower.endswith(suffix):
            return archive_format

    return None


def reader_for(archive_format: str, limits: ArchiveLimits):

    if archive_format in ("whl", "zip"):
        return SafeZipReader(limits)

    return SafeArchiveReader(limits)
