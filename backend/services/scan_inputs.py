"""
Upload routing for /api/v2/scans.

A scan takes 1-5 files. Each is routed by its name:

    package-lock.json                               npm lockfile
    uv.lock, poetry.lock, Pipfile.lock,
    requirements.txt, requirements-*.txt,
    requirements/<name>.txt                         PyPI lockfile
    pyproject.toml, Pipfile                         PyPI manifest (direct
                                                    dependencies only)

At most one lockfile per ecosystem. File contents stay in memory for
the duration of the job and are never stored or logged; only names,
sizes and sha256 digests are.
"""

import hashlib
import re
from dataclasses import dataclass, field

from backend.config import format_byte_size
from backend.services.scan_pipeline import PipelineError


MAX_FILES = 5

SUPPORTED_FILES_TEXT = (
    "package-lock.json, uv.lock, poetry.lock, Pipfile.lock, "
    "requirements.txt, requirements-*.txt, requirements/*.txt, "
    "pyproject.toml, Pipfile"
)

# Lower-cased basename -> (ecosystem, role, format).
EXACT_NAMES = {
    "package-lock.json": ("npm", "lockfile", "package-lock.json"),
    "uv.lock": ("pypi", "lockfile", "uv.lock"),
    "poetry.lock": ("pypi", "lockfile", "poetry.lock"),
    "pipfile.lock": ("pypi", "lockfile", "Pipfile.lock"),
    "requirements.txt": ("pypi", "lockfile", "requirements.txt"),
    "pyproject.toml": ("pypi", "manifest", "pyproject.toml"),
    "pipfile": ("pypi", "manifest", "Pipfile"),
}

REQUIREMENTS_VARIANT = re.compile(r"^requirements-[A-Za-z0-9._-]+\.txt$", re.IGNORECASE)

REQUIREMENTS_DIRECTORY_FILE = re.compile(r"^[A-Za-z0-9._-]+\.txt$", re.IGNORECASE)


@dataclass(frozen=True)
class InputFile:

    name: str
    ecosystem: str
    role: str
    file_format: str
    content: bytes = field(repr=False)
    sha256: str
    size: int

    def record(self):
        """
        What may be stored about this file (never its content).
        """

        return {
            "name": self.name,
            "ecosystem": self.ecosystem,
            "role": self.role,
            "format": self.file_format,
            "sha256": self.sha256,
            "size": self.size,
        }


@dataclass(frozen=True)
class ScanInput:

    files: tuple

    def lockfile(self, ecosystem):

        for item in self.files:
            if item.ecosystem == ecosystem and item.role == "lockfile":
                return item

        return None

    def manifests(self, ecosystem):

        return {
            item.file_format: item.content
            for item in self.files
            if item.ecosystem == ecosystem and item.role == "manifest"
        }

    @property
    def ecosystems(self):
        """
        Ecosystems with a lockfile, npm first.
        """

        return [
            ecosystem
            for ecosystem in ("npm", "pypi")
            if self.lockfile(ecosystem) is not None
        ]

    @property
    def kind(self):
        return "+".join(self.ecosystems)

    @property
    def name(self):
        return ", ".join(item.name for item in self.files)

    @property
    def size(self):
        return sum(item.size for item in self.files)

    @property
    def sha256(self):
        """
        The single file's digest, or for several files a digest of
        their sorted "name:sha256" lines.
        """

        if len(self.files) == 1:
            return self.files[0].sha256

        lines = sorted(f"{item.name}:{item.sha256}" for item in self.files)

        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()

    def records(self):
        return [item.record() for item in self.files]


def upload_path(filename):
    """
    The uploaded name with "/" separators and no empty or "."
    components.
    """

    parts = [
        part
        for part in filename.replace("\\", "/").split("/")
        if part not in ("", ".")
    ]

    return parts


def classify_filename(filename):
    """
    (display name, ecosystem, role, format) for a supported upload
    name; PipelineError(400) otherwise.
    """

    if not filename:
        raise PipelineError(400, "No file was provided.")

    parts = upload_path(filename)
    basename = parts[-1] if parts else ""
    lowered = basename.lower()

    if lowered in EXACT_NAMES:
        return (basename,) + EXACT_NAMES[lowered]

    if REQUIREMENTS_VARIANT.match(basename):
        return (basename, "pypi", "lockfile", "requirements.txt")

    if (
        len(parts) >= 2
        and parts[-2].lower() == "requirements"
        and REQUIREMENTS_DIRECTORY_FILE.match(basename)
    ):
        return (f"requirements/{basename}", "pypi", "lockfile", "requirements.txt")

    raise PipelineError(
        400,
        f"Unsupported file name. Supported files: {SUPPORTED_FILES_TEXT}.",
    )


def build_scan_input(uploads, max_upload_bytes):
    """
    Validate (filename, content) pairs and return a ScanInput.

    A single upload gets exactly the v1 size messages; several
    uploads are limited by their total size.
    """

    if not uploads:
        raise PipelineError(400, "No file was provided.")

    if len(uploads) > MAX_FILES:
        raise PipelineError(
            400,
            f"A scan accepts at most {MAX_FILES} files.",
        )

    classified = [
        (classify_filename(filename), content)
        for filename, content in uploads
    ]

    total = sum(len(content) for _, content in uploads)

    if total > max_upload_bytes:

        if len(uploads) == 1:
            detail = (
                "Uploaded file is too large. The maximum size is "
                f"{format_byte_size(max_upload_bytes)}."
            )
        else:
            detail = (
                "Uploaded files are too large. The maximum total size "
                f"is {format_byte_size(max_upload_bytes)}."
            )

        raise PipelineError(413, detail)

    files = []

    for (name, ecosystem, role, file_format), content in classified:

        if not content:
            raise PipelineError(
                400,
                "Uploaded file is empty."
                if len(uploads) == 1
                else f"Uploaded file {name} is empty.",
            )

        files.append(InputFile(
            name=name,
            ecosystem=ecosystem,
            role=role,
            file_format=file_format,
            content=bytes(content),
            sha256=hashlib.sha256(content).hexdigest(),
            size=len(content),
        ))

    for ecosystem in ("npm", "pypi"):

        lockfiles = [
            item for item in files
            if item.ecosystem == ecosystem and item.role == "lockfile"
        ]

        if len(lockfiles) > 1:
            raise PipelineError(
                400,
                "Upload at most one lockfile per ecosystem "
                f"({len(lockfiles)} {ecosystem} lockfiles were uploaded).",
            )

    manifest_formats = [item.file_format for item in files if item.role == "manifest"]

    if len(manifest_formats) != len(set(manifest_formats)):
        raise PipelineError(400, "Each project manifest can be uploaded only once.")

    if manifest_formats and not any(
        item.ecosystem == "pypi" and item.role == "lockfile" for item in files
    ):
        raise PipelineError(
            400,
            "pyproject.toml and Pipfile are only used together with a "
            "Python lockfile (uv.lock, poetry.lock, Pipfile.lock or "
            "requirements.txt).",
        )

    return ScanInput(files=tuple(files))
