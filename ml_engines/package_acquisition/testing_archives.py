"""
Builders for synthetic archives used by the acquisition tests. Every
archive is created in memory; nothing here is committed as a binary.
"""

import gzip
import io
import json
import stat
import tarfile
import zipfile
import zlib


def tar_bytes(members, compression: str = "gz") -> bytes:
    """
    members: list of (name, content bytes) for regular files, or
    (name, TarInfo-customizer callable) for special members.
    """

    buffer = io.BytesIO()
    mode = {"gz": "w:gz", "bz2": "w:bz2", "xz": "w:xz", "": "w"}[compression]

    with tarfile.open(fileobj=buffer, mode=mode, format=tarfile.PAX_FORMAT) as archive:

        for name, content in members:

            info = tarfile.TarInfo(name)

            if callable(content):
                content(info)
                archive.addfile(info)
                continue

            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))

    return buffer.getvalue()


def symlink(target: str):

    def customize(info):
        info.type = tarfile.SYMTYPE
        info.linkname = target

    return customize


def hardlink(target: str):

    def customize(info):
        info.type = tarfile.LNKTYPE
        info.linkname = target

    return customize


def fifo(info):
    info.type = tarfile.FIFOTYPE


def device(info):
    info.type = tarfile.CHRTYPE


def npm_package(files: dict, root: str = "package", manifest: dict | None = None) -> bytes:
    """
    A .tgz with files under root/ and a package.json.
    """

    members = []

    if manifest is not False:
        members.append((f"{root}/package.json", json.dumps(manifest or {"name": "demo", "version": "1.0.0"}).encode()))

    members.extend((f"{root}/{path}", content) for path, content in files.items())

    return tar_bytes(members)


def compressible_tar_gz(file_size: int, chunk: int = 1024 * 1024) -> bytes:
    """
    A gzip'd tar holding one file of file_size zero bytes, compressed
    incrementally so the plain bytes never exist in memory at once.
    """

    info = tarfile.TarInfo("package/zeros.bin")
    info.size = file_size
    header = info.tobuf(format=tarfile.USTAR_FORMAT)

    compressor = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    parts = [compressor.compress(header)]
    zeros = bytes(chunk)
    remaining = file_size

    while remaining > 0:
        step = min(chunk, remaining)
        parts.append(compressor.compress(zeros[:step]))
        remaining -= step

    padding = (512 - file_size % 512) % 512
    parts.append(compressor.compress(bytes(padding + 1024)))
    parts.append(compressor.flush())

    return b"".join(parts)


def zip_bytes(members, symlinks=(), compression=zipfile.ZIP_DEFLATED) -> bytes:
    """
    members: list of (name, content). symlinks: names (in members)
    whose external attributes mark them as symbolic links.
    """

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:

        for name, content in members:

            info = zipfile.ZipInfo(name)
            # Keep the name exactly as given (ZipInfo rewrites "\\" on
            # Windows), so tests can build hostile names.
            info.filename = name
            info.orig_filename = name
            info.compress_type = compression

            if name in symlinks:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            elif name.endswith("/"):
                info.external_attr = (stat.S_IFDIR | 0o755) << 16
            else:
                info.external_attr = (stat.S_IFREG | 0o644) << 16

            archive.writestr(info, content)

    return buffer.getvalue()


def plain_gzip(data: bytes) -> bytes:
    return gzip.compress(data)
