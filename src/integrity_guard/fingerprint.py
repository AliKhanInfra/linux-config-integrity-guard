"""File fingerprint acquisition with modification detection."""

import hashlib
import os
import stat

from .filesystem import open_regular_file


class ConcurrentModificationError(Exception):
    """Raised when file metadata changes during fingerprinting."""


def metadata_signature(metadata):
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        metadata.st_nlink,
    )


def fingerprint(path):
    """Calculate content and metadata fingerprints."""

    with open_regular_file(path) as fd:
        before = os.fstat(fd)
        digest = hashlib.sha256()

        while True:
            chunk = os.read(fd, 1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

        after = os.fstat(fd)

        if metadata_signature(before) != metadata_signature(after):
            raise ConcurrentModificationError(
                "File changed during fingerprint acquisition"
            )

        return {
            "sha256": digest.hexdigest(),
            "mode": format(stat.S_IMODE(after.st_mode), "o"),
            "uid": after.st_uid,
            "gid": after.st_gid,
            "size": after.st_size,
        }
