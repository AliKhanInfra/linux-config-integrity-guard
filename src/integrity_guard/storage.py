"""Atomic baseline persistence for Linux."""

import os
import re
import secrets

from .baseline import serialize_baseline
from .filesystem import open_state_directory


class StorageError(Exception):
    """Raised when baseline storage requirements are violated."""


class DurabilityError(StorageError):
    """Raised when publication durability cannot be confirmed."""


def baseline_filename(baseline_id):
    if type(baseline_id) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", baseline_id
    ):
        raise StorageError("Invalid baseline identifier")

    return baseline_id + ".json"


def write_baseline(state_dir, baseline_id, data):
    """Publish a baseline atomically without overwriting."""

    filename = baseline_filename(baseline_id)
    payload = serialize_baseline(data)

    with open_state_directory(state_dir) as directory_fd:
        temporary = ".tmp-" + secrets.token_hex(16)

        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | os.O_CLOEXEC
        )

        fd = os.open(
            temporary, flags, 0o600, dir_fd=directory_fd
        )

        published = False

        try:
            try:
                os.fchmod(fd, 0o600)
                remaining = memoryview(payload)

                while remaining:
                    written = os.write(fd, remaining)

                    if written <= 0:
                        raise StorageError("Incomplete baseline write")

                    remaining = remaining[written:]

                os.fsync(fd)

            finally:
                os.close(fd)

            os.link(
                temporary,
                filename,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
                follow_symlinks=False,
            )

            published = True

        finally:
            try:
                os.unlink(temporary, dir_fd=directory_fd)
                os.fsync(directory_fd)
            except OSError as error:
                if published:
                    raise DurabilityError(
                        "Baseline published but durability unconfirmed"
                    ) from error
                raise


def read_baseline(state_dir, baseline_id):
    """Read and validate a stored baseline securely.

    Filesystem security violations raise StorageError.
    Ordinary OS errors propagate unchanged.
    Invalid baseline content raises BaselineValidationError.
    """

    import stat

    from .baseline import (
        MAX_BASELINE_BYTES,
        deserialize_baseline,
    )
    from .filesystem import (
        FilesystemSecurityError,
        open_pinned_regular_file,
    )
    from .fingerprint import metadata_signature

    filename = baseline_filename(baseline_id)

    try:
        with open_state_directory(state_dir) as directory_fd:
            with open_pinned_regular_file(
                directory_fd, filename
            ) as fd:
                before = os.fstat(fd)

                if not stat.S_ISREG(before.st_mode):
                    raise StorageError("Not a regular baseline file")

                if before.st_uid != os.geteuid():
                    raise StorageError("Baseline ownership mismatch")

                if stat.S_IMODE(before.st_mode) != 0o600:
                    raise StorageError("Baseline must have mode 0600")

                if before.st_nlink != 1:
                    raise StorageError("Unexpected baseline link count")

                if not 0 < before.st_size <= MAX_BASELINE_BYTES:
                    raise StorageError("Invalid baseline file size")

                payload = bytearray()

                while len(payload) <= MAX_BASELINE_BYTES:
                    chunk = os.read(
                        fd, MAX_BASELINE_BYTES + 1 - len(payload)
                    )

                    if not chunk:
                        break

                    payload.extend(chunk)

                if len(payload) > MAX_BASELINE_BYTES:
                    raise StorageError("Baseline exceeds size limit")

                after = os.fstat(fd)

                if metadata_signature(before) != metadata_signature(after):
                    raise StorageError("Baseline changed during read")

                if len(payload) != after.st_size:
                    raise StorageError("Incomplete baseline read")

                return deserialize_baseline(bytes(payload))

    except FilesystemSecurityError as error:
        raise StorageError("Unsafe baseline access") from error
