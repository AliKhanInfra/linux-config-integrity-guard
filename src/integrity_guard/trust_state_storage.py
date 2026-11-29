"""Secure loading of protected authorization state."""

import os
import stat

from .filesystem import (
    FILE_FLAGS,
    FilesystemSecurityError,
    open_protected_directory,
)
from .fingerprint import metadata_signature
from .trust_state import (
    TrustStateError,
    MAX_TRUST_STATE_BYTES,
    deserialize_trust_state,
)


def load_trust_state(directory, filename):
    """Load a root-owned protected authorization record."""

    if (
        type(filename) is not str
        or not filename
        or filename in (".", "..")
        or "/" in filename
        or "\x00" in filename
    ):
        raise TrustStateError("Invalid trust-state filename")

    try:
        with open_protected_directory(directory) as directory_fd:
            fd = os.open(
                filename, FILE_FLAGS, dir_fd=directory_fd
            )

            try:
                before = os.fstat(fd)

                if not stat.S_ISREG(before.st_mode):
                    raise TrustStateError("Not a regular file")

                if before.st_uid != 0:
                    raise TrustStateError("Untrusted file ownership")

                if stat.S_IMODE(before.st_mode) not in (
                    0o400, 0o440, 0o444,
                    0o600, 0o640, 0o644,
                ):
                    raise TrustStateError("Insecure file permissions")

                if before.st_nlink != 1:
                    raise TrustStateError("Unexpected file link count")

                if not 0 < before.st_size <= MAX_TRUST_STATE_BYTES:
                    raise TrustStateError("Invalid file size")

                payload = bytearray()

                while len(payload) <= MAX_TRUST_STATE_BYTES:
                    chunk = os.read(
                        fd,
                        MAX_TRUST_STATE_BYTES + 1 - len(payload),
                    )

                    if not chunk:
                        break

                    payload.extend(chunk)

                if len(payload) > MAX_TRUST_STATE_BYTES:
                    raise TrustStateError("Payload exceeds size limit")

                after = os.fstat(fd)

                if metadata_signature(before) != metadata_signature(after):
                    raise TrustStateError("Trust state changed during read")

                if len(payload) != after.st_size:
                    raise TrustStateError("Incomplete trust-state read")

                return deserialize_trust_state(bytes(payload))

            finally:
                os.close(fd)

    except (OSError, FilesystemSecurityError) as error:
        raise TrustStateError("Protected trust-state loading failed") from error
