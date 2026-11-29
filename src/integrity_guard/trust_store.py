"""Secure loading of independently provisioned public keys."""

import hmac
import os
import re
import stat

from .filesystem import (
    open_regular_file,
    open_protected_regular_file,
    FilesystemSecurityError,
)
from .fingerprint import metadata_signature
from .signature import (
    public_key_id,
    SignatureVerificationError,
)


class TrustStoreError(Exception):
    """Raised when public-key trust requirements are violated."""


def load_trusted_key(path, expected_key_id, trusted_uid=0, *, protected=False):
    """Load a public key from an independently trusted location."""

    if type(expected_key_id) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", expected_key_id
    ):
        raise TrustStoreError("Invalid expected key identity")

    try:
        opener = open_protected_regular_file if protected else open_regular_file
        with opener(path) as fd:
            before = os.fstat(fd)

            if before.st_uid != trusted_uid:
                raise TrustStoreError("Untrusted key ownership")

            if stat.S_IMODE(before.st_mode) not in (0o400, 0o444, 0o600, 0o644):
                raise TrustStoreError("Insecure public key permissions")

            if before.st_nlink != 1:
                raise TrustStoreError("Unexpected public key link count")

            if before.st_size != 44:
                raise TrustStoreError("Invalid public key size")

            content = bytearray()

            while len(content) < 45:
                chunk = os.read(fd, 45 - len(content))
                if not chunk:
                    break
                content.extend(chunk)

            after = os.fstat(fd)

            if metadata_signature(before) != metadata_signature(after):
                raise TrustStoreError("Public key changed during loading")

            key = bytes(content)
            actual_key_id = public_key_id(key)

            if not hmac.compare_digest(actual_key_id, expected_key_id):
                raise TrustStoreError("Trusted key identity mismatch")

            return key

    except (
        OSError,
        FilesystemSecurityError,
        SignatureVerificationError,
    ) as error:
        raise TrustStoreError("Trusted key loading failed") from error
