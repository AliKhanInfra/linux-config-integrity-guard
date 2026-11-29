"""Authorized signing key selection and revocation enforcement."""

import re
from types import MappingProxyType

from .trust_store import TrustStoreError, load_trusted_key


class TrustPolicy:

    def __init__(self, authorized_keys, revoked_keys=()):
        if type(authorized_keys) is not dict:
            raise TrustStoreError("Invalid authorized key mapping")

        if type(revoked_keys) not in (tuple, list, set, frozenset):
            raise TrustStoreError("Invalid revoked key collection")

        if any(type(key_id) is not str for key_id in revoked_keys):
            raise TrustStoreError("Invalid revoked key identity")

        authorized = dict(authorized_keys)
        revoked = frozenset(revoked_keys)

        for key_id in set(authorized) | revoked:
            if type(key_id) is not str or not re.fullmatch(
                r"[0-9a-f]{64}", key_id
            ):
                raise TrustStoreError("Invalid policy key identity")

        for path in authorized.values():
            if type(path) is not str or not path.startswith("/"):
                raise TrustStoreError("Expected absolute key path")

        self._authorized = MappingProxyType(authorized)
        self._revoked = revoked

    def resolve(self, key_id, trusted_uid=0):
        """Resolve an authorized, non-revoked public key."""

        if type(key_id) is not str or not re.fullmatch(
            r"[0-9a-f]{64}", key_id
        ):
            raise TrustStoreError("Invalid requested key identity")

        if key_id in self._revoked:
            raise TrustStoreError("Signing key revoked")

        if key_id not in self._authorized:
            raise TrustStoreError("Signing key not authorized")

        return load_trusted_key(
            self._authorized[key_id],
            key_id,
            trusted_uid=trusted_uid,
        )


class ProtectedTrustPolicy(TrustPolicy):
    """Enforce root-owned protected public-key resolution."""

    def resolve(self, key_id, trusted_uid=0):
        if type(trusted_uid) is not int or trusted_uid != 0:
            raise TrustStoreError("Protected policy requires root ownership")

        if type(key_id) is not str or not re.fullmatch(
            r"[0-9a-f]{64}", key_id
        ):
            raise TrustStoreError("Invalid requested key identity")

        if key_id in self._revoked:
            raise TrustStoreError("Signing key revoked")

        if key_id not in self._authorized:
            raise TrustStoreError("Signing key not authorized")

        return load_trusted_key(
            self._authorized[key_id],
            key_id,
            trusted_uid=0,
            protected=True,
        )
