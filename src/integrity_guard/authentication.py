"""Unified authenticated baseline verification."""

import re

from .authenticated_baseline import (
    deserialize_authenticated_baseline,
)
from .baseline import BaselineValidationError
from .signature import (
    verify_signature,
    SignatureVerificationError,
)
from .trust_store import TrustStoreError
from .trust_policy import TrustPolicy


class AuthenticationError(Exception):
    """Raised when baseline authentication fails."""


def authenticate_baseline(
    raw,
    signature,
    policy,
    expected_host_id,
    expected_target_path,
    trusted_uid=0,
):
    """Authenticate a baseline against independent trust policy."""

    if not isinstance(policy, TrustPolicy):
        raise AuthenticationError("Invalid trust policy")

    if type(expected_host_id) is not str or not re.fullmatch(
        r"[0-9a-f]{32}", expected_host_id
    ):
        raise AuthenticationError("Invalid expected host identity")

    if type(expected_target_path) is not str:
        raise AuthenticationError("Invalid expected target path")

    try:
        data = deserialize_authenticated_baseline(raw)

        if data["host_id"] != expected_host_id:
            raise AuthenticationError("Host identity mismatch")

        if data["target_path"] != expected_target_path:
            raise AuthenticationError("Target path mismatch")

        public_key = policy.resolve(
            data["key_id"],
            trusted_uid=trusted_uid,
        )

        if verify_signature(data, signature, public_key) is not True:
            raise AuthenticationError("Signature verification failed")

        return data

    except (
        BaselineValidationError,
        TrustStoreError,
        SignatureVerificationError,
    ) as error:
        raise AuthenticationError(
            "Baseline authentication failed"
        ) from error


def authenticate_current_baseline(
    raw,
    signature,
    policy,
    expected_host_id,
    expected_target_path,
    trusted_revision,
    trusted_digest,
    trusted_uid=0,
):
    """Authenticate the exact independently authorized baseline."""

    from .revision import (
        RevisionError,
        enforce_revision,
        enforce_payload_digest,
    )

    data = authenticate_baseline(
        raw=raw,
        signature=signature,
        policy=policy,
        expected_host_id=expected_host_id,
        expected_target_path=expected_target_path,
        trusted_uid=trusted_uid,
    )

    try:
        enforce_revision(data["revision"], trusted_revision)
        enforce_payload_digest(raw, trusted_digest)

    except RevisionError as error:
        raise AuthenticationError(
            "Baseline freshness or authorization check failed"
        ) from error

    return data


def authenticate_protected_baseline(
    raw,
    signature,
    trust_directory,
    trust_filename,
    key_directory,
    expected_host_id,
    expected_target_path,
):
    """Authenticate against protected independent authorization state."""

    import os

    from .trust_state import TrustStateError
    from .trust_state_storage import load_trust_state
    from .trust_policy import ProtectedTrustPolicy

    try:
        state = load_trust_state(
            trust_directory,
            trust_filename,
        )

        if state["host_id"] != expected_host_id:
            raise AuthenticationError("Trust-state host mismatch")

        if state["target_path"] != expected_target_path:
            raise AuthenticationError("Trust-state target mismatch")

        if type(key_directory) is not str or not key_directory.startswith("/"):
            raise AuthenticationError("Invalid protected key directory")

        authorized = {
            key_id: os.path.join(key_directory, key_id + ".der")
            for key_id in state["authorized_keys"]
        }

        policy = ProtectedTrustPolicy(
            authorized,
            revoked_keys=state["revoked_keys"],
        )

        return authenticate_current_baseline(
            raw=raw,
            signature=signature,
            policy=policy,
            expected_host_id=expected_host_id,
            expected_target_path=expected_target_path,
            trusted_revision=state["revision"],
            trusted_digest=state["payload_digest"],
            trusted_uid=0,
        )

    except (TrustStateError, TrustStoreError) as error:
        raise AuthenticationError(
            "Protected baseline authentication failed"
        ) from error
