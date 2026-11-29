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
