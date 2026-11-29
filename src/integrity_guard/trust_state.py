"""Strict schema for independently authorized baseline state."""

import re

from .revision import validate_revision, RevisionError


SCHEMA_VERSION = 1
MAX_KEYS = 256

REQUIRED_FIELDS = {
    "version",
    "host_id",
    "target_path",
    "revision",
    "payload_digest",
    "authorized_keys",
    "revoked_keys",
}


class TrustStateError(Exception):
    """Raised when trusted authorization state is invalid."""


def validate_key_ids(values):
    """Validate a bounded collection of signing key identities."""

    if type(values) is not list or len(values) > MAX_KEYS:
        raise TrustStateError("Invalid key collection")

    for key_id in values:
        if type(key_id) is not str or not re.fullmatch(
            r"[0-9a-f]{64}", key_id
        ):
            raise TrustStateError("Invalid signing key identity")

    if len(values) != len(set(values)):
        raise TrustStateError("Duplicate signing key identity")


def validate_trust_state(data):
    """Validate an independent baseline authorization record."""

    if type(data) is not dict:
        raise TrustStateError("Invalid trust-state object")

    if set(data) != REQUIRED_FIELDS:
        raise TrustStateError("Invalid trust-state fields")

    if type(data["version"]) is not int:
        raise TrustStateError("Invalid schema version type")

    if data["version"] != SCHEMA_VERSION:
        raise TrustStateError("Unsupported schema version")

    host_id = data["host_id"]

    if type(host_id) is not str or not re.fullmatch(
        r"[0-9a-f]{32}", host_id
    ):
        raise TrustStateError("Invalid host identity")

    path = data["target_path"]

    if type(path) is not str or not path.startswith("/"):
        raise TrustStateError("Expected absolute target path")

    try:
        path_bytes = path.encode("utf-8")
    except UnicodeError as error:
        raise TrustStateError("Invalid target encoding") from error

    if len(path_bytes) > 4095 or any(
        ord(character) < 32 or ord(character) == 127
        for character in path
    ):
        raise TrustStateError("Invalid target path")

    if any(part in ("", ".", "..") for part in path[1:].split("/")):
        raise TrustStateError("Noncanonical target path")

    try:
        validate_revision(data["revision"])
    except RevisionError as error:
        raise TrustStateError("Invalid authorized revision") from error

    digest = data["payload_digest"]

    if type(digest) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", digest
    ):
        raise TrustStateError("Invalid authorized payload digest")

    validate_key_ids(data["authorized_keys"])
    validate_key_ids(data["revoked_keys"])

    return data


MAX_TRUST_STATE_BYTES = 65536


def serialize_trust_state(data):
    """Produce deterministic authorization-state bytes."""

    import json

    validate_trust_state(data)

    try:
        payload = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    except (ValueError, TypeError, RecursionError) as error:
        raise TrustStateError(
            "Trust-state serialization failed"
        ) from error

    if len(payload) > MAX_TRUST_STATE_BYTES:
        raise TrustStateError("Trust-state payload too large")

    return payload


def deserialize_trust_state(raw):
    """Parse bounded canonical authorization-state bytes."""

    import json

    from .baseline import (
        reject_duplicate_keys,
        reject_constant,
        BaselineValidationError,
    )

    if type(raw) is not bytes:
        raise TrustStateError("Expected trust-state bytes")

    if not 0 < len(raw) <= MAX_TRUST_STATE_BYTES:
        raise TrustStateError("Invalid trust-state payload size")

    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )

    except (
        ValueError,
        RecursionError,
        BaselineValidationError,
    ) as error:
        raise TrustStateError(
            "Malformed trust-state payload"
        ) from error

    if serialize_trust_state(data) != raw:
        raise TrustStateError("Noncanonical trust-state encoding")

    return data
