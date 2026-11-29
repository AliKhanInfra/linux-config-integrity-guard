"""Schema for baseline data intended for digital signing."""

import re

from .baseline import (
    validate_baseline,
    BaselineValidationError,
)


SCHEMA_VERSION = 1

REQUIRED_FIELDS = {
    "version",
    "host_id",
    "target_path",
    "revision",
    "key_id",
    "baseline",
}


def validate_authenticated_baseline(data):
    """Validate the signed-payload data structure."""

    if type(data) is not dict:
        raise BaselineValidationError("Invalid authenticated object")

    if set(data) != REQUIRED_FIELDS:
        raise BaselineValidationError("Invalid authenticated fields")

    if type(data["version"]) is not int:
        raise BaselineValidationError("Invalid version type")

    if data["version"] != SCHEMA_VERSION:
        raise BaselineValidationError("Unsupported schema version")

    host_id = data["host_id"]

    if type(host_id) is not str or not re.fullmatch(
        r"[0-9a-f]{32}", host_id
    ):
        raise BaselineValidationError("Invalid host identity")

    path = data["target_path"]

    if type(path) is not str or not path.startswith("/"):
        raise BaselineValidationError("Expected absolute target path")

    if len(path) > 4096 or any(
        ord(character) < 32 or ord(character) == 127
        for character in path
    ):
        raise BaselineValidationError("Invalid target path")

    if any(part in ("", ".", "..") for part in path[1:].split("/")):
        raise BaselineValidationError("Noncanonical target path")

    revision = data["revision"]

    if type(revision) is not int or not 1 <= revision <= 2**63 - 1:
        raise BaselineValidationError("Invalid baseline revision")

    key_id = data["key_id"]

    if type(key_id) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", key_id
    ):
        raise BaselineValidationError("Invalid signing key identifier")

    validate_baseline(data["baseline"])

    return data


MAX_AUTHENTICATED_BYTES = 32768


def serialize_authenticated_baseline(data):
    """Produce deterministic bytes for digital signing."""

    import json

    validate_authenticated_baseline(data)

    try:
        path_bytes = data["target_path"].encode("utf-8")

        if len(path_bytes) > 4095:
            raise BaselineValidationError("Target path exceeds byte limit")

        payload = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    except (ValueError, TypeError, RecursionError) as error:
        raise BaselineValidationError(
            "Authenticated serialization failed"
        ) from error

    if len(payload) > MAX_AUTHENTICATED_BYTES:
        raise BaselineValidationError("Authenticated payload too large")

    return payload


def deserialize_authenticated_baseline(raw):
    """Parse and validate canonical authenticated payload bytes."""

    import json

    from .baseline import reject_duplicate_keys, reject_constant

    if type(raw) is not bytes:
        raise BaselineValidationError("Expected payload bytes")

    if not 0 < len(raw) <= MAX_AUTHENTICATED_BYTES:
        raise BaselineValidationError("Invalid payload size")

    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError) as error:
        raise BaselineValidationError(
            "Malformed authenticated payload"
        ) from error

    if serialize_authenticated_baseline(data) != raw:
        raise BaselineValidationError("Noncanonical payload encoding")

    return data


SIGNING_CONTEXT = (
    b"linux-config-integrity-guard:authenticated-baseline:v1\x00"
)


def signing_payload(data):
    """Construct domain-separated bytes for signing and verification."""

    return SIGNING_CONTEXT + serialize_authenticated_baseline(data)
