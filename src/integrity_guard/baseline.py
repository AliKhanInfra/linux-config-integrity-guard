"""Versioned baseline schema and validation."""

import re


SCHEMA_VERSION = 1

FINGERPRINT_FIELDS = {
    "sha256", "mode", "uid", "gid", "size"
}


class BaselineValidationError(Exception):
    """Raised when baseline data violates the schema."""


def validate_baseline(data):
    if type(data) is not dict:
        raise BaselineValidationError("Invalid baseline object")

    if set(data) != {"version", "fingerprint"}:
        raise BaselineValidationError("Invalid baseline fields")

    if type(data["version"]) is not int:
        raise BaselineValidationError("Invalid schema version type")

    if data["version"] != SCHEMA_VERSION:
        raise BaselineValidationError("Unsupported schema version")

    fingerprint = data["fingerprint"]

    if type(fingerprint) is not dict:
        raise BaselineValidationError("Invalid fingerprint object")

    if set(fingerprint) != FINGERPRINT_FIELDS:
        raise BaselineValidationError("Invalid fingerprint fields")

    checksum = fingerprint["sha256"]

    if type(checksum) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", checksum
    ):
        raise BaselineValidationError("Invalid SHA-256 checksum")

    mode = fingerprint["mode"]

    if type(mode) is not str or not re.fullmatch(
        r"(?:0|[1-7][0-7]{0,3})", mode
    ):
        raise BaselineValidationError("Invalid permission mode")

    for field in ("uid", "gid", "size"):
        value = fingerprint[field]

        if type(value) is not int or value < 0:
            raise BaselineValidationError(f"Invalid {field}")

    return data


def create_baseline(fingerprint):
    return validate_baseline({
        "version": SCHEMA_VERSION,
        "fingerprint": dict(fingerprint),
    })


MAX_BASELINE_BYTES = 4096


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise BaselineValidationError("Duplicate JSON key")
        result[key] = value

    return result


def reject_constant(value):
    raise BaselineValidationError("Invalid JSON constant")


def serialize_baseline(data):
    import json

    validate_baseline(data)

    try:
        encoded = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as error:
        raise BaselineValidationError(
            "Baseline serialization failed"
        ) from error

    if len(encoded) > MAX_BASELINE_BYTES:
        raise BaselineValidationError("Baseline exceeds size limit")

    return encoded


def deserialize_baseline(raw):
    import json

    if type(raw) is not bytes:
        raise BaselineValidationError("Expected baseline bytes")

    if not raw or len(raw) > MAX_BASELINE_BYTES:
        raise BaselineValidationError("Invalid baseline size")

    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError) as error:
        raise BaselineValidationError(
            "Malformed baseline JSON"
        ) from error

    return validate_baseline(data)
