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
