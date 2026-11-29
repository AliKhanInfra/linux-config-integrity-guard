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
