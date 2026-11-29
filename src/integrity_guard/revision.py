"""Trusted baseline revision enforcement."""

MAX_REVISION = 2**63 - 1


class RevisionError(Exception):
    """Raised when baseline revision requirements are violated."""


def validate_revision(revision):
    """Validate a revision within the supported integer range."""

    if type(revision) is not int:
        raise RevisionError("Invalid revision type")

    if not 1 <= revision <= MAX_REVISION:
        raise RevisionError("Revision outside supported range")

    return revision


def enforce_revision(submitted_revision, trusted_revision):
    """Require the independently authorized baseline revision."""

    submitted = validate_revision(submitted_revision)
    trusted = validate_revision(trusted_revision)

    if submitted < trusted:
        raise RevisionError("Baseline rollback detected")

    if submitted > trusted:
        raise RevisionError("Baseline revision not authorized")

    return submitted


def enforce_payload_digest(raw, trusted_digest):
    """Require the independently authorized payload digest."""

    import hashlib
    import hmac
    import re

    if type(raw) is not bytes or not raw:
        raise RevisionError("Invalid baseline payload")

    if type(trusted_digest) is not str or not re.fullmatch(
        r"[0-9a-f]{64}", trusted_digest
    ):
        raise RevisionError("Invalid trusted payload digest")

    actual_digest = hashlib.sha256(raw).hexdigest()

    if not hmac.compare_digest(actual_digest, trusted_digest):
        raise RevisionError("Unauthorized baseline payload")

    return actual_digest
