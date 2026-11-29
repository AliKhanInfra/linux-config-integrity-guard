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
