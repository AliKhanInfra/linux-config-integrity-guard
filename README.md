# Linux Configuration Integrity Guard

[![Integrity Guard CI](https://github.com/AliKhanInfra/linux-config-integrity-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/AliKhanInfra/linux-config-integrity-guard/actions/workflows/ci.yml)

A lightweight Bash-based utility for Linux configuration integrity
verification, permission auditing, and configuration drift detection.

## Features

- SHA-256 content integrity verification
- File permission drift detection
- UID and GID ownership drift detection
- Atomic baseline publication
- Concurrent snapshot overwrite protection
- Baseline directory and file security validation
- Explicit checksum and metadata failure handling
- File metadata inspection
- Baseline overwrite prevention
- Symbolic link rejection
- Meaningful command exit statuses
- Automated regression testing
- GitHub Actions continuous integration

## Requirements

- Linux
- Bash 4+
- GNU coreutils
- ShellCheck for development validation

## Usage

Create a trusted baseline:

    ./bin/integrity-guard snapshot examples/app.conf

Verify configuration integrity:

    ./bin/integrity-guard verify examples/app.conf

Inspect file metadata:

    ./bin/integrity-guard inspect examples/app.conf

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Successful operation |
| 1 | Configuration drift detected during verification |
| 2 | Invalid input or baseline error |

Unexpected system failures may return other exit codes.

## Testing

    shellcheck bin/integrity-guard tests/test-integrity-guard.sh
    ./tests/test-integrity-guard.sh

The regression suite covers 26 test cases, including:

- Content and permission drift
- Simulated ownership drift
- Concurrent baseline creation
- Insecure baseline storage
- Symbolic link rejection
- Simulated checksum failures

Tests run without elevated privileges in isolated temporary directories.

## Security Considerations

Baselines must be created from trusted configurations and stored
in a protected directory.

The state directory must have mode 700.
Baseline files must have mode 600.
Both must belong to the effective user.

The default state directory is ~/.local/state/integrity-guard.
Override it using the INTEGRITY_STATE_DIR environment variable.

Ownership drift is tested through simulation rather than privileged
ownership changes. Parent directories must be trusted.

The utility detects content and permission changes but does not
prevent unauthorized modifications.

It is not designed to withstand privileged attackers or concurrent
malicious filesystem changes.

## Project Status

Initial release candidate with 26 passing local regression tests.
Bash syntax validation and ShellCheck completed successfully.
All 26 regression tests also passed on a GitHub-hosted Linux runner.
Recovery currently requires manual restoration from a trusted backup.

## Roadmap

- Verified backup and recovery operations
- Expanded filesystem race protection
- Structured audit logging
- Expanded regression coverage

## Engineering Principles

Evidence before modification.
Verification before deployment.
Reproducibility before automation.
