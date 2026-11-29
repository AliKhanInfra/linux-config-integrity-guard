# Linux Configuration Integrity Guard — Threat Model

## Security Objectives

- Detect unauthorized configuration changes.
- Detect permission and ownership drift.
- Protect baseline integrity and authenticity.
- Prevent unauthorized baseline replacement.
- Minimize filesystem race conditions.
- Preserve monitored files during verification.
- Fail securely when integrity cannot be established.

## Threat Scenarios

- Unauthorized configuration modification.
- Baseline corruption or replacement.
- Symbolic link manipulation.
- Concurrent filesystem modification.
- Insecure directory permissions.
- Interrupted writes and storage failures.
- Unauthorized recovery operations.

## Trust Boundaries

- Operating system and kernel.
- Authorized administrative identity.
- Baseline storage and authentication.
- Monitored filesystem.
- Runtime environment and dependencies.

## Security Acceptance Criteria

- Consistent file-descriptor-based fingerprinting.
- Strict baseline schema validation.
- Secure filesystem traversal.
- Atomic and durable baseline publication.
- Predictable operational exit codes.
- Structured audit events.
- Automated regression and adversarial testing.
- No unauthorized modification of monitored files.

## Known Security Boundaries

A compromised kernel or unrestricted root attacker cannot
be reliably contained by a host-local integrity utility.

Baseline authentication requires an independently protected
trust anchor to resist same-user or privileged tampering.

## Architecture Status

Python standard-library implementation is under evaluation.
The existing Bash release remains unchanged.

Production readiness requires documented security testing,
operational validation, and independent review.
