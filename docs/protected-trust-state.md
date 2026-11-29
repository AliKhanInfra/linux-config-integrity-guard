# Protected Trust-State Architecture

## Objective

Establish independent authorization of authenticated
configuration baselines.

## Separation of Authority

- Signing authority creates signed baselines.
- Administrative authority authorizes exact baselines.
- Verification service validates authorized baselines.
- Verification service cannot modify its trust state.

## Trusted Authorization State

Each authorization record binds:

- Schema version.
- Host identity.
- Canonical target path.
- Authorized baseline revision.
- Exact SHA-256 payload digest.
- Authorized signing key identities.
- Revoked signing key identities.

## Proposed Deployment Locations

Baseline storage:
  /var/lib/integrity-guard/

Protected authorization state:
  /etc/integrity-guard/trust/

Trusted public keys:
  /etc/integrity-guard/keys/

Private signing keys remain outside the verification host.

## Filesystem Security Requirements

- Descriptor-based filesystem traversal.
- Reject symbolic links.
- Validate ownership throughout the protected path.
- Reject group-writable and world-writable directories.
- Validate file type, permissions and link count.
- Enforce bounded reads and strict schema validation.
- Detect concurrent modification.
- Fail closed when authorization cannot be established.

## Authorization Updates

- Updates require independent administrative authority.
- Publication must be atomic and durable.
- Unauthorized revision changes must be rejected.
- Authorization changes must generate audit events.
- Revocation must take precedence over authorization.

## Security Boundaries

Local filesystem permissions do not prevent unrestricted
root access or privileged rollback.

Resistance to privileged rollback requires an independent
trusted freshness mechanism.

That mechanism remains an outstanding design requirement.

## Development Constraints

Development remains isolated within the repository.
No production directories or privileges will be modified.
Existing Bash and Python functionality must remain intact.

## Acceptance Criteria

- Unauthorized trust-state modification is rejected.
- Malformed authorization records are rejected.
- Insecure filesystem paths are rejected.
- Missing authorization state causes verification failure.
- Existing regression tests continue to pass.
- New security requirements receive dedicated tests.

## Status

Proposed architecture under development.
Production readiness has not been established.
