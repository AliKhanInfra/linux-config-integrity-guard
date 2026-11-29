# Cryptographic Architecture

## Objective

Protect baseline authenticity, integrity, and target identity
through independently verifiable digital signatures.

## Proposed Architecture

- SHA-256 for configuration content fingerprinting.
- Ed25519 for baseline digital signatures.
- Deterministic serialization of authenticated baseline data.
- Explicit binding to host identity and configuration path.
- Private signing keys isolated from verification agents.
- Public keys distributed through a trusted mechanism.
- Fail-closed behavior when signature verification fails.

## Local Cryptographic Validation

Environment:
- Ubuntu Linux
- OpenSSL 3.0.13
- OpenSSL default provider

Validated operations:
- Ed25519 private key generation.
- Private key permissions restricted to 0600.
- Public key derivation.
- Digital signature generation.
- Successful public key verification.
- Rejection of modified signed content.
- Successful verification after content restoration.
- Signature length confirmed as 64 bytes.

Experimental keys were removed after validation.

## Trust Boundaries

Verification agents must not possess private signing keys.

Public key integrity must be independently protected.

Digital signatures alone cannot prevent replay of older
valid baselines or compromise of the verification runtime.

## Outstanding Requirements

- Authenticated baseline schema.
- Host and configuration identity binding.
- Signature verification implementation.
- Trusted baseline version tracking.
- Key rotation and revocation.
- Independent trust-anchor management.
- RHEL compatibility and FIPS evaluation.
- Adversarial cryptographic regression testing.
- Independent security review.

## Implementation Status

Cryptographic primitive validation completed.

Application integration and production key management
remain pending.

Production readiness has not been established.
