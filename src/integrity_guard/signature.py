"""Ed25519 signature verification primitives."""

import hashlib

from .baseline import BaselineValidationError


ED25519_SIGNATURE_BYTES = 64

ED25519_SPKI_PREFIX = bytes.fromhex(
    "302a300506032b6570032100"
)


class SignatureVerificationError(Exception):
    """Raised when signature verification fails."""


def public_key_id(public_key):
    """Validate Ed25519 DER public key and derive its identity."""

    if type(public_key) is not bytes:
        raise SignatureVerificationError("Expected public key bytes")

    if len(public_key) != 44:
        raise SignatureVerificationError("Invalid public key length")

    if not public_key.startswith(ED25519_SPKI_PREFIX):
        raise SignatureVerificationError("Expected Ed25519 public key")

    return hashlib.sha256(public_key).hexdigest()


def validate_signature(signature):
    """Enforce the Ed25519 signature representation."""

    if type(signature) is not bytes:
        raise SignatureVerificationError("Expected signature bytes")

    if len(signature) != ED25519_SIGNATURE_BYTES:
        raise SignatureVerificationError("Invalid signature length")


def verify_signature(data, signature, public_key):
    """Verify an authenticated baseline using an Ed25519 public key."""

    import hmac
    import subprocess
    import tempfile
    from pathlib import Path

    from .authenticated_baseline import signing_payload

    validate_signature(signature)
    key_id = public_key_id(public_key)

    try:
        payload = signing_payload(data)
    except BaselineValidationError as error:
        raise SignatureVerificationError(
            "Invalid signed payload"
        ) from error

    if not hmac.compare_digest(data["key_id"], key_id):
        raise SignatureVerificationError("Signing key identity mismatch")

    try:
        with tempfile.TemporaryDirectory(
            prefix="integrity-verify-", dir="/tmp"
        ) as directory:

            workspace = Path(directory)

            key_file = workspace / "public.der"
            payload_file = workspace / "payload.bin"
            signature_file = workspace / "signature.bin"

            key_file.write_bytes(public_key)
            payload_file.write_bytes(payload)
            signature_file.write_bytes(signature)

            result = subprocess.run(
                [
                    "/usr/bin/openssl",
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-keyform", "DER",
                    "-inkey", str(key_file),
                    "-in", str(payload_file),
                    "-sigfile", str(signature_file),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
                env={
                    "PATH": "/usr/bin:/bin",
                    "LC_ALL": "C",
                    "OPENSSL_CONF": "/dev/null",
                },
            )

            if result.returncode != 0:
                raise SignatureVerificationError(
                    "Cryptographic verification failed"
                )

    except (OSError, subprocess.SubprocessError) as error:
        raise SignatureVerificationError(
            "Verification engine failure"
        ) from error

    return True
