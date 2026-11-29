import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from integrity_guard.baseline import create_baseline
from integrity_guard.authenticated_baseline import signing_payload
from integrity_guard.signature import (
    SignatureVerificationError,
    public_key_id,
    verify_signature,
)


class SignatureTests(unittest.TestCase):

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.directory = Path(self.workspace.name)

        self.private_key = self.directory / "private.pem"
        self.public_key = self.generate_key("private")

        self.data = {
            "version": 1,
            "host_id": "a" * 32,
            "target_path": "/etc/example/app.conf",
            "revision": 1,
            "key_id": public_key_id(self.public_key),
            "baseline": create_baseline({
                "sha256": "c" * 64,
                "mode": "640",
                "uid": 1000,
                "gid": 1000,
                "size": 128,
            }),
        }

        self.signature = self.sign(signing_payload(self.data))

    def openssl(self, *arguments):
        return subprocess.run(
            ["/usr/bin/openssl", *arguments],
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout

    def generate_key(self, name):
        private = self.directory / (name + ".pem")

        self.openssl(
            "genpkey", "-algorithm", "ED25519",
            "-out", str(private),
        )

        private.chmod(0o600)

        return self.openssl(
            "pkey", "-in", str(private),
            "-pubout", "-outform", "DER",
        )

    def sign(self, payload):
        payload_file = self.directory / "payload.bin"
        payload_file.write_bytes(payload)

        return self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", str(self.private_key),
            "-in", str(payload_file),
        )

    def reject(self, data, signature, public_key):
        with self.assertRaises(SignatureVerificationError):
            verify_signature(data, signature, public_key)

    def test_valid_signature(self):
        self.assertTrue(
            verify_signature(
                self.data, self.signature, self.public_key
            )
        )

    def test_key_identity(self):
        self.assertEqual(
            public_key_id(self.public_key),
            hashlib.sha256(self.public_key).hexdigest(),
        )

    def test_tampered_content(self):
        modified = copy.deepcopy(self.data)
        modified["baseline"]["fingerprint"]["sha256"] = "d" * 64
        self.reject(modified, self.signature, self.public_key)

    def test_tampered_permissions(self):
        modified = copy.deepcopy(self.data)
        modified["baseline"]["fingerprint"]["mode"] = "777"
        self.reject(modified, self.signature, self.public_key)

    def test_tampered_host_identity(self):
        self.data["host_id"] = "d" * 32
        self.reject(self.data, self.signature, self.public_key)

    def test_tampered_target_path(self):
        self.data["target_path"] = "/etc/other.conf"
        self.reject(self.data, self.signature, self.public_key)

    def test_tampered_revision(self):
        self.data["revision"] = 2
        self.reject(self.data, self.signature, self.public_key)

    def test_wrong_public_key(self):
        other_key = self.generate_key("other")
        self.reject(self.data, self.signature, other_key)

    def test_wrong_key_with_matching_identity(self):
        other_key = self.generate_key("other")
        self.data["key_id"] = public_key_id(other_key)
        self.reject(self.data, self.signature, other_key)

    def test_corrupted_signature(self):
        corrupted = bytes(
            [self.signature[0] ^ 1]
        ) + self.signature[1:]

        self.reject(self.data, corrupted, self.public_key)

    def test_invalid_signature_length(self):
        self.reject(self.data, b"x" * 63, self.public_key)

    def test_invalid_public_key(self):
        self.reject(self.data, self.signature, b"x" * 44)

    def test_invalid_payload_schema(self):
        self.data["revision"] = 0
        self.reject(self.data, self.signature, self.public_key)

    def test_wrong_signing_context(self):
        signature = self.sign(b"unrelated-protocol")
        self.reject(self.data, signature, self.public_key)

    def test_verification_timeout(self):
        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired("openssl", 10),
        ):
            self.reject(self.data, self.signature, self.public_key)

    def test_verification_engine_unavailable(self):
        with patch(
            "subprocess.run",
            side_effect=FileNotFoundError("openssl"),
        ):
            self.reject(self.data, self.signature, self.public_key)


if __name__ == "__main__":
    unittest.main()
