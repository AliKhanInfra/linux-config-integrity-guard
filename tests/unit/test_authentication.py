import copy
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from integrity_guard.authentication import (
    authenticate_baseline,
    AuthenticationError,
)
from integrity_guard.authenticated_baseline import (
    serialize_authenticated_baseline,
    signing_payload,
)
from integrity_guard.signature import public_key_id
from integrity_guard.trust_policy import TrustPolicy


class AuthenticationTests(unittest.TestCase):

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

        private = self.root / "private.pem"
        public = self.root / "public.der"

        subprocess.run(
            ["/usr/bin/openssl", "genpkey",
             "-algorithm", "ED25519", "-out", str(private)],
            check=True,
            capture_output=True,
        )

        private.chmod(0o600)

        subprocess.run(
            ["/usr/bin/openssl", "pkey",
             "-in", str(private), "-pubout",
             "-outform", "DER", "-out", str(public)],
            check=True,
            capture_output=True,
        )

        public.chmod(0o600)

        self.key_id = public_key_id(public.read_bytes())
        self.host_id = "a" * 32
        self.target = "/etc/example/app.conf"
        self.authorized = {self.key_id: str(public)}
        self.policy = TrustPolicy(self.authorized)

        self.data = {
            "version": 1,
            "host_id": self.host_id,
            "target_path": self.target,
            "revision": 1,
            "key_id": self.key_id,
            "baseline": {
                "version": 1,
                "fingerprint": {
                    "sha256": "b" * 64,
                    "mode": "640",
                    "uid": 1000,
                    "gid": 1000,
                    "size": 128,
                },
            },
        }

        payload = self.root / "payload.bin"
        signature = self.root / "signature.bin"

        payload.write_bytes(signing_payload(self.data))

        subprocess.run(
            ["/usr/bin/openssl", "pkeyutl",
             "-sign", "-rawin", "-inkey", str(private),
             "-in", str(payload), "-out", str(signature)],
            check=True,
            capture_output=True,
        )

        self.signature = signature.read_bytes()
        self.raw = serialize_authenticated_baseline(self.data)

    def authenticate(self, **overrides):
        arguments = {
            "raw": self.raw,
            "signature": self.signature,
            "policy": self.policy,
            "expected_host_id": self.host_id,
            "expected_target_path": self.target,
            "trusted_uid": os.geteuid(),
        }

        arguments.update(overrides)
        return authenticate_baseline(**arguments)

    def test_valid_authentication(self):
        self.assertEqual(self.authenticate(), self.data)

    def test_wrong_host(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(expected_host_id="c" * 32)

    def test_wrong_target(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(expected_target_path="/etc/other.conf")

    def test_revoked_key(self):
        policy = TrustPolicy(
            self.authorized, [self.key_id]
        )

        with self.assertRaises(AuthenticationError):
            self.authenticate(policy=policy)

    def test_unknown_key(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(policy=TrustPolicy({}))

    def test_tampered_fingerprint(self):
        modified = copy.deepcopy(self.data)
        modified["baseline"]["fingerprint"]["mode"] = "777"

        with self.assertRaises(AuthenticationError):
            self.authenticate(
                raw=serialize_authenticated_baseline(modified)
            )

    def test_tampered_revision(self):
        modified = copy.deepcopy(self.data)
        modified["revision"] = 2

        with self.assertRaises(AuthenticationError):
            self.authenticate(
                raw=serialize_authenticated_baseline(modified)
            )

    def test_corrupted_signature(self):
        modified = bytearray(self.signature)
        modified[0] ^= 1

        with self.assertRaises(AuthenticationError):
            self.authenticate(signature=bytes(modified))

    def test_noncanonical_payload(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(raw=self.raw + b"\n")

    def test_malformed_payload(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(raw=b"{invalid}")

    def test_invalid_policy(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(policy=None)

    def test_insecure_public_key(self):
        public = self.root / "public.der"
        public.chmod(0o666)

        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_missing_public_key(self):
        (self.root / "public.der").unlink()

        with self.assertRaises(AuthenticationError):
            self.authenticate()


    def authenticate_current(self, **overrides):
        import hashlib
        from integrity_guard.authentication import (
            authenticate_current_baseline,
        )

        arguments = {
            "raw": self.raw,
            "signature": self.signature,
            "policy": self.policy,
            "expected_host_id": self.host_id,
            "expected_target_path": self.target,
            "trusted_revision": 1,
            "trusted_digest": hashlib.sha256(self.raw).hexdigest(),
            "trusted_uid": os.geteuid(),
        }

        arguments.update(overrides)
        return authenticate_current_baseline(**arguments)

    def test_current_baseline_accepted(self):
        self.assertEqual(
            self.authenticate_current(),
            self.data,
        )

    def test_valid_signed_rollback_rejected(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(trusted_revision=2)

    def test_invalid_trusted_revision_rejected(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(trusted_revision=True)

    def test_unauthorized_digest_rejected(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(trusted_digest="0" * 64)

    def test_missing_trusted_digest_rejected(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(trusted_digest=None)

    def test_current_baseline_revoked_key(self):
        policy = TrustPolicy(
            self.authorized, [self.key_id]
        )

        with self.assertRaises(AuthenticationError):
            self.authenticate_current(policy=policy)

    def test_current_baseline_invalid_signature(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(signature=b"0" * 64)

    def test_current_baseline_wrong_host(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(expected_host_id="c" * 32)

    def test_current_baseline_wrong_target(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate_current(
                expected_target_path="/etc/unauthorized.conf"
            )


    def sign_alternative(self, data):
        payload = self.root / "alternative.bin"
        signature = self.root / "alternative.sig"
        private = self.root / "private.pem"

        payload.write_bytes(signing_payload(data))

        subprocess.run(
            ["/usr/bin/openssl", "pkeyutl",
             "-sign", "-rawin", "-inkey", str(private),
             "-in", str(payload), "-out", str(signature)],
            check=True,
            capture_output=True,
            timeout=10,
        )

        return (
            serialize_authenticated_baseline(data),
            signature.read_bytes(),
        )

    def test_signed_same_revision_substitution(self):
        modified = copy.deepcopy(self.data)
        modified["baseline"]["fingerprint"]["mode"] = "777"

        raw, signature = self.sign_alternative(modified)

        self.assertEqual(
            self.authenticate(raw=raw, signature=signature),
            modified,
        )

        with self.assertRaisesRegex(
            AuthenticationError, "freshness or authorization"
        ):
            self.authenticate_current(
                raw=raw, signature=signature
            )

    def test_signed_unauthorized_future_revision(self):
        import hashlib

        modified = copy.deepcopy(self.data)
        modified["revision"] = 2

        raw, signature = self.sign_alternative(modified)

        self.assertEqual(
            self.authenticate(raw=raw, signature=signature),
            modified,
        )

        with self.assertRaisesRegex(
            AuthenticationError, "freshness or authorization"
        ):
            self.authenticate_current(
                raw=raw,
                signature=signature,
                trusted_digest=hashlib.sha256(raw).hexdigest(),
            )

    def test_independently_authorized_revision_upgrade(self):
        import hashlib

        modified = copy.deepcopy(self.data)
        modified["revision"] = 2

        raw, signature = self.sign_alternative(modified)

        self.assertEqual(
            self.authenticate_current(
                raw=raw,
                signature=signature,
                trusted_revision=2,
                trusted_digest=hashlib.sha256(raw).hexdigest(),
            ),
            modified,
        )


if __name__ == "__main__":
    unittest.main()


class ProtectedAuthenticationTests(unittest.TestCase):

    def setUp(self):
        import hashlib

        fixture = AuthenticationTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture

        self.state = {
            "version": 1,
            "host_id": fixture.host_id,
            "target_path": fixture.target,
            "revision": 1,
            "payload_digest": hashlib.sha256(fixture.raw).hexdigest(),
            "authorized_keys": [fixture.key_id],
            "revoked_keys": [],
        }

    def authenticate(self, **overrides):
        from unittest.mock import patch
        from integrity_guard.authentication import (
            authenticate_protected_baseline,
        )

        fixture = self.fixture

        arguments = {
            "raw": fixture.raw,
            "signature": fixture.signature,
            "trust_directory": "/etc/integrity-guard/trust",
            "trust_filename": "authorization.json",
            "key_directory": "/etc/integrity-guard/keys",
            "expected_host_id": fixture.host_id,
            "expected_target_path": fixture.target,
        }

        arguments.update(overrides)

        with patch(
            "integrity_guard.trust_state_storage.load_trust_state",
            return_value=self.state,
        ), patch(
            "integrity_guard.trust_policy.load_trusted_key",
            return_value=(fixture.root / "public.der").read_bytes(),
        ):
            return authenticate_protected_baseline(**arguments)

    def test_valid_protected_authentication(self):
        self.assertEqual(self.authenticate(), self.fixture.data)

    def test_trust_state_host_mismatch(self):
        self.state["host_id"] = "c" * 32
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_trust_state_target_mismatch(self):
        self.state["target_path"] = "/etc/other.conf"
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_unauthorized_key(self):
        self.state["authorized_keys"] = []
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_revoked_key(self):
        self.state["revoked_keys"] = [self.fixture.key_id]
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_rollback_rejected(self):
        self.state["revision"] = 2
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_unauthorized_digest(self):
        self.state["payload_digest"] = "0" * 64
        with self.assertRaises(AuthenticationError):
            self.authenticate()

    def test_invalid_signature(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(signature=b"0" * 64)

    def test_invalid_key_directory(self):
        with self.assertRaises(AuthenticationError):
            self.authenticate(key_directory="relative/keys")

    def test_signed_unauthorized_substitution(self):
        modified = copy.deepcopy(self.fixture.data)
        modified["baseline"]["fingerprint"]["mode"] = "777"

        raw, signature = self.fixture.sign_alternative(modified)

        with self.assertRaisesRegex(
            AuthenticationError, "freshness or authorization"
        ):
            self.authenticate(raw=raw, signature=signature)

    def test_protected_state_loading_failure(self):
        from unittest.mock import patch
        from integrity_guard.trust_state import TrustStateError
        from integrity_guard.authentication import (
            authenticate_protected_baseline,
        )

        fixture = self.fixture

        for reason in (
            "Missing authorization record",
            "Malformed authorization record",
            "Insecure file permissions",
            "Untrusted file ownership",
            "Trust state changed during read",
            "Protected trust-state loading failed",
        ):
            with self.subTest(reason=reason):
                with patch(
                    "integrity_guard.trust_state_storage.load_trust_state",
                    side_effect=TrustStateError(reason),
                ), patch(
                    "integrity_guard.trust_policy.load_trusted_key",
                ) as key_loader:
                    with self.assertRaisesRegex(
                        AuthenticationError,
                        "Protected baseline authentication failed",
                    ):
                        authenticate_protected_baseline(
                            raw=fixture.raw,
                            signature=fixture.signature,
                            trust_directory="/etc/integrity-guard/trust",
                            trust_filename="authorization.json",
                            key_directory="/etc/integrity-guard/keys",
                            expected_host_id=fixture.host_id,
                            expected_target_path=fixture.target,
                        )

                    key_loader.assert_not_called()

    def test_mandatory_protected_key_resolution(self):
        from unittest.mock import patch
        from integrity_guard.authentication import (
            authenticate_protected_baseline,
        )

        fixture = self.fixture

        with patch(
            "integrity_guard.trust_state_storage.load_trust_state",
            return_value=self.state,
        ), patch(
            "integrity_guard.trust_policy.load_trusted_key",
            return_value=(fixture.root / "public.der").read_bytes(),
        ) as key_loader:
            result = authenticate_protected_baseline(
                raw=fixture.raw,
                signature=fixture.signature,
                trust_directory="/etc/integrity-guard/trust",
                trust_filename="authorization.json",
                key_directory="/etc/integrity-guard/keys",
                expected_host_id=fixture.host_id,
                expected_target_path=fixture.target,
            )

        self.assertEqual(result, fixture.data)

        key_loader.assert_called_once_with(
            "/etc/integrity-guard/keys/" + fixture.key_id + ".der",
            fixture.key_id,
            trusted_uid=0,
            protected=True,
        )

    def test_protected_key_loading_failure(self):
        from unittest.mock import patch
        from integrity_guard.trust_store import TrustStoreError
        from integrity_guard.authentication import (
            authenticate_protected_baseline,
        )

        fixture = self.fixture

        with patch(
            "integrity_guard.trust_state_storage.load_trust_state",
            return_value=self.state,
        ), patch(
            "integrity_guard.trust_policy.load_trusted_key",
            side_effect=TrustStoreError("Protected key unavailable"),
        ), patch(
            "integrity_guard.authentication.verify_signature",
        ) as verifier:
            with self.assertRaises(AuthenticationError):
                authenticate_protected_baseline(
                    raw=fixture.raw,
                    signature=fixture.signature,
                    trust_directory="/etc/integrity-guard/trust",
                    trust_filename="authorization.json",
                    key_directory="/etc/integrity-guard/keys",
                    expected_host_id=fixture.host_id,
                    expected_target_path=fixture.target,
                )

            verifier.assert_not_called()
