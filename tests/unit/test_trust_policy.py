import unittest
from unittest.mock import patch

from integrity_guard.trust_policy import TrustPolicy
from integrity_guard.trust_store import TrustStoreError


class TrustPolicyTests(unittest.TestCase):

    def setUp(self):
        self.key_id = "a" * 64
        self.other_id = "b" * 64
        self.path = "/etc/integrity-guard/keys/public.der"
        self.authorized = {self.key_id: self.path}

    @patch("integrity_guard.trust_policy.load_trusted_key")
    def test_authorized_key(self, loader):
        loader.return_value = b"trusted-key"
        policy = TrustPolicy(self.authorized)

        self.assertEqual(
            policy.resolve(self.key_id),
            b"trusted-key",
        )

        loader.assert_called_once_with(
            self.path, self.key_id, trusted_uid=0
        )

    @patch("integrity_guard.trust_policy.load_trusted_key")
    def test_unknown_key(self, loader):
        policy = TrustPolicy(self.authorized)

        with self.assertRaises(TrustStoreError):
            policy.resolve(self.other_id)

        loader.assert_not_called()

    @patch("integrity_guard.trust_policy.load_trusted_key")
    def test_revocation_precedence(self, loader):
        policy = TrustPolicy(
            self.authorized, [self.key_id]
        )

        with self.assertRaisesRegex(
            TrustStoreError, "revoked"
        ):
            policy.resolve(self.key_id)

        loader.assert_not_called()

    def test_revoked_unknown_key(self):
        policy = TrustPolicy(
            self.authorized, [self.other_id]
        )

        with self.assertRaisesRegex(
            TrustStoreError, "revoked"
        ):
            policy.resolve(self.other_id)

    def test_invalid_authorized_mapping(self):
        for value in (None, [], "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(TrustStoreError):
                    TrustPolicy(value)

    def test_invalid_revocation_collection(self):
        for value in (None, 123, "invalid", {}):
            with self.subTest(value=value):
                with self.assertRaises(TrustStoreError):
                    TrustPolicy(self.authorized, value)

    def test_invalid_revocation_member(self):
        for value in (123, None, [], {}):
            with self.subTest(value=value):
                with self.assertRaises(TrustStoreError):
                    TrustPolicy(self.authorized, [value])

    def test_invalid_authorized_identity(self):
        with self.assertRaises(TrustStoreError):
            TrustPolicy({"invalid": self.path})

    def test_invalid_revoked_identity(self):
        with self.assertRaises(TrustStoreError):
            TrustPolicy(self.authorized, ["invalid"])

    def test_relative_key_path(self):
        with self.assertRaises(TrustStoreError):
            TrustPolicy({self.key_id: "public.der"})

    def test_invalid_key_path_type(self):
        with self.assertRaises(TrustStoreError):
            TrustPolicy({self.key_id: None})

    def test_invalid_requested_identity(self):
        policy = TrustPolicy(self.authorized)

        with self.assertRaises(TrustStoreError):
            policy.resolve("../invalid")

    @patch("integrity_guard.trust_policy.load_trusted_key")
    def test_authorized_mapping_isolation(self, loader):
        policy = TrustPolicy(self.authorized)
        self.authorized.clear()

        policy.resolve(self.key_id)

        loader.assert_called_once_with(
            self.path, self.key_id, trusted_uid=0
        )

    def test_revocation_collection_isolation(self):
        revoked = [self.key_id]
        policy = TrustPolicy(self.authorized, revoked)
        revoked.clear()

        with self.assertRaisesRegex(
            TrustStoreError, "revoked"
        ):
            policy.resolve(self.key_id)

    @patch("integrity_guard.trust_policy.load_trusted_key")
    def test_key_loading_failure(self, loader):
        loader.side_effect = TrustStoreError("Loading failed")
        policy = TrustPolicy(self.authorized)

        with self.assertRaises(TrustStoreError):
            policy.resolve(self.key_id)


if __name__ == "__main__":
    unittest.main()


class ProtectedTrustPolicyTests(unittest.TestCase):

    def setUp(self):
        from integrity_guard.trust_policy import ProtectedTrustPolicy

        self.key_id = "a" * 64
        self.path = "/etc/integrity-guard/keys/" + self.key_id + ".der"
        self.policy = ProtectedTrustPolicy({
            self.key_id: self.path,
        })

    def test_protected_resolution(self):
        from unittest.mock import patch

        with patch(
            "integrity_guard.trust_policy.load_trusted_key",
            return_value=b"public-key",
        ) as loader:
            self.assertEqual(
                self.policy.resolve(self.key_id),
                b"public-key",
            )
            loader.assert_called_once_with(
                self.path,
                self.key_id,
                trusted_uid=0,
                protected=True,
            )

    def test_nonroot_ownership_rejected(self):
        for uid in (1000, -1, False, None):
            with self.subTest(uid=uid):
                with self.assertRaises(TrustStoreError):
                    self.policy.resolve(self.key_id, trusted_uid=uid)

    def test_unauthorized_key_rejected(self):
        with self.assertRaises(TrustStoreError):
            self.policy.resolve("b" * 64)

    def test_invalid_key_identity(self):
        with self.assertRaises(TrustStoreError):
            self.policy.resolve("../invalid")

    def test_revocation_precedence(self):
        from integrity_guard.trust_policy import ProtectedTrustPolicy

        policy = ProtectedTrustPolicy(
            {self.key_id: self.path},
            revoked_keys=[self.key_id],
        )

        with self.assertRaisesRegex(TrustStoreError, "revoked"):
            policy.resolve(self.key_id)
