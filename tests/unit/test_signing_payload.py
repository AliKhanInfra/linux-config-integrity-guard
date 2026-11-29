import unittest

from integrity_guard.baseline import create_baseline
from integrity_guard.authenticated_baseline import (
    signing_payload,
    serialize_authenticated_baseline,
)


class SigningPayloadTests(unittest.TestCase):

    def setUp(self):
        self.data = {
            "version": 1,
            "host_id": "a" * 32,
            "target_path": "/etc/example/app.conf",
            "revision": 1,
            "key_id": "b" * 64,
            "baseline": create_baseline({
                "sha256": "c" * 64,
                "mode": "640",
                "uid": 1000,
                "gid": 1000,
                "size": 128,
            }),
        }

    def test_exact_signing_context(self):
        expected = (
            b"linux-config-integrity-guard:"
            b"authenticated-baseline:v1\x00"
        )

        self.assertEqual(
            signing_payload(self.data),
            expected + serialize_authenticated_baseline(self.data),
        )

    def test_deterministic_signing_payload(self):
        reordered = dict(reversed(list(self.data.items())))

        self.assertEqual(
            signing_payload(self.data),
            signing_payload(reordered),
        )

    def test_revision_changes_signing_payload(self):
        original = signing_payload(self.data)
        self.data["revision"] = 2

        self.assertNotEqual(
            original,
            signing_payload(self.data),
        )


if __name__ == "__main__":
    unittest.main()
