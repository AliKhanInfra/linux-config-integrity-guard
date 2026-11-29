"""Regression tests for protected trust-state validation."""

import copy
import unittest

from integrity_guard.trust_state import (
    TrustStateError,
    validate_trust_state,
    MAX_KEYS,
)


class TrustStateTests(unittest.TestCase):

    def setUp(self):
        self.data = {
            "version": 1,
            "host_id": "a" * 32,
            "target_path": "/etc/example/app.conf",
            "revision": 1,
            "payload_digest": "b" * 64,
            "authorized_keys": ["c" * 64],
            "revoked_keys": ["d" * 64],
        }

    def reject(self, field, value):
        data = copy.deepcopy(self.data)
        data[field] = value

        with self.assertRaises(TrustStateError):
            validate_trust_state(data)

    def test_valid_state(self):
        self.assertEqual(validate_trust_state(self.data), self.data)

    def test_invalid_object(self):
        with self.assertRaises(TrustStateError):
            validate_trust_state([])

    def test_missing_field(self):
        del self.data["revision"]
        with self.assertRaises(TrustStateError):
            validate_trust_state(self.data)

    def test_unexpected_field(self):
        self.reject("unexpected", True)

    def test_invalid_version(self):
        for value in (True, 0, 2, "1"):
            with self.subTest(value=value):
                self.reject("version", value)

    def test_invalid_host_identity(self):
        for value in ("invalid", "A" * 32, None):
            with self.subTest(value=value):
                self.reject("host_id", value)

    def test_relative_target_path(self):
        self.reject("target_path", "etc/app.conf")

    def test_noncanonical_target_paths(self):
        for value in (
            "/", "/etc//app.conf", "/etc/../app.conf",
            "/etc/./app.conf", "/etc/app.conf/",
        ):
            with self.subTest(value=value):
                self.reject("target_path", value)

    def test_control_characters(self):
        for character in ("\x00", "\n", "\t", "\x7f"):
            with self.subTest(character=character):
                self.reject("target_path", "/etc/" + character)

    def test_invalid_unicode(self):
        self.reject("target_path", "/etc/\ud800")

    def test_oversized_target_path(self):
        self.reject("target_path", "/" + "a" * 4095)

    def test_oversized_utf8_path(self):
        self.reject("target_path", "/" + "é" * 2048)

    def test_invalid_revision(self):
        for value in (True, 0, -1, "1", 2**63):
            with self.subTest(value=value):
                self.reject("revision", value)

    def test_maximum_revision(self):
        self.data["revision"] = 2**63 - 1
        validate_trust_state(self.data)

    def test_invalid_payload_digest(self):
        for value in ("invalid", "B" * 64, None):
            with self.subTest(value=value):
                self.reject("payload_digest", value)

    def test_invalid_key_collection(self):
        self.reject("authorized_keys", ("c" * 64,))

    def test_invalid_authorized_key(self):
        self.reject("authorized_keys", ["invalid"])

    def test_invalid_revoked_key(self):
        self.reject("revoked_keys", [None])

    def test_duplicate_authorized_keys(self):
        self.reject("authorized_keys", ["c" * 64] * 2)

    def test_duplicate_revoked_keys(self):
        self.reject("revoked_keys", ["d" * 64] * 2)

    def test_oversized_key_collection(self):
        self.reject(
            "authorized_keys",
            [format(i, "064x") for i in range(MAX_KEYS + 1)],
        )

    def test_empty_authorization(self):
        self.data["authorized_keys"] = []
        validate_trust_state(self.data)

    def test_overlapping_key_collections(self):
        self.data["revoked_keys"] = ["c" * 64]
        validate_trust_state(self.data)


if __name__ == "__main__":
    unittest.main()
