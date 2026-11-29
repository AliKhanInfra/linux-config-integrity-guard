"""Regression tests for canonical trust-state serialization."""

import json
import unittest

from integrity_guard.trust_state import (
    TrustStateError,
    serialize_trust_state,
    deserialize_trust_state,
    MAX_TRUST_STATE_BYTES,
    MAX_KEYS,
)


class TrustStateJSONTests(unittest.TestCase):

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
        self.raw = serialize_trust_state(self.data)

    def reject(self, raw):
        with self.assertRaises(TrustStateError):
            deserialize_trust_state(raw)

    def test_roundtrip(self):
        self.assertEqual(
            deserialize_trust_state(self.raw), self.data
        )

    def test_deterministic_serialization(self):
        reordered = dict(reversed(list(self.data.items())))
        self.assertEqual(
            serialize_trust_state(reordered), self.raw
        )

    def test_duplicate_json_key(self):
        self.reject(b'{"version":1,"version":1}')

    def test_malformed_json(self):
        self.reject(b'{"version":')

    def test_invalid_utf8(self):
        self.reject(b"\xff\xfe")

    def test_empty_payload(self):
        self.reject(b"")

    def test_oversized_payload(self):
        self.reject(b"x" * (MAX_TRUST_STATE_BYTES + 1))

    def test_invalid_payload_type(self):
        for value in ("{}", None, bytearray(self.raw)):
            with self.subTest(value=value):
                self.reject(value)

    def test_noncanonical_whitespace(self):
        self.reject(self.raw + b"\n")

    def test_noncanonical_key_order(self):
        raw = json.dumps(
            self.data, separators=(",", ":")
        ).encode("utf-8")
        self.reject(raw)

    def test_invalid_json_constants(self):
        for value in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(value=value):
                self.reject(b'{"revision":' + value + b"}")

    def test_unicode_target_path(self):
        self.data["target_path"] = "/etc/café/app.conf"
        raw = serialize_trust_state(self.data)
        self.assertEqual(
            deserialize_trust_state(raw), self.data
        )

    def test_invalid_schema_serialization(self):
        self.data["revision"] = False
        with self.assertRaises(TrustStateError):
            serialize_trust_state(self.data)

    def test_invalid_schema_deserialization(self):
        self.reject(b'{"version":1}')

    def test_maximum_key_collections(self):
        keys = [format(i, "064x") for i in range(MAX_KEYS)]
        self.data["authorized_keys"] = keys
        self.data["revoked_keys"] = keys
        raw = serialize_trust_state(self.data)
        self.assertEqual(
            deserialize_trust_state(raw), self.data
        )

    def test_key_list_order_preserved(self):
        self.data["authorized_keys"] = ["d" * 64, "c" * 64]
        raw = serialize_trust_state(self.data)
        self.assertEqual(
            deserialize_trust_state(raw)["authorized_keys"],
            self.data["authorized_keys"],
        )


if __name__ == "__main__":
    unittest.main()
