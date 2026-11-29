import json
import unittest

from integrity_guard.baseline import (
    BaselineValidationError,
    create_baseline,
)
from integrity_guard.authenticated_baseline import (
    MAX_AUTHENTICATED_BYTES,
    serialize_authenticated_baseline,
    deserialize_authenticated_baseline,
)


class AuthenticatedJSONTests(unittest.TestCase):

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

    def serialize(self):
        return serialize_authenticated_baseline(self.data)

    def reject(self, raw):
        with self.assertRaises(BaselineValidationError):
            deserialize_authenticated_baseline(raw)

    def test_round_trip(self):
        self.assertEqual(
            deserialize_authenticated_baseline(self.serialize()),
            self.data,
        )

    def test_deterministic_serialization(self):
        reordered = dict(reversed(list(self.data.items())))

        self.assertEqual(
            self.serialize(),
            serialize_authenticated_baseline(reordered),
        )

    def test_duplicate_key(self):
        raw = self.serialize()
        self.reject(b'{"version":1,' + raw[1:])

    def test_duplicate_nested_key(self):
        raw = self.serialize().replace(
            b'"uid":1000', b'"uid":1000,"uid":1000'
        )
        self.reject(raw)

    def test_invalid_utf8(self):
        self.reject(b"\xff\xfe")

    def test_malformed_json(self):
        self.reject(b'{"version":')

    def test_empty_payload(self):
        self.reject(b"")

    def test_oversized_payload(self):
        self.reject(b"x" * (MAX_AUTHENTICATED_BYTES + 1))

    def test_non_bytes_input(self):
        self.reject("{}")

    def test_noncanonical_whitespace(self):
        self.reject(self.serialize() + b"\n")

    def test_noncanonical_key_order(self):
        self.reject(json.dumps(self.data).encode("utf-8"))

    def test_invalid_numeric_constant(self):
        self.reject(b'{"revision":NaN}')

    def test_unicode_path_round_trip(self):
        self.data["target_path"] = "/etc/caf\u00e9.conf"

        self.assertEqual(
            deserialize_authenticated_baseline(self.serialize()),
            self.data,
        )

    def test_oversized_utf8_path(self):
        self.data["target_path"] = "/" + "\u00e9" * 2048

        with self.assertRaises(BaselineValidationError):
            self.serialize()

    def test_invalid_unicode_surrogate(self):
        self.data["target_path"] = "/etc/\ud800.conf"

        with self.assertRaises(BaselineValidationError):
            self.serialize()

    def test_invalid_schema(self):
        self.data["revision"] = 0

        with self.assertRaises(BaselineValidationError):
            self.serialize()


if __name__ == "__main__":
    unittest.main()
