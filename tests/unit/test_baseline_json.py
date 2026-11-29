import unittest

from integrity_guard.baseline import (
    BaselineValidationError,
    MAX_BASELINE_BYTES,
    create_baseline,
    serialize_baseline,
    deserialize_baseline,
)


class BaselineJSONTests(unittest.TestCase):

    def setUp(self):
        self.baseline = create_baseline({
            "sha256": "a" * 64,
            "mode": "640",
            "uid": 1000,
            "gid": 1000,
            "size": 128,
        })

    def test_round_trip(self):
        encoded = serialize_baseline(self.baseline)
        self.assertEqual(
            deserialize_baseline(encoded), self.baseline
        )

    def test_deterministic_serialization(self):
        reordered = dict(reversed(list(self.baseline.items())))
        self.assertEqual(
            serialize_baseline(self.baseline),
            serialize_baseline(reordered),
        )

    def test_duplicate_top_level_key(self):
        raw = b'{"version":1,"version":2}'
        with self.assertRaisesRegex(
            BaselineValidationError, "Duplicate JSON key"
        ):
            deserialize_baseline(raw)

    def test_duplicate_nested_key(self):
        raw = serialize_baseline(self.baseline)
        raw = raw.replace(b'"uid":1000', b'"uid":1000,"uid":0')
        with self.assertRaisesRegex(
            BaselineValidationError, "Duplicate JSON key"
        ):
            deserialize_baseline(raw)

    def test_malformed_json(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline(b'{"version":')

    def test_invalid_utf8(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline(b'\xff\xfe')

    def test_oversized_baseline(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline(b"x" * (MAX_BASELINE_BYTES + 1))

    def test_empty_baseline(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline(b"")

    def test_non_bytes_input(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline("{}")

    def test_invalid_numeric_constants(self):
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(constant=constant):
                raw = serialize_baseline(self.baseline)
                raw = raw.replace(b'"size":128', b'"size":' + constant)
                with self.assertRaisesRegex(
                    BaselineValidationError, "Invalid JSON constant"
                ):
                    deserialize_baseline(raw)

    def test_invalid_schema_after_parsing(self):
        with self.assertRaises(BaselineValidationError):
            deserialize_baseline(b'{"version":1}')

    def test_invalid_schema_before_serialization(self):
        with self.assertRaises(BaselineValidationError):
            serialize_baseline({"version": 1})


if __name__ == "__main__":
    unittest.main()
