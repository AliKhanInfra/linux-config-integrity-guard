import unittest

from integrity_guard.baseline import (
    BaselineValidationError,
    create_baseline,
    validate_baseline,
)


class BaselineTests(unittest.TestCase):

    def setUp(self):
        self.fingerprint = {
            "sha256": "a" * 64,
            "mode": "640",
            "uid": 1000,
            "gid": 1000,
            "size": 128,
        }
        self.baseline = create_baseline(self.fingerprint)

    def test_valid_baseline(self):
        self.assertEqual(
            validate_baseline(self.baseline), self.baseline
        )

    def test_invalid_object(self):
        with self.assertRaises(BaselineValidationError):
            validate_baseline([])

    def test_missing_field(self):
        del self.baseline["fingerprint"]
        with self.assertRaises(BaselineValidationError):
            validate_baseline(self.baseline)

    def test_unexpected_field(self):
        self.baseline["unexpected"] = True
        with self.assertRaises(BaselineValidationError):
            validate_baseline(self.baseline)

    def test_unsupported_version(self):
        self.baseline["version"] = 99
        with self.assertRaises(BaselineValidationError):
            validate_baseline(self.baseline)

    def test_boolean_version(self):
        self.baseline["version"] = True
        with self.assertRaises(BaselineValidationError):
            validate_baseline(self.baseline)

    def test_invalid_checksum(self):
        self.fingerprint["sha256"] = "invalid"
        with self.assertRaises(BaselineValidationError):
            create_baseline(self.fingerprint)

    def test_invalid_mode(self):
        for mode in ("999", "0640", "10000", ""):
            with self.subTest(mode=mode):
                self.fingerprint["mode"] = mode
                with self.assertRaises(BaselineValidationError):
                    create_baseline(self.fingerprint)

    def test_negative_metadata(self):
        for field in ("uid", "gid", "size"):
            with self.subTest(field=field):
                invalid = dict(self.fingerprint)
                invalid[field] = -1
                with self.assertRaises(BaselineValidationError):
                    create_baseline(invalid)

    def test_invalid_metadata_types(self):
        for field in ("uid", "gid", "size"):
            for value in (True, "1000", 1.5, None):
                with self.subTest(field=field, value=value):
                    invalid = dict(self.fingerprint)
                    invalid[field] = value
                    with self.assertRaises(BaselineValidationError):
                        create_baseline(invalid)

    def test_missing_fingerprint_field(self):
        del self.fingerprint["sha256"]
        with self.assertRaises(BaselineValidationError):
            create_baseline(self.fingerprint)

    def test_unexpected_fingerprint_field(self):
        self.fingerprint["unexpected"] = "invalid"
        with self.assertRaises(BaselineValidationError):
            create_baseline(self.fingerprint)


if __name__ == "__main__":
    unittest.main()
