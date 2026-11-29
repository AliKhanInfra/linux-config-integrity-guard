import unittest
from copy import deepcopy

from integrity_guard.baseline import (
    BaselineValidationError,
    create_baseline,
)
from integrity_guard.authenticated_baseline import (
    validate_authenticated_baseline,
)


class AuthenticatedBaselineTests(unittest.TestCase):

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

    def reject(self, field, value):
        data = deepcopy(self.data)
        data[field] = value

        with self.assertRaises(BaselineValidationError):
            validate_authenticated_baseline(data)

    def test_valid_schema(self):
        self.assertEqual(
            validate_authenticated_baseline(self.data),
            self.data,
        )

    def test_invalid_object(self):
        with self.assertRaises(BaselineValidationError):
            validate_authenticated_baseline([])

    def test_missing_field(self):
        del self.data["host_id"]

        with self.assertRaises(BaselineValidationError):
            validate_authenticated_baseline(self.data)

    def test_unexpected_field(self):
        self.reject("unexpected", "value")

    def test_invalid_version(self):
        for value in (True, 0, 2, "1"):
            with self.subTest(value=value):
                self.reject("version", value)

    def test_invalid_host_identity(self):
        for value in ("", "A" * 32, "a" * 31, None):
            with self.subTest(value=value):
                self.reject("host_id", value)

    def test_relative_path(self):
        self.reject("target_path", "etc/app.conf")

    def test_noncanonical_path(self):
        for value in (
            "/", "/etc//app.conf", "/etc/../app.conf",
            "/etc/./app.conf", "/etc/app.conf/",
        ):
            with self.subTest(value=value):
                self.reject("target_path", value)

    def test_control_characters(self):
        for value in ("\n", "\x00", "\t", "\x7f"):
            with self.subTest(value=value):
                self.reject("target_path", "/etc/app" + value)

    def test_oversized_path(self):
        self.reject("target_path", "/" + "a" * 4096)

    def test_invalid_revision(self):
        for value in (0, -1, True, "1", 2**63):
            with self.subTest(value=value):
                self.reject("revision", value)

    def test_maximum_revision(self):
        self.data["revision"] = 2**63 - 1
        validate_authenticated_baseline(self.data)

    def test_invalid_key_identifier(self):
        for value in ("", "B" * 64, "b" * 63, None):
            with self.subTest(value=value):
                self.reject("key_id", value)

    def test_invalid_nested_baseline(self):
        self.reject("baseline", {})


if __name__ == "__main__":
    unittest.main()
