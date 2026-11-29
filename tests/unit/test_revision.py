import unittest

from integrity_guard.revision import (
    MAX_REVISION,
    RevisionError,
    validate_revision,
    enforce_revision,
)


class RevisionTests(unittest.TestCase):

    def test_valid_revision(self):
        self.assertEqual(validate_revision(5), 5)

    def test_minimum_revision(self):
        self.assertEqual(validate_revision(1), 1)

    def test_maximum_revision(self):
        self.assertEqual(
            validate_revision(MAX_REVISION),
            MAX_REVISION,
        )

    def test_invalid_revision_types(self):
        for value in (True, False, None, "5", 5.0, [], {}):
            with self.subTest(value=value):
                with self.assertRaises(RevisionError):
                    validate_revision(value)

    def test_invalid_revision_range(self):
        for value in (0, -1, MAX_REVISION + 1):
            with self.subTest(value=value):
                with self.assertRaises(RevisionError):
                    validate_revision(value)

    def test_matching_revision(self):
        self.assertEqual(enforce_revision(5, 5), 5)

    def test_rollback_rejection(self):
        with self.assertRaisesRegex(
            RevisionError, "rollback"
        ):
            enforce_revision(4, 5)

    def test_unauthorized_future_revision(self):
        with self.assertRaisesRegex(
            RevisionError, "not authorized"
        ):
            enforce_revision(6, 5)

    def test_invalid_submitted_revision(self):
        with self.assertRaises(RevisionError):
            enforce_revision(True, 1)

    def test_invalid_trusted_revision(self):
        with self.assertRaises(RevisionError):
            enforce_revision(5, None)

    def test_maximum_revision_match(self):
        self.assertEqual(
            enforce_revision(MAX_REVISION, MAX_REVISION),
            MAX_REVISION,
        )


if __name__ == "__main__":
    unittest.main()
