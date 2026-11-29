import hashlib
import unittest

from integrity_guard.revision import (
    RevisionError,
    enforce_payload_digest,
)


class PayloadDigestTests(unittest.TestCase):

    def setUp(self):
        self.raw = b'{"revision":5,"configuration":"production"}'
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def test_authorized_payload(self):
        self.assertEqual(
            enforce_payload_digest(self.raw, self.digest),
            self.digest,
        )

    def test_modified_payload(self):
        modified = self.raw + b"\n"

        with self.assertRaises(RevisionError):
            enforce_payload_digest(modified, self.digest)

    def test_same_revision_substitution(self):
        modified = self.raw.replace(
            b"production", b"development"
        )

        with self.assertRaisesRegex(
            RevisionError, "Unauthorized baseline payload"
        ):
            enforce_payload_digest(modified, self.digest)

    def test_wrong_digest(self):
        with self.assertRaises(RevisionError):
            enforce_payload_digest(self.raw, "0" * 64)

    def test_empty_payload(self):
        with self.assertRaises(RevisionError):
            enforce_payload_digest(b"", self.digest)

    def test_invalid_payload_types(self):
        for value in (None, "", 123, [], {}, bytearray(self.raw)):
            with self.subTest(value=value):
                with self.assertRaises(RevisionError):
                    enforce_payload_digest(value, self.digest)

    def test_invalid_digest_types(self):
        for value in (None, 123, [], {}, b"a" * 64):
            with self.subTest(value=value):
                with self.assertRaises(RevisionError):
                    enforce_payload_digest(self.raw, value)

    def test_invalid_digest_format(self):
        for value in ("", "a" * 63, "a" * 65, "g" * 64):
            with self.subTest(value=value):
                with self.assertRaises(RevisionError):
                    enforce_payload_digest(self.raw, value)

    def test_uppercase_digest_rejection(self):
        with self.assertRaises(RevisionError):
            enforce_payload_digest(self.raw, self.digest.upper())


if __name__ == "__main__":
    unittest.main()
