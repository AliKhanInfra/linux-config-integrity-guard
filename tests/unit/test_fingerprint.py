import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from integrity_guard.fingerprint import (
    ConcurrentModificationError,
    fingerprint,
)


class FingerprintTests(unittest.TestCase):

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.target = Path(workspace.name) / "app.conf"
        self.content = b"DEBUG=false\n"
        self.target.write_bytes(self.content)
        self.target.chmod(0o640)

    def test_checksum_accuracy(self):
        expected = hashlib.sha256(self.content).hexdigest()
        self.assertEqual(fingerprint(self.target)["sha256"], expected)

    def test_metadata_accuracy(self):
        result = fingerprint(self.target)
        metadata = self.target.stat()

        self.assertEqual(result["mode"], "640")
        self.assertEqual(result["uid"], metadata.st_uid)
        self.assertEqual(result["gid"], metadata.st_gid)
        self.assertEqual(result["size"], metadata.st_size)

    def test_content_drift(self):
        before = fingerprint(self.target)
        self.target.write_bytes(b"DEBUG=true\n")
        self.assertNotEqual(before, fingerprint(self.target))

    def test_permission_drift(self):
        before = fingerprint(self.target)
        self.target.chmod(0o600)
        self.assertNotEqual(before, fingerprint(self.target))

    def test_empty_file(self):
        self.target.write_bytes(b"")
        expected = hashlib.sha256(b"").hexdigest()
        self.assertEqual(fingerprint(self.target)["sha256"], expected)

    def test_large_file(self):
        content = b"A" * (3 * 1024 * 1024)
        self.target.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()
        self.assertEqual(fingerprint(self.target)["sha256"], expected)

    def test_concurrent_modification(self):
        original_read = os.read
        modified = False

        def modifying_read(fd, size):
            nonlocal modified
            chunk = original_read(fd, size)

            if chunk and not modified:
                with self.target.open("ab") as file:
                    file.write(b"CHANGED=true\n")
                modified = True

            return chunk

        with patch(
            "integrity_guard.fingerprint.os.read",
            side_effect=modifying_read,
        ):
            with self.assertRaises(ConcurrentModificationError):
                fingerprint(self.target)

    def test_read_failure(self):
        with patch(
            "integrity_guard.fingerprint.os.read",
            side_effect=OSError("Simulated read failure"),
        ):
            with self.assertRaises(OSError):
                fingerprint(self.target)


if __name__ == "__main__":
    unittest.main()
