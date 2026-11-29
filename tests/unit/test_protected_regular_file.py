"""Security tests for protected regular-file access."""

import os
import stat
import unittest

from integrity_guard.filesystem import (
    FilesystemSecurityError,
    open_protected_regular_file,
)


class ProtectedRegularFileTests(unittest.TestCase):

    def test_valid_protected_file(self):
        with open_protected_regular_file("/etc/passwd") as fd:
            metadata = os.fstat(fd)
            self.assertTrue(stat.S_ISREG(metadata.st_mode))
            self.assertEqual(metadata.st_uid, 0)

    def test_relative_path(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_protected_regular_file("etc/passwd"):
                pass

    def test_noncanonical_paths(self):
        for path in (
            "/etc//passwd",
            "/etc/./passwd",
            "/etc/../etc/passwd",
            "/etc/passwd/",
        ):
            with self.subTest(path=path):
                with self.assertRaises(FilesystemSecurityError):
                    with open_protected_regular_file(path):
                        pass

    def test_directory_rejection(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_protected_regular_file("/etc"):
                pass

    def test_insecure_parent(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_protected_regular_file("/tmp/example"):
                pass

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            with open_protected_regular_file(
                "/etc/integrity-guard-nonexistent-test"
            ):
                pass

    def test_descriptor_cleanup(self):
        with open_protected_regular_file("/etc/passwd") as fd:
            os.fstat(fd)

        with self.assertRaises(OSError):
            os.fstat(fd)


if __name__ == "__main__":
    unittest.main()
