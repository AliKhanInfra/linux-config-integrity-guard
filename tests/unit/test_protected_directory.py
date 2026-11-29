"""Security tests for protected directory traversal."""

import os
import tempfile
import unittest
from unittest.mock import patch

from integrity_guard.filesystem import (
    FilesystemSecurityError,
    open_protected_directory,
    validate_protected_directory,
    DIRECTORY_FLAGS,
)


class ProtectedDirectoryTests(unittest.TestCase):

    def test_valid_system_directory(self):
        with open_protected_directory("/etc") as fd:
            self.assertEqual(os.fstat(fd).st_uid, 0)
            self.assertEqual(
                os.fstat(fd).st_ino, os.stat("/etc").st_ino
            )

    def test_relative_path(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_protected_directory("etc"):
                pass

    def test_noncanonical_paths(self):
        for path in ("/", "/etc/", "/etc//test",
                     "/etc/../var", "/etc/./test"):
            with self.subTest(path=path):
                with self.assertRaises(FilesystemSecurityError):
                    with open_protected_directory(path):
                        pass

    def test_missing_directory(self):
        with self.assertRaises(FileNotFoundError):
            with open_protected_directory(
                "/etc/integrity-guard-nonexistent-test"
            ):
                pass

    def test_untrusted_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, DIRECTORY_FLAGS)
            try:
                with self.assertRaises(FilesystemSecurityError):
                    validate_protected_directory(
                        fd, trusted_uid=os.geteuid() + 1
                    )
            finally:
                os.close(fd)

    def test_group_writable_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o770)
            fd = os.open(directory, DIRECTORY_FLAGS)
            try:
                with self.assertRaises(FilesystemSecurityError):
                    validate_protected_directory(
                        fd, trusted_uid=os.geteuid()
                    )
            finally:
                os.close(fd)

    def test_world_writable_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o777)
            fd = os.open(directory, DIRECTORY_FLAGS)
            try:
                with self.assertRaises(FilesystemSecurityError):
                    validate_protected_directory(
                        fd, trusted_uid=os.geteuid()
                    )
            finally:
                os.close(fd)

    def test_private_directory_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, DIRECTORY_FLAGS)
            try:
                validate_protected_directory(
                    fd, trusted_uid=os.geteuid()
                )
            finally:
                os.close(fd)

    def test_insecure_parent_rejection(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_protected_directory("/tmp/nonexistent"):
                pass

    def test_descriptor_cleanup(self):
        with open_protected_directory("/etc") as fd:
            os.fstat(fd)

        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_every_directory_validated(self):
        with patch(
            "integrity_guard.filesystem.validate_protected_directory",
            wraps=validate_protected_directory,
        ) as validator:
            with open_protected_directory("/var/lib"):
                pass

            self.assertEqual(validator.call_count, 3)


if __name__ == "__main__":
    unittest.main()
