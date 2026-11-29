import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from integrity_guard.filesystem import (
    FilesystemSecurityError,
    open_state_directory,
)


class StateDirectoryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)

    def test_valid_directory(self):
        with open_state_directory(self.state) as fd:
            self.assertEqual(
                os.fstat(fd).st_ino, self.state.stat().st_ino
            )

    def test_insecure_permissions(self):
        self.state.chmod(0o755)
        with self.assertRaises(FilesystemSecurityError):
            with open_state_directory(self.state):
                pass

    def test_ownership_mismatch(self):
        with patch(
            "integrity_guard.filesystem.os.geteuid",
            return_value=os.geteuid() + 1,
        ):
            with self.assertRaises(FilesystemSecurityError):
                with open_state_directory(self.state):
                    pass

    def test_final_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.state)
        with self.assertRaises(OSError):
            with open_state_directory(link):
                pass

    def test_parent_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.root)
        with self.assertRaises(OSError):
            with open_state_directory(link / "state"):
                pass

    def test_missing_directory(self):
        with self.assertRaises(FileNotFoundError):
            with open_state_directory(self.root / "missing"):
                pass

    def test_regular_file_rejection(self):
        target = self.root / "file"
        target.touch()
        with self.assertRaises(OSError):
            with open_state_directory(target):
                pass

    def test_parent_traversal(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_state_directory(self.state / ".."):
                pass

    def test_descriptor_cleanup(self):
        with open_state_directory(self.state) as fd:
            os.fstat(fd)

        with self.assertRaises(OSError):
            os.fstat(fd)


if __name__ == "__main__":
    unittest.main()
