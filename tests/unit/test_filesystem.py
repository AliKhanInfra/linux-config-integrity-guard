import os
import tempfile
import unittest
from pathlib import Path

from integrity_guard.filesystem import (
    FilesystemSecurityError,
    open_regular_file,
)


class FilesystemTests(unittest.TestCase):

    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        self.target = self.root / "app.conf"
        self.target.write_bytes(b"DEBUG=false\n")

    def test_regular_file(self):
        with open_regular_file(self.target) as fd:
            self.assertEqual(os.read(fd, 1024), b"DEBUG=false\n")

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            with open_regular_file(self.root / "missing"):
                pass

    def test_final_symlink(self):
        link = self.root / "linked.conf"
        link.symlink_to(self.target)

        with self.assertRaises(FilesystemSecurityError):
            with open_regular_file(link):
                pass

    def test_parent_symlink(self):
        directory = self.root / "real"
        directory.mkdir()
        (directory / "app.conf").write_text("test")

        link = self.root / "linked"
        link.symlink_to(directory)

        with self.assertRaises(OSError):
            with open_regular_file(link / "app.conf"):
                pass

    def test_directory_rejection(self):
        with self.assertRaises(FilesystemSecurityError):
            with open_regular_file(self.root):
                pass

    def test_fifo_rejection(self):
        fifo = self.root / "named-pipe"
        os.mkfifo(fifo)

        with self.assertRaises(FilesystemSecurityError):
            with open_regular_file(fifo):
                pass

    def test_parent_traversal(self):
        path = str(self.root) + "/../app.conf"

        with self.assertRaises(FilesystemSecurityError):
            with open_regular_file(path):
                pass

    def test_descriptor_cleanup(self):
        with open_regular_file(self.target) as fd:
            os.fstat(fd)

        with self.assertRaises(OSError):
            os.fstat(fd)


if __name__ == "__main__":
    unittest.main()
