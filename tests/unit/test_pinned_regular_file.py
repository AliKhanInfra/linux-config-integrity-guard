import os
import tempfile
import unittest
from pathlib import Path

from integrity_guard.filesystem import (
    DIRECTORY_FLAGS,
    FilesystemSecurityError,
    open_pinned_regular_file,
)


class PinnedRegularFileTests(unittest.TestCase):

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

        self.directory_fd = os.open(
            self.root, DIRECTORY_FLAGS
        )
        self.addCleanup(os.close, self.directory_fd)

        self.target = self.root / "config.txt"
        self.target.write_bytes(b"trusted configuration")

    def test_regular_file_access(self):
        with open_pinned_regular_file(
            self.directory_fd, "config.txt"
        ) as fd:
            self.assertEqual(
                os.read(fd, 4096),
                b"trusted configuration",
            )

    def test_reject_symbolic_link(self):
        (self.root / "link").symlink_to(self.target)

        with self.assertRaises(FilesystemSecurityError):
            with open_pinned_regular_file(
                self.directory_fd, "link"
            ):
                self.fail("Symbolic link accepted")

    def test_reject_directory(self):
        (self.root / "subdir").mkdir()

        with self.assertRaises(FilesystemSecurityError):
            with open_pinned_regular_file(
                self.directory_fd, "subdir"
            ):
                self.fail("Directory accepted")

    def test_reject_fifo(self):
        os.mkfifo(self.root / "named-pipe")

        with self.assertRaises(FilesystemSecurityError):
            with open_pinned_regular_file(
                self.directory_fd, "named-pipe"
            ):
                self.fail("FIFO accepted")

    def test_pinned_identity_survives_replacement(self):
        replacement = self.root / "replacement.txt"
        replacement.write_bytes(b"unauthorized configuration")

        with open_pinned_regular_file(
            self.directory_fd, "config.txt"
        ) as fd:
            os.replace(replacement, self.target)

            self.assertEqual(
                os.read(fd, 4096),
                b"trusted configuration",
            )

        self.assertEqual(
            self.target.read_bytes(),
            b"unauthorized configuration",
        )

    def test_replacement_before_read_open(self):
        from unittest.mock import patch

        replacement = self.root / "replacement.txt"
        replacement.write_bytes(b"unauthorized configuration")

        original_open = os.open

        def intercepted_open(path, flags, *args, **kwargs):
            if str(path).startswith("/proc/self/fd/"):
                os.replace(replacement, self.target)

            return original_open(path, flags, *args, **kwargs)

        with patch(
            "integrity_guard.filesystem.os.open",
            side_effect=intercepted_open,
        ):
            with open_pinned_regular_file(
                self.directory_fd, "config.txt"
            ) as fd:
                self.assertEqual(
                    os.read(fd, 4096),
                    b"trusted configuration",
                )

        self.assertEqual(
            self.target.read_bytes(),
            b"unauthorized configuration",
        )

    def test_reject_character_device(self):
        from unittest.mock import patch

        directory_fd = os.open("/dev", DIRECTORY_FLAGS)

        try:
            with patch(
                "integrity_guard.filesystem.os.open",
                wraps=os.open,
            ) as opener:
                with self.assertRaises(FilesystemSecurityError):
                    with open_pinned_regular_file(
                        directory_fd, "null"
                    ):
                        self.fail("Character device accepted")

                opener.assert_called_once_with(
                    "null",
                    os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=directory_fd,
                )
        finally:
            os.close(directory_fd)

    def test_descriptor_cleanup(self):
        before = len(os.listdir("/proc/self/fd"))

        with open_pinned_regular_file(
            self.directory_fd, "config.txt"
        ) as fd:
            os.read(fd, 4096)

        with self.assertRaises(OSError):
            os.fstat(fd)

        self.assertEqual(
            len(os.listdir("/proc/self/fd")), before
        )

    def test_descriptor_cleanup_after_exception(self):
        before = len(os.listdir("/proc/self/fd"))

        with self.assertRaises(RuntimeError):
            with open_pinned_regular_file(
                self.directory_fd, "config.txt"
            ) as fd:
                raise RuntimeError("Simulated failure")

        with self.assertRaises(OSError):
            os.fstat(fd)

        self.assertEqual(
            len(os.listdir("/proc/self/fd")), before
        )

    def test_missing_file(self):
        before = len(os.listdir("/proc/self/fd"))

        with self.assertRaises(FileNotFoundError):
            with open_pinned_regular_file(
                self.directory_fd, "missing.txt"
            ):
                self.fail("Missing file accepted")

        self.assertEqual(
            len(os.listdir("/proc/self/fd")), before
        )

    def test_read_open_failure_cleanup(self):
        from unittest.mock import patch

        before = len(os.listdir("/proc/self/fd"))
        original_open = os.open

        def intercepted_open(path, flags, *args, **kwargs):
            if str(path).startswith("/proc/self/fd/"):
                raise PermissionError("Simulated access denial")

            return original_open(path, flags, *args, **kwargs)

        with patch(
            "integrity_guard.filesystem.os.open",
            side_effect=intercepted_open,
        ):
            with self.assertRaises(PermissionError):
                with open_pinned_regular_file(
                    self.directory_fd, "config.txt"
                ):
                    self.fail("Access denial ignored")

        self.assertEqual(
            len(os.listdir("/proc/self/fd")), before
        )
