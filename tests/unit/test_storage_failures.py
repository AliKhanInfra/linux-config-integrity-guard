import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from integrity_guard.baseline import create_baseline
from integrity_guard.storage import (
    StorageError,
    DurabilityError,
    baseline_filename,
    write_baseline,
    read_baseline,
)


class StorageFailureTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.state.chmod(0o700)
        self.identifier = "a" * 64
        self.target = self.state / baseline_filename(self.identifier)
        self.baseline = create_baseline({
            "sha256": "b" * 64,
            "mode": "640",
            "uid": 1000,
            "gid": 1000,
            "size": 128,
        })

    def write(self):
        write_baseline(
            self.state, self.identifier, self.baseline
        )

    def test_disk_full(self):
        with patch(
            "integrity_guard.storage.os.write",
            side_effect=OSError(errno.ENOSPC, "Disk full"),
        ):
            with self.assertRaises(OSError):
                self.write()

        self.assertEqual(list(self.state.iterdir()), [])

    def test_partial_write(self):
        real_write = os.write

        def partial_write(fd, data):
            return real_write(fd, data[:7])

        with patch(
            "integrity_guard.storage.os.write",
            side_effect=partial_write,
        ):
            self.write()

        self.assertEqual(
            read_baseline(self.state, self.identifier),
            self.baseline,
        )

    def test_zero_byte_write(self):
        with patch(
            "integrity_guard.storage.os.write",
            return_value=0,
        ):
            with self.assertRaises(StorageError):
                self.write()

        self.assertEqual(list(self.state.iterdir()), [])

    def test_file_fsync_failure(self):
        real_fsync = os.fsync

        def failing_fsync(fd):
            if os.path.isfile(f"/proc/self/fd/{fd}"):
                raise OSError(errno.EIO, "File sync failure")
            return real_fsync(fd)

        with patch(
            "integrity_guard.storage.os.fsync",
            side_effect=failing_fsync,
        ):
            with self.assertRaises(OSError):
                self.write()

        self.assertEqual(list(self.state.iterdir()), [])

    def test_directory_fsync_failure(self):
        real_fsync = os.fsync

        def failing_fsync(fd):
            if os.path.isdir(f"/proc/self/fd/{fd}"):
                raise OSError(errno.EIO, "Directory sync failure")
            return real_fsync(fd)

        with patch(
            "integrity_guard.storage.os.fsync",
            side_effect=failing_fsync,
        ):
            with self.assertRaises(DurabilityError):
                self.write()

        self.assertTrue(self.target.exists())
        self.assertEqual(list(self.state.iterdir()), [self.target])

    def test_publication_failure(self):
        with patch(
            "integrity_guard.storage.os.link",
            side_effect=OSError(errno.EIO, "Publication failure"),
        ):
            with self.assertRaises(OSError):
                self.write()

        self.assertEqual(list(self.state.iterdir()), [])

    def test_concurrent_writers(self):
        def attempt():
            try:
                self.write()
                return "created"
            except FileExistsError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(
                lambda _: attempt(), range(8)
            ))

        self.assertEqual(results.count("created"), 1)
        self.assertEqual(results.count("rejected"), 7)
        self.assertEqual(list(self.state.iterdir()), [self.target])
        self.assertEqual(
            read_baseline(self.state, self.identifier),
            self.baseline,
        )


if __name__ == "__main__":
    unittest.main()
