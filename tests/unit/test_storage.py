import os
import stat
import tempfile
import unittest
from pathlib import Path

from integrity_guard.baseline import (
    MAX_BASELINE_BYTES,
    BaselineValidationError,
    create_baseline,
)
from integrity_guard.storage import (
    StorageError,
    baseline_filename,
    write_baseline,
    read_baseline,
)


class StorageTests(unittest.TestCase):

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

    def read(self):
        return read_baseline(self.state, self.identifier)

    def test_round_trip(self):
        self.write()
        self.assertEqual(self.read(), self.baseline)

    def test_file_permissions(self):
        self.write()
        self.assertEqual(
            stat.S_IMODE(self.target.stat().st_mode), 0o600
        )

    def test_no_overwrite(self):
        self.write()
        original = self.target.read_bytes()

        self.baseline["fingerprint"]["size"] = 256

        with self.assertRaises(FileExistsError):
            self.write()

        self.assertEqual(self.target.read_bytes(), original)

    def test_temporary_file_cleanup(self):
        self.write()
        self.assertEqual(list(self.state.iterdir()), [self.target])

    def test_duplicate_write_cleanup(self):
        self.write()

        with self.assertRaises(FileExistsError):
            self.write()

        self.assertEqual(list(self.state.iterdir()), [self.target])

    def test_missing_baseline(self):
        with self.assertRaises(FileNotFoundError):
            self.read()

    def test_invalid_identifier(self):
        for identifier in ("../escape", "", "A" * 64, "a" * 63):
            with self.subTest(identifier=identifier):
                with self.assertRaises(StorageError):
                    baseline_filename(identifier)

    def test_insecure_file_permissions(self):
        self.write()
        self.target.chmod(0o644)

        with self.assertRaises(StorageError):
            self.read()

    def test_symbolic_link_rejection(self):
        self.target.symlink_to(self.state / "missing")

        with self.assertRaisesRegex(
            StorageError, "Unsafe baseline access"
        ):
            self.read()

    def test_hard_link_rejection(self):
        self.write()
        os.link(self.target, self.state / "duplicate")

        with self.assertRaises(StorageError):
            self.read()

    def test_oversized_baseline(self):
        self.write()
        self.target.write_bytes(b"x" * (MAX_BASELINE_BYTES + 1))

        with self.assertRaises(StorageError):
            self.read()

    def test_malformed_baseline(self):
        self.write()
        self.target.write_bytes(b'{"invalid":')

        with self.assertRaises(BaselineValidationError):
            self.read()

    def test_empty_baseline(self):
        self.write()
        self.target.write_bytes(b"")

        with self.assertRaises(StorageError):
            self.read()

    def test_fifo_rejection(self):
        os.mkfifo(self.target, 0o600)

        with self.assertRaises(StorageError):
            self.read()


if __name__ == "__main__":
    unittest.main()
