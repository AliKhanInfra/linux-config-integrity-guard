"""Regression tests for protected trust-state loading."""

import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from integrity_guard.filesystem import DIRECTORY_FLAGS
from integrity_guard.trust_state import (
    TrustStateError,
    MAX_TRUST_STATE_BYTES,
    serialize_trust_state,
)
from integrity_guard.trust_state_storage import load_trust_state


class TrustStateStorageTests(unittest.TestCase):

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.path = self.directory / "authorization.json"

        self.data = {
            "version": 1,
            "host_id": "a" * 32,
            "target_path": "/etc/example/app.conf",
            "revision": 1,
            "payload_digest": "b" * 64,
            "authorized_keys": ["c" * 64],
            "revoked_keys": [],
        }

        self.path.write_bytes(serialize_trust_state(self.data))
        self.path.chmod(0o644)

    @contextmanager
    def fixture_directory(self, directory):
        fd = os.open(directory, DIRECTORY_FLAGS)
        try:
            yield fd
        finally:
            os.close(fd)

    def load(self, filename=None, owner=0):
        original_fstat = os.fstat

        def fixture_fstat(fd):
            metadata = original_fstat(fd)
            fields = {
                name: getattr(metadata, name)
                for name in dir(metadata)
                if name.startswith("st_")
            }
            fields["st_uid"] = owner
            return SimpleNamespace(**fields)

        with patch(
            "integrity_guard.trust_state_storage.open_protected_directory",
            side_effect=self.fixture_directory,
        ), patch(
            "integrity_guard.trust_state_storage.os.fstat",
            side_effect=fixture_fstat,
        ):
            return load_trust_state(
                self.directory,
                self.path.name if filename is None else filename,
            )

    def test_valid_record(self):
        self.assertEqual(self.load(), self.data)

    def test_read_only_record(self):
        self.path.chmod(0o444)
        self.assertEqual(self.load(), self.data)

    def test_untrusted_owner(self):
        with self.assertRaises(TrustStateError):
            self.load(owner=1000)

    def test_group_writable_record(self):
        self.path.chmod(0o664)
        with self.assertRaises(TrustStateError):
            self.load()

    def test_world_writable_record(self):
        self.path.chmod(0o666)
        with self.assertRaises(TrustStateError):
            self.load()

    def test_executable_record(self):
        self.path.chmod(0o755)
        with self.assertRaises(TrustStateError):
            self.load()

    def test_symbolic_link(self):
        link = self.directory / "linked.json"
        link.symlink_to(self.path)
        with self.assertRaises(TrustStateError):
            self.load(filename=link.name)

    def test_hard_link(self):
        os.link(self.path, self.directory / "hardlink.json")
        with self.assertRaises(TrustStateError):
            self.load()

    def test_missing_record(self):
        self.path.unlink()
        with self.assertRaises(TrustStateError):
            self.load()

    def test_empty_record(self):
        self.path.write_bytes(b"")
        with self.assertRaises(TrustStateError):
            self.load()

    def test_oversized_record(self):
        self.path.write_bytes(b"x" * (MAX_TRUST_STATE_BYTES + 1))
        with self.assertRaises(TrustStateError):
            self.load()

    def test_malformed_record(self):
        self.path.write_bytes(b'{"version":')
        with self.assertRaises(TrustStateError):
            self.load()

    def test_noncanonical_record(self):
        with self.path.open("ab") as stream:
            stream.write(b"\n")
        with self.assertRaises(TrustStateError):
            self.load()

    def test_invalid_filename(self):
        for name in ("", ".", "..", "../record", "/etc/passwd"):
            with self.subTest(name=name):
                with self.assertRaises(TrustStateError):
                    self.load(filename=name)

    def test_directory_instead_of_file(self):
        directory = self.directory / "invalid.json"
        directory.mkdir()
        with self.assertRaises(TrustStateError):
            self.load(filename=directory.name)

    def test_concurrent_modification(self):
        original_read = os.read

        def modified_read(fd, size):
            content = original_read(fd, size)
            if content:
                with self.path.open("ab") as stream:
                    stream.write(b"x")
            return content

        with patch(
            "integrity_guard.trust_state_storage.os.read",
            side_effect=modified_read,
        ):
            with self.assertRaises(TrustStateError):
                self.load()

    def test_read_failure(self):
        with patch(
            "integrity_guard.trust_state_storage.os.read",
            side_effect=OSError("Simulated read failure"),
        ):
            with self.assertRaises(TrustStateError):
                self.load()


    def test_fifo_rejected(self):
        fifo = self.directory / "pipe.json"
        os.mkfifo(fifo)

        with self.assertRaisesRegex(
            TrustStateError,
            "Protected trust-state loading failed",
        ):
            self.load(filename=fifo.name)


if __name__ == "__main__":
    unittest.main()
