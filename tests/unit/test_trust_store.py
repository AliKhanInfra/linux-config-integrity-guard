import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from integrity_guard.trust_store import (
    TrustStoreError,
    load_trusted_key,
)


class TrustStoreTests(unittest.TestCase):

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)

        private = self.directory / "private.pem"
        self.key_path = self.directory / "public.der"

        subprocess.run(
            [
                "/usr/bin/openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(private),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        private.chmod(0o600)

        subprocess.run(
            [
                "/usr/bin/openssl", "pkey",
                "-in", str(private),
                "-pubout", "-outform", "DER",
                "-out", str(self.key_path),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        self.key_path.chmod(0o644)
        self.key = self.key_path.read_bytes()
        self.key_id = hashlib.sha256(self.key).hexdigest()
        self.uid = os.geteuid()

    def load(self, path=None, key_id=None, uid=None):
        return load_trusted_key(
            self.key_path if path is None else path,
            self.key_id if key_id is None else key_id,
            trusted_uid=self.uid if uid is None else uid,
        )

    def test_valid_trusted_key(self):
        self.assertEqual(self.load(), self.key)

    def test_read_only_key(self):
        self.key_path.chmod(0o444)
        self.assertEqual(self.load(), self.key)

    def test_wrong_key_identity(self):
        with self.assertRaises(TrustStoreError):
            self.load(key_id="a" * 64)

    def test_invalid_key_identity(self):
        with self.assertRaises(TrustStoreError):
            self.load(key_id="../invalid")

    def test_untrusted_owner(self):
        with self.assertRaises(TrustStoreError):
            self.load(uid=self.uid + 1)

    def test_group_writable_key(self):
        self.key_path.chmod(0o664)
        with self.assertRaises(TrustStoreError):
            self.load()

    def test_world_writable_key(self):
        self.key_path.chmod(0o666)
        with self.assertRaises(TrustStoreError):
            self.load()

    def test_executable_key(self):
        self.key_path.chmod(0o755)
        with self.assertRaises(TrustStoreError):
            self.load()

    def test_symbolic_link(self):
        link = self.directory / "linked.der"
        link.symlink_to(self.key_path)

        with self.assertRaises(TrustStoreError):
            self.load(path=link)

    def test_hard_link(self):
        link = self.directory / "hardlink.der"
        os.link(self.key_path, link)

        with self.assertRaises(TrustStoreError):
            self.load()

    def test_missing_key(self):
        self.key_path.unlink()

        with self.assertRaises(TrustStoreError):
            self.load()

    def test_truncated_key(self):
        self.key_path.write_bytes(self.key[:-1])

        with self.assertRaises(TrustStoreError):
            self.load()

    def test_invalid_key_format(self):
        self.key_path.write_bytes(b"x" * 44)

        with self.assertRaises(TrustStoreError):
            self.load()

    def test_concurrent_key_modification(self):
        original_read = os.read

        def modified_read(fd, size):
            content = original_read(fd, size)

            if content:
                with self.key_path.open("ab") as stream:
                    stream.write(b"x")

            return content

        with patch(
            "integrity_guard.trust_store.os.read",
            side_effect=modified_read,
        ):
            with self.assertRaises(TrustStoreError):
                self.load()

    def test_key_read_failure(self):
        with patch(
            "integrity_guard.trust_store.os.read",
            side_effect=OSError("Simulated read failure"),
        ):
            with self.assertRaises(TrustStoreError):
                self.load()


if __name__ == "__main__":
    unittest.main()


class ProtectedTrustStoreTests(unittest.TestCase):

    def test_insecure_parent_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "public.der"

            with self.assertRaises(TrustStoreError):
                load_trusted_key(
                    path,
                    "a" * 64,
                    protected=True,
                )

    def test_protected_loader_selected(self):
        with patch(
            "integrity_guard.trust_store.open_protected_regular_file",
            side_effect=OSError("Simulated access failure"),
        ) as opener:
            with self.assertRaises(TrustStoreError):
                load_trusted_key(
                    "/etc/integrity-guard/keys/public.der",
                    "a" * 64,
                    protected=True,
                )

            opener.assert_called_once_with(
                "/etc/integrity-guard/keys/public.der"
            )

    def test_protected_fifo_rejected(self):
        from contextlib import contextmanager

        @contextmanager
        def fixture_directory(directory):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield fd
            finally:
                os.close(fd)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "public.der"
            os.mkfifo(path)

            with patch(
                "integrity_guard.filesystem.open_protected_directory",
                side_effect=fixture_directory,
            ):
                with self.assertRaises(TrustStoreError):
                    load_trusted_key(
                        path,
                        "a" * 64,
                        protected=True,
                    )
