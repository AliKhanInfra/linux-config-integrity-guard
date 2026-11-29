"""Secure filesystem access primitives for Linux."""

import os
import stat
from contextlib import contextmanager


class FilesystemSecurityError(Exception):
    """Raised when filesystem security requirements are violated."""


DIRECTORY_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
)

FILE_FLAGS = (
    os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
)


@contextmanager
def open_regular_file(path):
    """Open a regular file without following symbolic links."""
    path = os.fspath(path)

    if not isinstance(path, str) or not path:
        raise FilesystemSecurityError("Invalid file path")

    components = path.split("/")

    if ".." in components:
        raise FilesystemSecurityError("Parent traversal prohibited")

    if components[-1] in ("", "."):
        raise FilesystemSecurityError("Invalid file name")

    components = [part for part in components if part not in ("", ".")]

    directory_fd = os.open(
        "/" if path.startswith("/") else ".",
        DIRECTORY_FLAGS,
    )

    file_fd = None

    try:
        for component in components[:-1]:
            next_fd = os.open(
                component, DIRECTORY_FLAGS, dir_fd=directory_fd
            )
            os.close(directory_fd)
            directory_fd = next_fd

        file_fd = os.open(
            components[-1], FILE_FLAGS, dir_fd=directory_fd
        )

        metadata = os.fstat(file_fd)

        if not stat.S_ISREG(metadata.st_mode):
            raise FilesystemSecurityError("Not a regular file")

        yield file_fd

    finally:
        try:
            if file_fd is not None:
                os.close(file_fd)
        finally:
            os.close(directory_fd)


@contextmanager
def open_state_directory(path):
    """Open an existing private state directory securely."""
    path = os.fspath(path)

    if not isinstance(path, str) or not path:
        raise FilesystemSecurityError("Invalid directory path")

    components = path.split("/")

    if ".." in components:
        raise FilesystemSecurityError("Parent traversal prohibited")

    components = [
        part for part in components if part not in ("", ".")
    ]

    directory_fd = os.open(
        "/" if path.startswith("/") else ".",
        DIRECTORY_FLAGS,
    )

    try:
        for component in components:
            next_fd = os.open(
                component, DIRECTORY_FLAGS, dir_fd=directory_fd
            )
            os.close(directory_fd)
            directory_fd = next_fd

        metadata = os.fstat(directory_fd)

        if metadata.st_uid != os.geteuid():
            raise FilesystemSecurityError(
                "State directory ownership mismatch"
            )

        if stat.S_IMODE(metadata.st_mode) != 0o700:
            raise FilesystemSecurityError(
                "State directory must have mode 0700"
            )

        yield directory_fd

    finally:
        os.close(directory_fd)


def validate_protected_directory(fd, trusted_uid=0):
    """Validate ownership and permissions of a directory."""

    metadata = os.fstat(fd)

    if not stat.S_ISDIR(metadata.st_mode):
        raise FilesystemSecurityError("Expected directory")

    if metadata.st_uid != trusted_uid:
        raise FilesystemSecurityError("Untrusted directory ownership")

    if metadata.st_mode & 0o022:
        raise FilesystemSecurityError("Insecure directory permissions")


@contextmanager
def open_protected_directory(path):
    """Traverse an absolute root-owned protected directory path."""

    path = os.fspath(path)

    if not isinstance(path, str) or not path.startswith("/"):
        raise FilesystemSecurityError("Expected absolute directory path")

    components = path[1:].split("/")

    if any(part in ("", ".", "..") for part in components):
        raise FilesystemSecurityError("Noncanonical directory path")

    directory_fd = os.open("/", DIRECTORY_FLAGS)

    try:
        validate_protected_directory(directory_fd)

        for component in components:
            next_fd = os.open(
                component,
                DIRECTORY_FLAGS,
                dir_fd=directory_fd,
            )

            os.close(directory_fd)
            directory_fd = next_fd

            validate_protected_directory(directory_fd)

        yield directory_fd

    finally:
        os.close(directory_fd)


@contextmanager
def open_protected_regular_file(path):
    """Open a regular file beneath root-owned protected directories."""

    path = os.fspath(path)

    if type(path) is not str or not path.startswith("/"):
        raise FilesystemSecurityError("Expected absolute file path")

    components = path[1:].split("/")

    if any(part in ("", ".", "..") for part in components):
        raise FilesystemSecurityError("Noncanonical file path")

    directory, filename = os.path.split(path)

    with open_protected_directory(directory) as directory_fd:
        metadata = os.stat(
            filename,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )

        if not stat.S_ISREG(metadata.st_mode):
            raise FilesystemSecurityError("Expected regular file")

        fd = os.open(
            filename, FILE_FLAGS, dir_fd=directory_fd
        )

        try:
            opened = os.fstat(fd)

            if not stat.S_ISREG(opened.st_mode):
                raise FilesystemSecurityError("Expected regular file")

            if (metadata.st_dev, metadata.st_ino) != (
                opened.st_dev, opened.st_ino
            ):
                raise FilesystemSecurityError("File identity changed")

            yield fd

        finally:
            os.close(fd)


@contextmanager
def open_pinned_regular_file(directory_fd, filename):
    """Open a pinned regular file without accessing special files."""

    if (
        type(filename) is not str
        or not filename
        or filename in (".", "..")
        or "/" in filename
        or "\x00" in filename
    ):
        raise FilesystemSecurityError("Invalid file name")

    path_fd = os.open(
        filename,
        os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=directory_fd,
    )

    try:
        metadata = os.fstat(path_fd)

        if not stat.S_ISREG(metadata.st_mode):
            raise FilesystemSecurityError("Expected regular file")

        read_fd = os.open(
            f"/proc/self/fd/{path_fd}",
            os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
        )

        try:
            opened = os.fstat(read_fd)

            if not stat.S_ISREG(opened.st_mode):
                raise FilesystemSecurityError("Expected regular file")

            if (metadata.st_dev, metadata.st_ino) != (
                opened.st_dev, opened.st_ino
            ):
                raise FilesystemSecurityError("File identity changed")

            yield read_fd

        finally:
            os.close(read_fd)

    finally:
        os.close(path_fd)
