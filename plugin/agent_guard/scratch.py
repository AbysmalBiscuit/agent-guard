"""Temporary folders under the state directory, each owned by one process.

The process holds a lock on `<folder>.lock`. The kernel drops it when the process
dies, so a free lock means no owner. A process id repeats across containers."""

import contextlib
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

from .paths import STATE_DIR

if sys.platform == "win32":
    import msvcrt

    def _lock(fd):
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

else:
    import fcntl

    def _lock(fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


BASE_COPY = "changeset-base-"
JSCPD_REPORT = "jscpd-"

# Older plugin versions make folders with no lock file, and one can still run
# beside this version. No audit runs this long.
_UNLOCKED_MAX_AGE = 3600
# The Stop hook has a fixed budget. A later audit continues the cleanup.
_SWEEP_SECONDS = 10


class ScratchFolder:
    """One new folder. `close` deletes it. The constructor raises OSError when
    the state directory cannot hold a folder."""

    def __init__(self, prefix):
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        _delete_ownerless()
        # The lock comes before the folder, so no other audit sees the folder
        # without an owner.
        self._fd, lock = tempfile.mkstemp(prefix=prefix, suffix=".lock", dir=STATE_DIR)
        with contextlib.suppress(OSError):
            _lock(self._fd)
        self._lock_file = Path(lock)
        self.path = Path(lock.removesuffix(".lock"))
        self.path.mkdir(mode=0o700)

    def close(self):
        shutil.rmtree(self.path, ignore_errors=True)
        _release(self._fd, self._lock_file, self.path)


def _release(fd, lock_file, folder):
    """Drop the lock. Its file stays while the folder does, so a later audit
    can try the delete again."""
    with contextlib.suppress(OSError):
        os.close(fd)
        if not folder.exists():
            lock_file.unlink(missing_ok=True)


def _delete_ownerless():
    stop = time.monotonic() + _SWEEP_SECONDS
    with contextlib.suppress(OSError):
        for folder in list(STATE_DIR.iterdir()):
            if time.monotonic() > stop:
                return
            if folder.name.startswith((BASE_COPY, JSCPD_REPORT)) and folder.is_dir():
                _delete_if_ownerless(folder)


def _delete_if_ownerless(folder):
    lock_file = Path(f"{folder}.lock")
    with contextlib.suppress(OSError):
        try:
            fd = os.open(lock_file, os.O_RDWR)
        except FileNotFoundError:
            if time.time() - folder.stat().st_mtime > _UNLOCKED_MAX_AGE:
                shutil.rmtree(folder, ignore_errors=True)
            return
        try:
            _lock(fd)
        except OSError:
            os.close(fd)
            return
        shutil.rmtree(folder, ignore_errors=True)
        _release(fd, lock_file, folder)
