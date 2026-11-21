"""Device state in one file, for trying things out and for small deployments.

The file holds private keys. A product keeps them in its own key store, and a
cloud that serves many users keeps one state per user in its own database: the
storage is whatever object has `load()` and `save(state)` and keeps the
contract described on DeviceStorage.
"""
from __future__ import annotations

import json
import os
from typing import Any

from .device import StaleStateError

try:  # POSIX
    import fcntl

    def _lock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX)

except ImportError:  # Windows
    import msvcrt

    def _lock(fd: int) -> None:
        # Blocks, retrying for about ten seconds, then raises OSError.
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)


class FileStorage:
    """One file per user, readable only by the owner of the process.

    A save is refused unless it is the next revision after what the file
    holds, so two processes that open the same file by mistake cannot
    overwrite each other's work. The check and the write happen under a lock
    on a file beside it.
    """

    def __init__(self, path: str) -> None:
        self._path = os.path.abspath(path)

    def load(self) -> dict[str, Any] | None:
        if not os.path.exists(self._path):
            return None
        with open(self._path, encoding="utf-8") as handle:
            return json.load(handle)

    def save(self, state: dict[str, Any]) -> None:
        folder = os.path.dirname(self._path)
        # The folder is made if it is not there, for the owner of the process only.
        os.makedirs(folder, mode=0o700, exist_ok=True)
        text = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        lock = os.open(f"{self._path}.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            _lock(lock)
            stored = self.load()
            if stored is not None and state.get("rev", 0) != stored.get("rev", 0) + 1:
                raise StaleStateError()
            # Written beside the file, forced to disk, then moved into place: a crash never leaves half a
            # state, and the state is on disk before the relay is told its messages arrived.
            # A process that died while saving left its half-written copy, keys included. Nobody else is writing now.
            name = os.path.basename(self._path)
            for other in os.listdir(folder):
                if other.startswith(name + ".") and other.endswith(".tmp"):
                    try:
                        os.unlink(os.path.join(folder, other))
                    except OSError:
                        pass
            temp = f"{self._path}.{os.getpid()}.tmp"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                view = memoryview(text)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(temp, 0o600)
            os.replace(temp, self._path)
            # The rename itself is made durable too, where the system lets a folder be synced.
            try:
                directory = os.open(folder, os.O_RDONLY)
            except OSError:
                return
            try:
                os.fsync(directory)
            except OSError:
                pass
            finally:
                os.close(directory)
        finally:
            os.close(lock)
