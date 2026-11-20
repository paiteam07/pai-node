"""Device state in one file, for trying things out and for small deployments.

The file holds private keys. A product keeps them in its own key store, and a
cloud that serves many users keeps one state per user in its own database: the
storage is whatever object has `load()` and `save(state)`.
"""
from __future__ import annotations

import json
import os
from typing import Any


class FileStorage:
    def __init__(self, path: str) -> None:
        self._path = path

    def load(self) -> dict[str, Any] | None:
        if not os.path.exists(self._path):
            return None
        with open(self._path, encoding="utf-8") as handle:
            return json.load(handle)

    def save(self, state: dict[str, Any]) -> None:
        # Written beside the file, forced to disk, then moved into place: a crash never leaves half a state,
        # and the state is on disk before the relay is told its messages arrived.
        temp = f"{self._path}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(temp, 0o600)
        os.replace(temp, self._path)
