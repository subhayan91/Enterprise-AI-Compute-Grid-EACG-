"""Append-only, hash-chained audit log. Never pass prompt or completion text to it."""

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(record: dict) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._last = GENESIS
        if self.path.exists():
            lines = self.path.read_text().splitlines()
            if lines:
                self._last = json.loads(lines[-1])["hash"]

    def write(self, event: str, **fields) -> None:
        with self._lock:
            record = {"ts": time.time(), "event": event, "prev": self._last, **fields}
            record["hash"] = _digest(record)
            with self.path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
            self._last = record["hash"]

    def tail(self, count: int) -> list:
        """Newest records first."""
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            f.seek(max(0, self.path.stat().st_size - count * 600))
            lines = f.read().split(b"\n")
        if len(lines) > count:
            lines = lines[1:]  # the first one may be cut off
        out = []
        for line in reversed(lines[-count - 1:]):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            out.append({k: v for k, v in r.items() if k not in ("hash", "prev")})
        return out


def verify(path) -> bool:
    """True if no record was edited, reordered or removed from the middle.

    Truncating the tail is NOT detected; ship records to external storage for that.
    """
    prev = GENESIS
    for line in Path(path).read_text().splitlines():
        record = json.loads(line)
        claimed = record.pop("hash")
        if record["prev"] != prev or _digest(record) != claimed:
            return False
        prev = claimed
    return True
