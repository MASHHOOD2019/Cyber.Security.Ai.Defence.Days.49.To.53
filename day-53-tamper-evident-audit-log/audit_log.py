"""Tamper-evident audit log: append-only JSON Lines with a SHA-256 chain.

An audit log is only evidence if you can tell whether someone changed it.
Each entry commits to the hash of the entry before it, so editing,
deleting or reordering any past entry breaks every later link and a
verifier finds the first divergence. That is tamper *evidence*, not
tamper proofing: whoever controls the file can rebuild a consistent
chain from scratch, which is why the verifier accepts an externally
anchored head hash (and entry count) recorded somewhere the log writer
cannot rewrite - a ticket, a second system, a signed checkpoint. With
the anchor, truncation and full-history rewrites are caught too.

Design choices that matter:
  * Hash the canonical encoding (sorted keys, tight separators), never a
    repr, so verification is stable across writers and languages.
  * Sequence numbers start at 1 and must be contiguous; timestamps must
    be non-decreasing. Both are checked, because a chain alone does not
    stop an entry being replayed at a different position.
  * The writer verifies the existing log before appending and refuses to
    extend a broken chain - appending to tampered history would launder
    it into a longer, plausible-looking log.
  * Details must be JSON-serialisable scalars/structures; secrets do not
    belong in audit logs, so keys that look like credentials are refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

GENESIS = "0" * 64
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)",
    re.IGNORECASE,
)


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _entry_hash(entry_without_hash: dict) -> str:
    return hashlib.sha256(_canonical(entry_without_hash)).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head_hash: str           # hash of last entry, GENESIS when empty
    error: str | None = None
    first_bad_seq: int | None = None


def _check_details(details: dict) -> None:
    for key in details:
        if _SECRET_KEY_RE.search(str(key)):
            raise ValueError(
                f"refusing to log credential-shaped field: {key!r}")
    try:
        _canonical(details)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"details must be JSON-serialisable: {exc}") from exc


def verify_lines(lines: list[str], expected_head: str | None = None,
                 expected_count: int | None = None) -> VerifyResult:
    prev = GENESIS
    last_ts: str | None = None
    count = 0
    for raw in lines:
        if not raw.strip():
            continue
        count += 1
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            return VerifyResult(False, count, prev, "invalid_json", count)
        if not isinstance(entry, dict):
            return VerifyResult(False, count, prev, "entry_not_object", count)
        seq = entry.get("seq")
        if seq != count:
            return VerifyResult(False, count, prev,
                                f"sequence_gap:expected {count} got {seq}",
                                count)
        if entry.get("prev") != prev:
            return VerifyResult(False, count, prev, "prev_link_mismatch",
                                count)
        stored = entry.get("hash")
        body = {k: v for k, v in entry.items() if k != "hash"}
        if stored != _entry_hash(body):
            return VerifyResult(False, count, prev, "hash_mismatch", count)
        ts = entry.get("ts")
        if not isinstance(ts, str) or (last_ts is not None and ts < last_ts):
            return VerifyResult(False, count, prev,
                                "timestamp_regression", count)
        last_ts = ts
        prev = stored
    if expected_count is not None and count != expected_count:
        return VerifyResult(False, count, prev,
                            f"count_mismatch:expected {expected_count} "
                            f"got {count}", None)
    if expected_head is not None and prev != expected_head:
        return VerifyResult(False, count, prev,
                            "head_anchor_mismatch", None)
    return VerifyResult(True, count, prev)


def verify_file(path: str | Path, expected_head: str | None = None,
                expected_count: int | None = None) -> VerifyResult:
    p = Path(path)
    if not p.exists():
        return VerifyResult(True, 0, GENESIS)
    return verify_lines(p.read_text(encoding="utf-8").splitlines(),
                        expected_head, expected_count)


class AuditLog:
    """Append-only writer. Verifies before extending; fsyncs each entry
    by default so a crash cannot silently lose the tail of the record."""

    def __init__(self, path: str | Path, fsync: bool = True):
        self.path = Path(path)
        self.fsync = fsync
        result = verify_file(self.path)
        if not result.ok:
            raise ValueError(
                f"refusing to extend broken audit log {self.path}: "
                f"{result.error} at seq {result.first_bad_seq}")
        self._seq = result.entries
        self._head = result.head_hash
        self._last_ts: str | None = None
        if self._seq:
            last = json.loads(
                self.path.read_text(encoding="utf-8").splitlines()[-1])
            self._last_ts = last["ts"]

    @property
    def head_hash(self) -> str:
        """Anchor this outside the log writer's control."""
        return self._head

    @property
    def entries(self) -> int:
        return self._seq

    def append(self, ts: str, actor: str, action: str, outcome: str,
               details: dict | None = None) -> dict:
        if not ts or not actor or not action or not outcome:
            raise ValueError("ts, actor, action and outcome are required")
        if self._last_ts is not None and ts < self._last_ts:
            raise ValueError("timestamp regression refused")
        details = details or {}
        _check_details(details)
        entry = {
            "seq": self._seq + 1,
            "ts": ts,
            "actor": actor,
            "action": action,
            "outcome": outcome,
            "details": details,
            "prev": self._head,
        }
        entry["hash"] = _entry_hash(entry)
        line = _canonical(entry).decode("utf-8") + "\n"
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            if self.fsync:
                os.fsync(fh.fileno())
        self._seq += 1
        self._head = entry["hash"]
        self._last_ts = ts
        return entry


if __name__ == "__main__":
    import sys
    import tempfile

    if len(sys.argv) > 1:
        result = verify_file(sys.argv[1],
                             expected_head=(sys.argv[2]
                                            if len(sys.argv) > 2 else None))
        print(result)
        raise SystemExit(0 if result.ok else 1)

    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        log = AuditLog(log_path)
        log.append("2026-12-31T09:00:00+05:00", "operator-7",
                   "valve.open", "allowed", {"valve": "V-201"})
        log.append("2026-12-31T09:01:00+05:00", "agent-3",
                   "tool.call", "denied", {"tool": "shell"})
        print(f"entries={log.entries} head={log.head_hash[:16]}...")
        print("verify:", verify_file(log_path, log.head_hash, log.entries))
