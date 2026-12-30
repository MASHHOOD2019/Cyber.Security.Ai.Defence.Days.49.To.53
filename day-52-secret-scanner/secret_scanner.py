"""Pre-commit secret scanner: provider patterns + entropy + allowlist.

Hardcoded secrets are still the most common way credentials leak:
GitGuardian counted 28.65 million new hardcoded secrets in public
GitHub commits in 2025, and most credentials leaked in 2022 were
still valid years later. Deleting the line is not remediation;
rotation is. This scanner is the cheap first line of defence that
runs before the commit exists.

Design choices that keep false positives low enough to stay enabled:
  * provider-shaped patterns first (prefixes exist to be detectable),
  * generic assignments only count when the value also has high
    Shannon entropy and is not a known placeholder,
  * findings are redacted and fingerprinted, never printed in full,
  * allowlist entries carry a reason and an expiry date; an expired
    entry stops suppressing, so exceptions cannot become permanent.
"""

from __future__ import annotations

import hashlib
import math
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

SEVERITY_ORDER = {"medium": 1, "high": 2, "critical": 3}

# Provider-shaped patterns. The pattern text itself is not a secret.
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key-id", "critical",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "high",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-fine-grained-pat", "high",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack-token", "high",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-live-key", "critical",
     re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("private-key-block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", "medium",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("connection-string-password", "critical",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)"
                r"://[^/\s:@]+:([^/\s@]{4,})@")),
]

GENERIC_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(?:api[_-]?key|secret|token|password|passwd|auth[_-]?key|
         access[_-]?key|private[_-]?key|client[_-]?secret)\b
    \s*[:=]\s*
    ["']([^"'\s]{12,})["']
    """
)

PLACEHOLDER_MARKERS = (
    "example", "your_", "your-", "changeme", "placeholder", "xxxx",
    "<", ">", "${", "{{", "os.environ", "getenv", "process.env",
    "redacted", "dummy", "sample", "todo", "insert-", "replace-",
)

MIN_GENERIC_ENTROPY = 3.5  # bits per character


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:16]


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}...{secret[-2:]} ({len(secret)} chars)"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    fingerprint: str
    redacted: str


@dataclass(frozen=True)
class AllowlistEntry:
    fingerprint: str
    reason: str
    expires: date  # suppression stops after this date


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def scan_text(text: str, path: str = "<text>",
              allowlist: tuple[AllowlistEntry, ...] = (),
              today: date | None = None) -> list[Finding]:
    today = today or date.today()
    active_allowlist = {e.fingerprint for e in allowlist if e.expires >= today}
    best: dict[str, Finding] = {}

    def record(rule: str, severity: str, secret: str, line_no: int) -> None:
        fp = fingerprint(secret)
        if fp in active_allowlist:
            return
        finding = Finding(rule, severity, path, line_no, fp, redact(secret))
        existing = best.get(fp)
        if existing is None or SEVERITY_ORDER[severity] > SEVERITY_ORDER[existing.severity]:
            best[fp] = finding

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule, severity, pattern in PATTERNS:
            for match in pattern.finditer(line):
                secret = match.group(1) if match.groups() else match.group(0)
                if not _is_placeholder(secret):
                    record(rule, severity, secret, line_no)
        for match in GENERIC_ASSIGNMENT.finditer(line):
            value = match.group(1)
            if _is_placeholder(value):
                continue
            if shannon_entropy(value) >= MIN_GENERIC_ENTROPY:
                record("generic-high-entropy-assignment", "medium", value, line_no)

    return sorted(best.values(),
                  key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line))


MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "target"}


def scan_paths(paths: list[Path],
               allowlist: tuple[AllowlistEntry, ...] = (),
               today: date | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for root in paths:
        files = [root] if root.is_file() else [
            p for p in sorted(root.rglob("*"))
            if p.is_file() and not (set(p.parts) & SKIP_DIRS)
        ]
        for file in files:
            try:
                if file.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = file.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:8192]:
                continue  # binary
            findings.extend(scan_text(raw.decode("utf-8", "replace"),
                                      str(file), allowlist, today))
    return findings


def format_findings(findings: list[Finding]) -> str:
    if not findings:
        return "no secrets found"
    lines = [
        f"{f.severity.upper():8} {f.rule} {f.path}:{f.line} "
        f"fingerprint={f.fingerprint} value={f.redacted}"
        for f in findings
    ]
    lines.append(f"{len(findings)} finding(s). Rotate the credential; "
                 "deleting the line does not un-leak it.")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: secret_scanner.py PATH [PATH...]", file=sys.stderr)
        return 2
    findings = scan_paths([Path(a) for a in argv])
    print(format_findings(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
