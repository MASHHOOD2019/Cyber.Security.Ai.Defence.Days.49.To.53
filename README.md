# Cyber Security AI Defence - Days 49 to 53

AI-powered cyber defence engineering. The 2027 threat is not a human
hacker at a keyboard; it is an autonomous agent probing systems faster
than any person. Defence has to be agent-aware too.

## Day 49 - AI Agent Honeypot and Distraction Defence

`agent_honeypot.py` implements a decoy surface defence:

- Decoy endpoints, decoy credentials and decoy playgrounds that no
  legitimate user or legitimate agent ever touches, so any interaction
  is malicious by construction.
- Per-actor scoring: decoy hits, decoy token use and machine-speed
  bursts accumulate into a risk score.
- Graduated response: allow, watch, distract, block. Autonomous agents
  get fed decoy content to burn their budget; humans get watched;
  decoy-token use blocks immediately.

Run it:

```bash
python3 agent_honeypot.py
python3 -m unittest discover -s tests -v
```

Design notes: standard library only, deterministic scoring (auditable,
no black box), thresholds validated at construction, actors scored
independently so one attacker cannot poison a legitimate user's score.

## Day 50 - Indirect Prompt-Injection Firewall

[`day-50-injection-firewall/`](day-50-injection-firewall/) - prompt
injection is LLM01 in the OWASP Top 10 for LLM Applications (2025), and
the indirect form is the dangerous one: instructions hidden in an email,
web page or ticket steer an agent that then acts with the user's
permissions. No text filter is perfect, so the defence here is layered
and architectural. Sources: https://pavlab.dev/blog/ai-agent-prompt-injection/
and https://softboom.it/en/guides/prompt-injection-ai-agent-security

Layer 1 scans untrusted content deterministically (instruction override,
exfiltration bait, tool-call bait, secrecy bait, hidden zero-width text,
encoded payloads) into an auditable risk score. Layer 2 is an action
policy in ordinary code, never the model: irreversible actions need human
approval, outbound destinations must be allowlisted. Layer 3 blocks the
lethal trifecta outright: private data + untrusted content + external
send in one task. 10 unit tests pass.

![Day 50 actual test output](docs/screenshots/day-50-output.svg)

```bash
cd day-50-injection-firewall
python3 -m unittest -v
```

## Day 51 - Agent Tool-Call Policy Gateway (Excessive Agency)

[`day-51-agent-tool-gateway/`](day-51-agent-tool-gateway/) - excessive
agency is LLM06 in the OWASP Top 10 for LLM Applications (2025): an agent
with too many tools, too much permission, or too much autonomy takes a
damaging action from manipulated output. The fix is not a smarter prompt;
it is a policy gateway in ordinary code between the model and every tool.
Sources: https://dev.to/wendelas/your-ai-agent-has-too-much-access-1gck and
https://docs.bytehide.com/products/code/sast/owasp/llm06-2025

Design: per-task tool allowlist (anything unlisted fails closed),
identity and tenant taken only from the session with owner fields stripped
recursively from model-supplied arguments, high-impact tools requiring a
human approval token bound to the exact call fingerprint with expiry and
single use, an exact-host egress allowlist that blocks lookalike
subdomains and metadata addresses, sliding-window rate limits, a
per-session action budget, argument schema validation, and an audit log
of every decision with a stable reason code (raw arguments never logged).

13 unit tests pass.

![Day 51 actual test output](docs/screenshots/day-51-output.svg)

```bash
cd day-51-agent-tool-gateway
python3 -m unittest -v
```

## Day 52 - Pre-Commit Secret Scanner

[`day-52-secret-scanner/`](day-52-secret-scanner/) - hardcoded secrets
are still the most common way credentials leak, and deleting the line
afterwards does not un-leak them: rotation does. The cheap defence is
catching the secret before the commit exists.

Research basis: GitGuardian counted 28.65 million new hardcoded
secrets in public GitHub commits in 2025 (up 34% year over year), with
AI-service secrets up 81%, and most credentials leaked in 2022 still
valid years later. Independent scanner benchmarks trace false positives
mainly to generic regexes and weak entropy checks, which is why this
scanner layers provider-shaped patterns first and entropy second.
Sources: https://www.gitguardian.com/state-of-secrets-sprawl-report-2025
and https://appsecsanta.com/research/secrets-sprawl-statistics

Design: provider-shaped patterns (AWS, GitHub, Slack, Stripe, private
key blocks, JWTs, connection-string passwords), generic assignments
only when the value clears a Shannon-entropy threshold and is not a
known placeholder, findings redacted and fingerprinted so the scanner
never prints a full secret into CI logs, deduplication keeping the
highest severity, and an allowlist whose entries carry a reason and an
expiry date - an expired exception stops suppressing, so allowlists
cannot quietly become permanent. Directory scans skip binaries, `.git`,
and oversized files.

13 unit tests pass. Test fixtures assemble fake secrets at runtime, so
this repository itself contains no credential-shaped strings.

![Day 52 actual test output](docs/screenshots/day-52-output.svg)

```bash
cd day-52-secret-scanner
python3 -m unittest -v
python3 secret_scanner.py /path/to/repo
```

## Day 53 - Tamper-Evident Audit Log

[`day-53-tamper-evident-audit-log/`](day-53-tamper-evident-audit-log/) -
an audit log is only evidence if you can tell whether someone changed
it. Each entry commits to the SHA-256 hash of the entry before it, so
editing, deleting or reordering any past entry breaks every later link
and the verifier names the first divergence.

Research basis: NIST SP 800-92 describes log integrity checking by
message digest, and SP 800-53 control AU-9 requires protecting audit
information from modification and deletion, with AU-9(3) calling for
cryptographic mechanisms. A hash chain extends file-level digests to
individual events; it gives tamper evidence, not tamper proofing, so
the head hash must be anchored somewhere the log writer cannot rewrite
or a full-history rebuild stays internally consistent. Sources:
https://aurima.software/articles/secrets/verify-audit-log-hash-chain
and https://www.skovos.ai/guides/what-is-a-tamper-evident-audit-trail/

Design: append-only JSON Lines, canonical encoding (sorted keys, tight
separators) hashed so verification is stable across writers, contiguous
sequence numbers and non-decreasing timestamps checked as well as the
chain, fsync per entry, and a writer that verifies the existing log
before appending and refuses to extend a broken chain - appending to
tampered history would launder it. Credential-shaped detail keys are
refused outright: secrets do not belong in audit logs. The verifier
accepts an externally anchored head hash and entry count, which is what
catches truncation and full rewrites.

Tests: 14/14 unittest cases pass, breaking the log four ways (edit,
delete, reorder, truncate/rewrite against the anchor).

```bash
cd day-53-tamper-evident-audit-log
python3 -m unittest -v
python3 audit_log.py /path/to/audit.jsonl <anchored-head-hash>
```

![Day 53 actual test output](docs/screenshots/day-53-output.svg)

## Contributors

- **Mashhood Ali** ([@MASHHOOD2019](https://github.com/MASHHOOD2019)) - author and maintainer.

## License

MIT. See [LICENSE](LICENSE).
