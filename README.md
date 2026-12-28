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

## Contributors

- **Mashhood Ali** ([@MASHHOOD2019](https://github.com/MASHHOOD2019)) - author and maintainer.

## License

MIT. See [LICENSE](LICENSE).
