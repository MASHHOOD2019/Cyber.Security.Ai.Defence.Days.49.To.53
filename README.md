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
