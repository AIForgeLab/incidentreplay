# IncidentReplay rules for AI assistants
- Rules decide, the narrative engine explains. Never let generated text create findings.
- Every claim must cite stored event IDs, and code must verify them (`backend/app/ai/verify.py`).
- Label statements Fact or Inference with Low/Medium/High confidence.
- Synthetic or public data only. Never commit real logs, keys or `.env`.
- Never promise guaranteed detection or legal conclusions.
- Out of scope: EDR agent, real-time streaming, malware sandbox, autonomous remediation, multi-cloud, deep PCAP.
- Run `cd backend && python -m pytest -q` and `python -m mypy app --ignore-missing-imports` before finishing.
