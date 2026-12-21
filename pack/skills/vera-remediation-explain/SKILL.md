---
name: vera-remediation-explain
description: Explain verified findings to the application owner in plain language with a concrete fix and a retest command.
version: 0.3.0
tools: []
inputs:
  - verified findings with redacted evidence
outputs:
  - owner-readable explanation and remediation per finding
---
# Remediation explanation

For each verified finding write four short parts:

1. **What we saw** — the confirming observation, quoting only redacted evidence.
2. **Why it matters** — the realistic consequence, without step-by-step misuse.
3. **How to fix it** — the specific change (encode output, parameterise the query,
   check the role on the server, set the header).
4. **How to check the fix** — the retest command from the finding.

Keep severity as verified. Do not speculate beyond the evidence.
