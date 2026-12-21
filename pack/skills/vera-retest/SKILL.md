---
name: vera-retest
description: Independently re-confirm a candidate with a fresh canary and connection, then confirm or downgrade it.
version: 0.3.0
tools: [independent_retest]
inputs:
  - candidate or finding ID
outputs:
  - verification result (confirmed / downgraded, with reason)
---
# Independent retest

1. Take one candidate ID at a time.
2. Call independent_retest once. It re-runs the same confirmation with a fresh
   canary and a fresh connection under the same scope and budget.
3. Report the outcome exactly: confirmed, or downgraded with the reason.
4. Never upgrade a result yourself, and never retry until it passes.
