---
name: vera-business-logic-mapping
description: Map workflows whose safety depends on role or order, test what can be tested read-only, and record the rest as unknown.
version: 0.3.0
tools: [confirm_authz_boundary, confirm_header_config]
inputs:
  - surface inventory
outputs:
  - candidate findings
  - coverage ledger "unknown" entries with reasons
---
# Business-logic mapping

1. Group inventory endpoints into workflows (sign-up, checkout, invite, reset).
2. For each step, ask: who should be allowed here, and does the step assume an
   earlier step happened?
3. Test role assumptions with confirm_authz_boundary and transport assumptions with
   confirm_header_config.
4. Anything that would need a state-changing request to test is recorded as
   "unknown — needs an operator-approved write route", not attempted.
