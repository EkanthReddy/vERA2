---
name: vera-auth-boundary-review
description: Compare what operator-configured roles can read to find authorization gaps without using credentials directly.
version: 0.3.0
tools: [confirm_authz_boundary]
inputs:
  - surface inventory
  - role names from the scope summary (values are always redacted)
outputs:
  - authorization candidate findings
---
# Authorization boundary review

1. From the inventory, pick endpoints that look role-sensitive: account, admin,
   billing, settings, object IDs in the path or query.
2. For each, call confirm_authz_boundary with a higher and a lower role.
3. Read the result:
   - same content for both roles, unauthenticated request refused → candidate gap;
   - same content for everyone including unauthenticated → public, not a gap;
   - different content → boundary holds.
4. You refer to roles by name only. Credential values are never shown to you.
5. Do not try other users' identifiers or change any data to "prove more".
