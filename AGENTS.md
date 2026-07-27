# iTred Governance Console Agent Rules

- Preserve tenant isolation on every read and write.
- A staff email, vendor ID, document ID or access code is not proof of Firebase identity.
- Never store or log plaintext access codes, passwords, tokens, card data or encryption keys.
- Roles and permissions are enforced in services; UI visibility is not authorisation.
- System roles are protected. Self-escalation and removal of the last active owner are forbidden.
- Audit events are append-only.
- Payment, identity-provider, fiscal, notification and inventory systems are adapter boundaries.
- Do not represent an external action as successful before its authoritative adapter confirms it.
- Do not commit `.env`, credentials, databases, build output or caches.
