# Audit and Tenancy

All repositories require tenant and vendor scope. Cross-scope identifiers must return not found rather than leak
record existence.

Governance changes append audit events containing event ID, version, tenant, vendor, actor, action, entity,
outcome, reason code, occurrence time and recorded time. Audit events cannot be updated or deleted.
