# iTred Governance Console

Standalone governance backend for iTred Commerce POS.

This repository owns administrative policy and approval boundaries. It does not create Firebase Authentication
identities, accept payments, mutate POS sales, or directly alter inventory.

## Initial capabilities

- tenant-scoped staff profiles and membership records;
- explicit Firebase identity-link state;
- protected roles and menu permissions;
- scrypt-derived staff access-code verifiers;
- append-only governance audit events;
- billing, delivery and stocktake governance adapter boundaries;
- health and readiness endpoints.

## Development

```powershell
npm install
npm test
npm run lint
npm run build
npm start
```

The initial in-memory repository is for development and contract testing only. Production deployment must provide
an authorised durable persistence adapter and authenticated request principal.
