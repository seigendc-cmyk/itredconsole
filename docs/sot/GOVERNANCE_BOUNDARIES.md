# Governance Boundaries

The console may administer staff profiles, memberships, roles, permissions, access-code policy, entitlement
decisions, billing requests, delivery governance and stocktake governance.

It must not:

- create or infer Firebase Authentication identities;
- mark an invoice paid without payment-provider acknowledgement;
- mark a delivery complete without the delivery adapter's confirmation;
- write inventory balances directly;
- edit completed sales or statutory documents;
- weaken POS service or Firestore enforcement.

Every external operation uses an adapter with an explicit acknowledgement result.
