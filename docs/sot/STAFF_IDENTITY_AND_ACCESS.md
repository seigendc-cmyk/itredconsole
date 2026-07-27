# Staff Identity and Access

- `StaffProfile` is an application staff record.
- `VendorMembership` grants a staff profile membership in one tenant/vendor.
- `IdentityLink` links a staff profile to a verified external subject only after an approved identity-provider flow.
- `AccessCodeCredential` is a POS credential, not a Firebase identity.
- Plaintext access codes are accepted only transiently over an authenticated administrative request and are replaced
  immediately by a salted scrypt verifier.
- Existing codes are never retrievable.
- Protected owners cannot be removed by self-action or by an actor lacking owner-administration authority.
