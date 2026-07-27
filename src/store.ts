import { AccessCodeCredential, AuditEvent, IdentityLink, Role, Scope, StaffProfile, VendorMembership } from './domain.js';
import { GovernanceError } from './errors.js';

const scopeKey = (scope: Scope) => `${scope.tenantId}\u0000${scope.vendorId}`;
const scopedId = (scope: Scope, id: string) => `${scopeKey(scope)}\u0000${id}`;

export class MemoryGovernanceStore {
  private readonly staff = new Map<string, StaffProfile>();
  private readonly memberships = new Map<string, VendorMembership>();
  private readonly identityLinks = new Map<string, IdentityLink>();
  private readonly roles = new Map<string, Role>();
  private readonly credentials = new Map<string, AccessCodeCredential>();
  private readonly audits: AuditEvent[] = [];
  saveStaff(record: StaffProfile): void { this.staff.set(scopedId(record, record.id), structuredClone(record)); }
  getStaff(scope: Scope, id: string) { const value = this.staff.get(scopedId(scope, id)); return value && structuredClone(value); }
  listStaff(scope: Scope): StaffProfile[] { return [...this.staff.values()].filter(value => scopeKey(value) === scopeKey(scope)).map(value => structuredClone(value)); }
  saveMembership(record: VendorMembership): void { this.memberships.set(scopedId(record, record.id), structuredClone(record)); }
  membershipForStaff(scope: Scope, staffId: string) {
    const value = [...this.memberships.values()].find(item => scopeKey(item) === scopeKey(scope) && item.staffId === staffId);
    return value && structuredClone(value);
  }
  saveIdentityLink(record: IdentityLink): void { this.identityLinks.set(scopedId(record, record.staffId), structuredClone(record)); }
  getIdentityLink(scope: Scope, staffId: string) { const value = this.identityLinks.get(scopedId(scope, staffId)); return value && structuredClone(value); }
  saveRole(record: Role): void { this.roles.set(scopedId(record, record.id), structuredClone(record)); }
  getRole(scope: Scope, id: string) { const value = this.roles.get(scopedId(scope, id)); return value && structuredClone(value); }
  listRoles(scope: Scope): Role[] { return [...this.roles.values()].filter(value => scopeKey(value) === scopeKey(scope)).map(value => structuredClone(value)); }
  saveCredential(record: AccessCodeCredential): void { this.credentials.set(scopedId(record, record.staffId), structuredClone(record)); }
  getCredential(scope: Scope, staffId: string) { const value = this.credentials.get(scopedId(scope, staffId)); return value && structuredClone(value); }
  appendAudit(event: AuditEvent): void { this.audits.push(Object.freeze(structuredClone(event))); }
  listAudit(scope: Scope): AuditEvent[] { return this.audits.filter(value => scopeKey(value) === scopeKey(scope)).map(value => structuredClone(value)); }
  updateAudit(): never { throw new GovernanceError('audit_immutable', 'Audit events are append-only.', 405); }
}
