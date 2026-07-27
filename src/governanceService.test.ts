import assert from 'node:assert/strict';
import test from 'node:test';
import { Actor, PERMISSIONS, Role } from './domain.js';
import { GovernanceError } from './errors.js';
import { GovernanceService } from './governanceService.js';
import { MemoryGovernanceStore } from './store.js';

const owner = (vendorId = 'vendor-1'): Actor => ({
  tenantId: vendorId, vendorId, staffId: 'owner-1', roleId: 'owner',
  permissions: Object.values(PERMISSIONS),
});
const roleInput = (overrides: Partial<Omit<Role, 'tenantId' | 'vendorId' | 'createdAt' | 'updatedAt'>> = {}) => ({
  id: 'cashier', name: 'Cashier', description: 'POS access', type: 'SYSTEM' as const,
  menuIds: ['pos'], permissions: ['sale.create'], active: true, protected: true, ...overrides,
});

test('staff reads are tenant isolated and unresolved identity is explicit', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const created = service.createStaff(owner(), { name: 'Tariro', email: 'tariro@example.test' });
  assert.equal(created.identityLink.status, 'REQUIRES_IDENTITY_LINK');
  assert.equal(service.listStaff(owner()).length, 1);
  assert.equal(service.listStaff(owner('vendor-2')).length, 0);
  assert.throws(() => service.staffView(owner('vendor-2'), created.profile.id), /not found/i);
});

test('protected roles require owner authority and self role assignment is blocked', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  service.saveRole(owner(), roleInput());
  const manager: Actor = { ...owner(), staffId: 'manager-1', permissions: [PERMISSIONS.ROLE_WRITE] };
  assert.throws(
    () => service.saveRole(manager, roleInput({ description: 'Changed' })),
    (error: unknown) => error instanceof GovernanceError && error.code === 'protected_role',
  );
  const self = service.createStaff(owner(), { name: 'Owner', email: 'owner@example.test' });
  const selfActor = { ...owner(), staffId: self.profile.id };
  assert.throws(
    () => service.assignMembership(selfActor, self.profile.id, 'cashier'),
    (error: unknown) => error instanceof GovernanceError && error.code === 'self_escalation',
  );
});

test('access codes are stored as scrypt verifiers and are never returned', async () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const created = service.createStaff(owner(), { name: 'Rudo', email: 'rudo@example.test' });
  const response = await service.resetAccessCode(owner(), created.profile.id, '839201');
  assert.equal(JSON.stringify(response).includes('839201'), false);
  assert.equal(JSON.stringify(store.getCredential(owner(), created.profile.id)).includes('839201'), false);
  assert.equal(await service.verifyAccessCode(owner(), created.profile.id, '839201'), true);
  assert.equal(await service.verifyAccessCode(owner(), created.profile.id, '000000'), false);
});

test('audit events are append-only and tenant scoped', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  service.createStaff(owner(), { name: 'Nyasha', email: 'nyasha@example.test' });
  assert.equal(service.auditLog(owner()).length, 1);
  assert.equal(service.auditLog(owner('vendor-2')).length, 0);
  assert.throws(() => store.updateAudit(), /append-only/);
});

test('permission checks fail closed', () => {
  const service = new GovernanceService(new MemoryGovernanceStore());
  assert.throws(
    () => service.listStaff({ ...owner(), permissions: [] }),
    (error: unknown) => error instanceof GovernanceError && error.code === 'permission_denied',
  );
});
