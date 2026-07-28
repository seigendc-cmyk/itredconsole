import assert from 'node:assert/strict';
import test from 'node:test';
import {
  Actor, PERMISSIONS, POS_APPLICATION_ID,
  POS_APPLICATION_INSTANCE_SCHEMA_VERSION, Role,
} from './domain.js';
import { GovernanceError } from './errors.js';
import { GovernanceService } from './governanceService.js';
import { GovernanceStore, MemoryGovernanceStore } from './store.js';

const owner = (vendorId = 'vendor-1'): Actor => ({
  tenantId: vendorId, vendorId, staffId: 'owner-1', roleId: 'owner',
  permissions: Object.values(PERMISSIONS),
});
const roleInput = (overrides: Partial<Omit<Role, 'tenantId' | 'vendorId' | 'createdAt' | 'updatedAt'>> = {}) => ({
  id: 'cashier', name: 'Cashier', description: 'POS access', type: 'SYSTEM' as const,
  menuIds: ['pos'], permissions: ['sale.create'], active: true, protected: true, ...overrides,
});
const applicationActor = (tenantId = 'tenant-1', vendorId = 'vendor-1'): Actor => ({
  tenantId, vendorId, staffId: 'owner-1', roleId: 'owner',
  permissions: Object.values(PERMISSIONS),
});
const registrationInput = (overrides: Partial<Parameters<GovernanceService['registerApplicationInstance']>[1]> = {}) => ({
  applicationId: POS_APPLICATION_ID,
  instanceName: 'Main till',
  deviceId: 'device-001',
  schemaVersion: POS_APPLICATION_INSTANCE_SCHEMA_VERSION,
  appVersion: '1.0.0',
  ...overrides,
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

test('application registration uses the store interface and server-owned contract fields', () => {
  const store: GovernanceStore = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const instance = service.registerApplicationInstance(applicationActor(), registrationInput({
    deviceId: '  device-001  ',
  }));
  assert.equal(instance.applicationType, 'POS');
  assert.equal(instance.deviceId, 'device-001');
  assert.equal(instance.status, 'REGISTERED');
  assert.equal(instance.platformStatus, 'ACTIVE');
  assert.equal(instance.tenantId, 'tenant-1');
  assert.equal(instance.vendorId, 'vendor-1');
  assert.ok(instance.id);
  assert.ok(instance.registeredAt);
});

test('duplicate active device registration is idempotent and vendor isolated', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const first = service.registerApplicationInstance(applicationActor(), registrationInput());
  const duplicate = service.registerApplicationInstance(applicationActor(), registrationInput());
  const otherVendor = service.registerApplicationInstance(
    applicationActor('tenant-1', 'vendor-2'),
    registrationInput(),
  );
  assert.equal(duplicate.id, first.id);
  assert.notEqual(otherVendor.id, first.id);
  assert.equal(store.listApplicationInstances(applicationActor()).length, 1);
  assert.equal(store.listApplicationInstances(applicationActor('tenant-1', 'vendor-2')).length, 1);
  assert.equal(
    store.listAudit(applicationActor()).filter(event => event.action === 'APPLICATION_INSTANCE_REGISTERED').length,
    1,
  );
});

test('application registration fails closed and rejects unsupported schemas', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const noPermission = { ...applicationActor(), permissions: [] };
  assert.throws(
    () => service.registerApplicationInstance(noPermission, registrationInput()),
    (error: unknown) => error instanceof GovernanceError && error.code === 'permission_denied',
  );
  assert.throws(
    () => service.registerApplicationInstance(applicationActor(), registrationInput({ schemaVersion: 999 })),
    (error: unknown) => error instanceof GovernanceError && error.code === 'schema_version_unsupported',
  );
  assert.deepEqual(
    store.listAudit(applicationActor()).map(event => event.action),
    ['APPLICATION_INSTANCE_REGISTRATION_DENIED', 'APPLICATION_INSTANCE_REGISTRATION_DENIED'],
  );
});

test('heartbeat updates operational fields but cannot modify platform status', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const instance = service.registerApplicationInstance(applicationActor(), registrationInput());
  const heartbeatInput = {
    appVersion: '1.1.0',
    schemaVersion: POS_APPLICATION_INSTANCE_SCHEMA_VERSION,
    status: 'ONLINE' as const,
    configurationVersion: 'config-2',
    entitlementVersion: 'entitlement-3',
    lastSuccessfulSyncAt: '2026-07-28T10:00:00.000Z',
    platformStatus: 'SUSPENDED',
  };
  const updated = service.heartbeatApplicationInstance(applicationActor(), instance.id, heartbeatInput);
  const repeated = service.heartbeatApplicationInstance(applicationActor(), instance.id, heartbeatInput);
  assert.equal(updated.status, 'ONLINE');
  assert.equal(repeated.id, instance.id);
  assert.equal(updated.platformStatus, 'ACTIVE');
  assert.equal(updated.configurationVersion, 'config-2');
  assert.equal(updated.entitlementVersion, 'entitlement-3');
  assert.equal(updated.lastSuccessfulSyncAt, '2026-07-28T10:00:00.000Z');
  assert.ok(updated.lastHeartbeatAt);
  assert.equal(updated.deviceId, instance.deviceId);
});

test('cross-tenant heartbeat returns not found and retired instances reject heartbeat', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const scope = applicationActor();
  const instance = service.registerApplicationInstance(scope, registrationInput());
  const heartbeat = {
    appVersion: '1.1.0',
    schemaVersion: POS_APPLICATION_INSTANCE_SCHEMA_VERSION,
    status: 'DEGRADED' as const,
  };
  assert.throws(
    () => service.heartbeatApplicationInstance(applicationActor('tenant-2', 'vendor-1'), instance.id, heartbeat),
    (error: unknown) => error instanceof GovernanceError && error.code === 'application_instance_not_found',
  );
  store.saveApplicationInstance({
    ...instance, status: 'RETIRED', retiredAt: new Date().toISOString(),
  });
  assert.throws(
    () => service.heartbeatApplicationInstance(scope, instance.id, heartbeat),
    (error: unknown) => error instanceof GovernanceError && error.code === 'application_instance_retired',
  );
});

test('application-instance listing is tenant and vendor isolated', () => {
  const service = new GovernanceService(new MemoryGovernanceStore());
  service.registerApplicationInstance(applicationActor('tenant-1', 'vendor-1'), registrationInput());
  service.registerApplicationInstance(
    applicationActor('tenant-1', 'vendor-2'),
    registrationInput({ deviceId: 'device-002' }),
  );
  service.registerApplicationInstance(
    applicationActor('tenant-2', 'vendor-1'),
    registrationInput({ deviceId: 'device-003' }),
  );
  assert.deepEqual(
    service.listApplicationInstances(applicationActor('tenant-1', 'vendor-1')).map(value => value.deviceId),
    ['device-001'],
  );
  assert.throws(
    () => service.listApplicationInstances({ ...applicationActor(), permissions: [] }),
    (error: unknown) => error instanceof GovernanceError && error.code === 'permission_denied',
  );
});

test('registration and heartbeat append scoped audit events', () => {
  const store = new MemoryGovernanceStore();
  const service = new GovernanceService(store);
  const scope = applicationActor();
  const instance = service.registerApplicationInstance(scope, registrationInput());
  service.heartbeatApplicationInstance(scope, instance.id, {
    appVersion: '1.0.1',
    schemaVersion: POS_APPLICATION_INSTANCE_SCHEMA_VERSION,
    status: 'ONLINE',
  });
  const events = store.listAudit(scope);
  assert.deepEqual(
    events.map(event => event.action),
    ['APPLICATION_INSTANCE_REGISTERED', 'APPLICATION_INSTANCE_HEARTBEAT'],
  );
  assert.ok(events.every(event => event.entityId === instance.id && event.outcome === 'SUCCESS'));
});
