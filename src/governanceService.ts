import { randomBytes, randomUUID, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import {
  AccessCodeCredential, Actor, ApplicationInstance, AuditEvent, IdentityLink, PERMISSIONS,
  POS_APPLICATION_ID, POS_APPLICATION_INSTANCE_SCHEMA_VERSION, Role, Scope, StaffGovernanceView,
  StaffProfile, VendorMembership,
} from './domain.js';
import { GovernanceError, requirePermission } from './errors.js';
import { GovernanceStore } from './store.js';

const now = () => new Date().toISOString();
function deriveCode(code: string, salt: Buffer, keyLength: number, options: { N: number; r: number; p: number }): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(code, salt, keyLength, options, (error, derived) => {
      if (error) reject(error);
      else resolve(derived);
    });
  });
}

export class GovernanceService {
  constructor(private readonly store: GovernanceStore) {}

  private audit(actor: Actor, action: string, entityType: string, entityId: string, outcome: AuditEvent['outcome'], reasonCode?: string) {
    const timestamp = now();
    this.store.appendAudit({
      id: randomUUID(), version: 1, tenantId: actor.tenantId, vendorId: actor.vendorId,
      actorStaffId: actor.staffId, action, entityType, entityId, outcome,
      ...(reasonCode ? { reasonCode } : {}), occurredAt: timestamp, recordedAt: timestamp,
    });
  }

  private requireApplicationInstancePermission(
    actor: Actor, permission: string, deniedAction: string, entityId: string,
  ): void {
    try {
      requirePermission(actor.permissions, permission);
    } catch (error) {
      this.audit(actor, deniedAction, 'application_instance', entityId, 'DENIED', 'permission_denied');
      throw error;
    }
  }

  private denyApplicationInstance(
    actor: Actor, action: string, entityId: string, error: GovernanceError,
  ): never {
    this.audit(actor, action, 'application_instance', entityId, 'DENIED', error.code);
    throw error;
  }

  registerApplicationInstance(
    actor: Actor,
    input: {
      applicationId: string;
      instanceName: string;
      deviceId: string;
      branchId?: string;
      terminalId?: string;
      schemaVersion: number;
      appVersion: string;
    },
  ): ApplicationInstance {
    const auditEntityId = input.deviceId?.trim() || input.applicationId || 'unknown';
    this.requireApplicationInstancePermission(
      actor, PERMISSIONS.APPLICATION_INSTANCE_WRITE, 'APPLICATION_INSTANCE_REGISTRATION_DENIED', auditEntityId,
    );
    const applicationId = input.applicationId.trim();
    const instanceName = input.instanceName.trim();
    const deviceId = input.deviceId.trim();
    const appVersion = input.appVersion.trim();
    if (applicationId !== POS_APPLICATION_ID) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_REGISTRATION_DENIED', auditEntityId,
        new GovernanceError('application_id_unsupported', 'Application identifier is not approved.'),
      );
    }
    if (!deviceId || !instanceName || !appVersion) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_REGISTRATION_DENIED', auditEntityId,
        new GovernanceError('validation_failed', 'Device ID, instance name and application version are required.'),
      );
    }
    if (input.schemaVersion !== POS_APPLICATION_INSTANCE_SCHEMA_VERSION) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_REGISTRATION_DENIED', auditEntityId,
        new GovernanceError('schema_version_unsupported', 'Application-instance schema version is not supported.', 409),
      );
    }
    const existing = this.store.findApplicationInstanceByDevice(actor, applicationId, deviceId);
    if (existing && existing.status !== 'RETIRED') {
      const branchId = input.branchId?.trim() || undefined;
      const terminalId = input.terminalId?.trim() || undefined;
      const materiallyChanged = existing.instanceName !== instanceName
        || existing.appVersion !== appVersion
        || existing.branchId !== branchId
        || existing.terminalId !== terminalId;
      if (!materiallyChanged) return existing;
      const updated: ApplicationInstance = { ...existing, instanceName, appVersion, updatedAt: now() };
      if (branchId) updated.branchId = branchId;
      else delete updated.branchId;
      if (terminalId) updated.terminalId = terminalId;
      else delete updated.terminalId;
      this.store.saveApplicationInstance(updated);
      this.audit(actor, 'APPLICATION_INSTANCE_REGISTERED', 'application_instance', updated.id, 'SUCCESS');
      return updated;
    }
    const timestamp = now();
    const instance: ApplicationInstance = {
      id: randomUUID(), tenantId: actor.tenantId, vendorId: actor.vendorId,
      applicationId, applicationType: 'POS', instanceName, deviceId,
      ...(input.branchId?.trim() ? { branchId: input.branchId.trim() } : {}),
      ...(input.terminalId?.trim() ? { terminalId: input.terminalId.trim() } : {}),
      schemaVersion: input.schemaVersion, appVersion, platformStatus: 'ACTIVE', status: 'REGISTERED',
      registeredAt: timestamp, updatedAt: timestamp,
    };
    this.store.saveApplicationInstance(instance);
    this.audit(actor, 'APPLICATION_INSTANCE_REGISTERED', 'application_instance', instance.id, 'SUCCESS');
    return instance;
  }

  heartbeatApplicationInstance(
    actor: Actor,
    instanceId: string,
    input: {
      appVersion: string;
      schemaVersion: number;
      status: 'ONLINE' | 'DEGRADED';
      configurationVersion?: string;
      entitlementVersion?: string;
      lastSuccessfulSyncAt?: string;
    },
  ): ApplicationInstance {
    this.requireApplicationInstancePermission(
      actor, PERMISSIONS.APPLICATION_INSTANCE_WRITE, 'APPLICATION_INSTANCE_HEARTBEAT_DENIED', instanceId,
    );
    const existing = this.store.getApplicationInstance(actor, instanceId);
    if (!existing) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_HEARTBEAT_DENIED', instanceId,
        new GovernanceError('application_instance_not_found', 'Application instance not found.', 404),
      );
    }
    if (existing.status === 'RETIRED') {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_HEARTBEAT_DENIED', instanceId,
        new GovernanceError('application_instance_retired', 'Retired application instances cannot send heartbeats.', 409),
      );
    }
    if (input.schemaVersion !== POS_APPLICATION_INSTANCE_SCHEMA_VERSION) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_HEARTBEAT_DENIED', instanceId,
        new GovernanceError('schema_version_unsupported', 'Application-instance schema version is not supported.', 409),
      );
    }
    const appVersion = input.appVersion.trim();
    if (!appVersion || (input.status !== 'ONLINE' && input.status !== 'DEGRADED')) {
      return this.denyApplicationInstance(
        actor, 'APPLICATION_INSTANCE_HEARTBEAT_DENIED', instanceId,
        new GovernanceError('validation_failed', 'Application version and ONLINE or DEGRADED status are required.'),
      );
    }
    const timestamp = now();
    const updated: ApplicationInstance = {
      ...existing, appVersion, schemaVersion: input.schemaVersion, status: input.status,
      ...(input.configurationVersion !== undefined
        ? { configurationVersion: input.configurationVersion.trim() }
        : {}),
      ...(input.entitlementVersion !== undefined
        ? { entitlementVersion: input.entitlementVersion.trim() }
        : {}),
      ...(input.lastSuccessfulSyncAt !== undefined
        ? { lastSuccessfulSyncAt: input.lastSuccessfulSyncAt }
        : {}),
      lastHeartbeatAt: timestamp, updatedAt: timestamp,
    };
    this.store.saveApplicationInstance(updated);
    this.audit(actor, 'APPLICATION_INSTANCE_HEARTBEAT', 'application_instance', updated.id, 'SUCCESS');
    return updated;
  }

  listApplicationInstances(actor: Actor): ApplicationInstance[] {
    requirePermission(actor.permissions, PERMISSIONS.APPLICATION_INSTANCE_READ);
    return this.store.listApplicationInstances(actor);
  }

  listStaff(actor: Actor): StaffGovernanceView[] {
    requirePermission(actor.permissions, PERMISSIONS.STAFF_READ);
    return this.store.listStaff(actor).map(profile => this.staffView(actor, profile.id));
  }

  staffView(actor: Actor, staffId: string): StaffGovernanceView {
    requirePermission(actor.permissions, PERMISSIONS.STAFF_READ);
    const profile = this.store.getStaff(actor, staffId);
    if (!profile) throw new GovernanceError('staff_not_found', 'Staff record not found.', 404);
    const membership = this.store.membershipForStaff(actor, staffId);
    const identityLink = this.store.getIdentityLink(actor, staffId) ?? {
      tenantId: actor.tenantId, vendorId: actor.vendorId, staffId,
      status: 'REQUIRES_IDENTITY_LINK', updatedAt: profile.updatedAt,
    } satisfies IdentityLink;
    const credential = this.store.getCredential(actor, staffId);
    const role = membership ? this.store.getRole(actor, membership.roleId) : undefined;
    return {
      profile, ...(membership ? { membership } : {}), identityLink, ...(role ? { role } : {}),
      accessCode: credential ? {
        status: credential.status, mustChange: credential.mustChange,
        failedAttempts: credential.failedAttempts, lastResetAt: credential.lastResetAt,
      } : { status: 'NOT_CONFIGURED' },
    };
  }

  createStaff(actor: Actor, input: Pick<StaffProfile, 'name' | 'email'> & Partial<Pick<StaffProfile, 'phone' | 'staffNumber' | 'branchIds' | 'terminalIds' | 'warehouseIds'>>) {
    requirePermission(actor.permissions, PERMISSIONS.STAFF_WRITE);
    const timestamp = now();
    const profile: StaffProfile = {
      id: randomUUID(), tenantId: actor.tenantId, vendorId: actor.vendorId,
      name: input.name.trim(), email: input.email.trim().toLowerCase(), status: 'INVITED',
      branchIds: input.branchIds ?? [], terminalIds: input.terminalIds ?? [], warehouseIds: input.warehouseIds ?? [],
      ...(input.phone ? { phone: input.phone } : {}), ...(input.staffNumber ? { staffNumber: input.staffNumber } : {}),
      createdAt: timestamp, updatedAt: timestamp,
    };
    if (!profile.name || !profile.email) throw new GovernanceError('validation_failed', 'Name and email are required.');
    this.store.saveStaff(profile);
    this.store.saveIdentityLink({ ...actor, staffId: profile.id, status: 'REQUIRES_IDENTITY_LINK', updatedAt: timestamp });
    this.audit(actor, 'STAFF_CREATED', 'staff', profile.id, 'SUCCESS');
    return this.staffView(actor, profile.id);
  }

  saveRole(actor: Actor, input: Omit<Role, keyof Scope | 'createdAt' | 'updatedAt'>): Role {
    requirePermission(actor.permissions, PERMISSIONS.ROLE_WRITE);
    const existing = this.store.getRole(actor, input.id);
    if (existing?.protected && !actor.permissions.includes(PERMISSIONS.OWNER_ADMIN)) {
      this.audit(actor, 'ROLE_CHANGE_DENIED', 'role', input.id, 'DENIED', 'protected_role');
      throw new GovernanceError('protected_role', 'Protected roles require owner administration.', 403);
    }
    const selfMembership = this.store.membershipForStaff(actor, actor.staffId);
    if (selfMembership?.roleId === input.id && existing && input.permissions.some(permission => !existing.permissions.includes(permission))) {
      throw new GovernanceError('self_escalation', 'Self-escalation is forbidden.', 403);
    }
    const timestamp = now();
    const role: Role = { ...input, tenantId: actor.tenantId, vendorId: actor.vendorId, createdAt: existing?.createdAt ?? timestamp, updatedAt: timestamp };
    this.store.saveRole(role);
    this.audit(actor, existing ? 'ROLE_UPDATED' : 'ROLE_CREATED', 'role', role.id, 'SUCCESS');
    return role;
  }

  assignMembership(actor: Actor, staffId: string, roleId: string): VendorMembership {
    requirePermission(actor.permissions, PERMISSIONS.ROLE_WRITE);
    const staff = this.store.getStaff(actor, staffId);
    const role = this.store.getRole(actor, roleId);
    if (!staff || !role || !role.active) throw new GovernanceError('assignment_invalid', 'Active staff and role records are required.', 400);
    if (staffId === actor.staffId) throw new GovernanceError('self_escalation', 'Self role assignment is forbidden.', 403);
    const existing = this.store.membershipForStaff(actor, staffId);
    const timestamp = now();
    const membership: VendorMembership = {
      id: existing?.id ?? randomUUID(), tenantId: actor.tenantId, vendorId: actor.vendorId,
      staffId, roleId, status: 'ACTIVE', createdAt: existing?.createdAt ?? timestamp, updatedAt: timestamp,
    };
    this.store.saveMembership(membership);
    this.audit(actor, 'MEMBERSHIP_ASSIGNED', 'membership', membership.id, 'SUCCESS');
    return membership;
  }

  async resetAccessCode(actor: Actor, staffId: string, code: string, mustChange = true): Promise<StaffGovernanceView['accessCode']> {
    requirePermission(actor.permissions, PERMISSIONS.STAFF_SECURITY);
    if (!/^\d{6,12}$/.test(code)) throw new GovernanceError('access_code_policy', 'Access code must contain 6 to 12 digits.');
    if (!this.store.getStaff(actor, staffId)) throw new GovernanceError('staff_not_found', 'Staff record not found.', 404);
    const salt = randomBytes(16);
    const cost = Number(process.env.ACCESS_CODE_SCRYPT_N || 16384);
    const blockSize = Number(process.env.ACCESS_CODE_SCRYPT_R || 8);
    const parallelization = Number(process.env.ACCESS_CODE_SCRYPT_P || 1);
    const keyLength = 32;
    const verifier = await deriveCode(code, salt, keyLength, { N: cost, r: blockSize, p: parallelization });
    const timestamp = now();
    const credential: AccessCodeCredential = {
      tenantId: actor.tenantId, vendorId: actor.vendorId, staffId, algorithm: 'scrypt',
      salt: salt.toString('base64'), verifier: verifier.toString('base64'), keyLength, cost, blockSize,
      parallelization, status: 'ACTIVE', mustChange, failedAttempts: 0, lastResetAt: timestamp, updatedAt: timestamp,
    };
    this.store.saveCredential(credential);
    this.audit(actor, 'ACCESS_CODE_RESET', 'staff', staffId, 'SUCCESS');
    return this.staffView(actor, staffId).accessCode;
  }

  async verifyAccessCode(scope: Scope, staffId: string, code: string): Promise<boolean> {
    const credential = this.store.getCredential(scope, staffId);
    if (!credential || credential.status !== 'ACTIVE') return false;
    const actual = await deriveCode(code, Buffer.from(credential.salt, 'base64'), credential.keyLength, {
      N: credential.cost, r: credential.blockSize, p: credential.parallelization,
    });
    return timingSafeEqual(actual, Buffer.from(credential.verifier, 'base64'));
  }

  auditLog(actor: Actor) {
    requirePermission(actor.permissions, PERMISSIONS.OWNER_ADMIN);
    return this.store.listAudit(actor);
  }
}
