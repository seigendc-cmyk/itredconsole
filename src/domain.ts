export type StaffStatus = 'INVITED' | 'ACTIVE' | 'SUSPENDED' | 'DISABLED' | 'ARCHIVED';
export type MembershipStatus = 'PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
export type IdentityLinkStatus = 'REQUIRES_IDENTITY_LINK' | 'PENDING_VERIFICATION' | 'LINKED' | 'REVOKED';
export type RoleType = 'SYSTEM' | 'VENDOR' | 'CUSTOM';
export type ApplicationType = 'POS';
export type ApplicationInstanceStatus = 'REGISTERED' | 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'RETIRED';
export type PlatformStatus = 'ACTIVE' | 'SUSPENDED' | 'REQUIRES_REVIEW';

export interface Scope { tenantId: string; vendorId: string; }
export interface Actor extends Scope { staffId: string; roleId: string; permissions: string[]; }
export interface ApplicationInstance extends Scope {
  id: string; applicationId: string; applicationType: ApplicationType; instanceName: string; deviceId: string;
  branchId?: string; terminalId?: string; schemaVersion: number; appVersion: string;
  platformStatus: PlatformStatus; status: ApplicationInstanceStatus; entitlementVersion?: string;
  configurationVersion?: string; lastHeartbeatAt?: string; lastSuccessfulSyncAt?: string;
  registeredAt: string; updatedAt: string; retiredAt?: string;
}
export interface StaffProfile extends Scope {
  id: string; staffNumber?: string; name: string; email: string; phone?: string; status: StaffStatus;
  branchIds: string[]; terminalIds: string[]; warehouseIds: string[]; createdAt: string; updatedAt: string;
}
export interface VendorMembership extends Scope {
  id: string; staffId: string; roleId: string; status: MembershipStatus; createdAt: string; updatedAt: string;
}
export interface IdentityLink extends Scope {
  staffId: string; status: IdentityLinkStatus; provider?: 'FIREBASE'; providerSubject?: string;
  linkedAt?: string; updatedAt: string;
}
export interface Role extends Scope {
  id: string; name: string; description: string; type: RoleType; menuIds: string[]; permissions: string[];
  active: boolean; protected: boolean; createdAt: string; updatedAt: string;
}
export interface AccessCodeCredential extends Scope {
  staffId: string; algorithm: 'scrypt'; salt: string; verifier: string; keyLength: number; cost: number;
  blockSize: number; parallelization: number; status: 'ACTIVE' | 'DISABLED' | 'LOCKED'; mustChange: boolean;
  failedAttempts: number; lastResetAt: string; updatedAt: string;
}
export interface AuditEvent extends Scope {
  id: string; version: 1; actorStaffId: string; action: string; entityType: string; entityId: string;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILED'; reasonCode?: string; occurredAt: string; recordedAt: string;
}
export interface StaffGovernanceView {
  profile: StaffProfile; membership?: VendorMembership; identityLink: IdentityLink; role?: Role;
  accessCode: { status: 'NOT_CONFIGURED' | AccessCodeCredential['status']; mustChange?: boolean;
    failedAttempts?: number; lastResetAt?: string; };
}
export const PERMISSIONS = {
  STAFF_READ: 'staff.read', STAFF_WRITE: 'staff.write', STAFF_SECURITY: 'staff.security',
  ROLE_READ: 'role.read', ROLE_WRITE: 'role.write', OWNER_ADMIN: 'owner.admin',
  APPLICATION_INSTANCE_READ: 'application_instance.read',
  APPLICATION_INSTANCE_WRITE: 'application_instance.write',
  BILLING_ADMIN: 'billing.admin', DELIVERY_ADMIN: 'delivery.admin', STOCKTAKE_ADMIN: 'stocktake.admin',
} as const;

export const POS_APPLICATION_ID = 'itred-commerce-pos';
export const POS_APPLICATION_INSTANCE_SCHEMA_VERSION = 1;
