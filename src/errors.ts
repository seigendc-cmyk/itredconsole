export class GovernanceError extends Error {
  constructor(readonly code: string, message: string, readonly status = 400) {
    super(message); this.name = 'GovernanceError';
  }
}
export function requirePermission(permissions: string[], permission: string): void {
  if (!permissions.includes(permission)) throw new GovernanceError('permission_denied', `Permission ${permission} is required.`, 403);
}
