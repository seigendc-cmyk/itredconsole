import { createServer, IncomingMessage, ServerResponse } from 'node:http';
import { Actor, PERMISSIONS } from './domain.js';
import { GovernanceError } from './errors.js';
import { GovernanceService } from './governanceService.js';
import { MemoryGovernanceStore } from './store.js';

const store = new MemoryGovernanceStore();
const service = new GovernanceService(store);

async function body(request: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.from(chunk));
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown> : {};
}
function actor(request: IncomingMessage): Actor {
  const tenantId = request.headers['x-tenant-id'];
  const vendorId = request.headers['x-vendor-id'];
  const staffId = request.headers['x-staff-id'];
  if (typeof tenantId !== 'string' || typeof vendorId !== 'string' || typeof staffId !== 'string') {
    throw new GovernanceError('unauthenticated', 'Authenticated tenant, vendor and staff context is required.', 401);
  }
  return {
    tenantId, vendorId, staffId, roleId: String(request.headers['x-role-id'] || ''),
    permissions: String(request.headers['x-permissions'] || '').split(',').filter(Boolean),
  };
}
function json(response: ServerResponse, status: number, value: unknown) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  response.end(JSON.stringify(value));
}

export const server = createServer(async (request, response) => {
  try {
    const url = new URL(request.url || '/', 'http://localhost');
    if (url.pathname === '/health' && request.method === 'GET') return json(response, 200, { status: 'ok', service: 'itred-governance-console' });
    const principal = actor(request);
    if (url.pathname === '/v1/staff' && request.method === 'GET') return json(response, 200, service.listStaff(principal));
    if (url.pathname === '/v1/staff' && request.method === 'POST') {
      const input = await body(request);
      return json(response, 201, service.createStaff(principal, { name: String(input.name || ''), email: String(input.email || '') }));
    }
    const resetMatch = url.pathname.match(/^\/v1\/staff\/([^/]+)\/access-code\/reset$/);
    if (resetMatch && request.method === 'POST') {
      const input = await body(request);
      return json(response, 200, await service.resetAccessCode(principal, resetMatch[1]!, String(input.code || ''), input.mustChange !== false));
    }
    if (url.pathname === '/v1/audit' && request.method === 'GET') return json(response, 200, service.auditLog(principal));
    return json(response, 404, { error: 'not_found' });
  } catch (error) {
    if (error instanceof GovernanceError) return json(response, error.status, { error: error.code, message: error.message });
    console.error('Governance request failed.', error);
    return json(response, 500, { error: 'internal_error' });
  }
});

if (process.env.NODE_ENV !== 'test') {
  server.listen(Number(process.env.PORT || 4100), () => {
    console.log('iTred governance console listening.');
  });
}

export { PERMISSIONS };
