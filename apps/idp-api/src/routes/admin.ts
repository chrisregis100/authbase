import {
  ClientParamsSchema,
  CreateClientRequestSchema,
  CreateClientResponseSchema,
  GetClientResponseSchema,
  ListAuditLogsQuerySchema,
  ListAuditLogsResponseSchema,
  ListClientsQuerySchema,
  ListClientsResponseSchema,
  RotateClientSecretRequestSchema,
  RotateClientSecretResponseSchema,
  UpdateClientRequestSchema,
  UpdateClientResponseSchema,
} from '@authbase/contracts';
import type { Context, Hono } from 'hono';
import type { z } from 'zod';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { readJsonBody, readParams, readQuery } from '../http/validate.js';
import { writeAuditLog } from '../services/audit.js';
import { listAdminAuditLogs } from '../services/admin-audit.js';
import {
  createAdminClient,
  deleteAdminClient,
  getAdminClient,
  listAdminClients,
  rotateAdminClientSecret,
  updateAdminClient,
} from '../services/admin-clients.js';
import { enforceRateLimits, RATE_LIMITS } from '../services/rate-limit.js';

export function registerAdminRoutes(app: Hono<AppEnv>): void {
  app.get('/api/v1/admin/clients', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const query = readQuery(queryObject(c), ListClientsQuerySchema);
    const result = await listAdminClients(adminDeps(c), query);
    return c.json(ListClientsResponseSchema.parse(result), 200);
  });

  app.post('/api/v1/admin/clients', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const body = await readJsonBody(c, CreateClientRequestSchema);
    const created = await createAdminClient(adminDeps(c), body, admin.user.id, auditContext(c));
    return c.json(CreateClientResponseSchema.parse(created), 201);
  });

  app.get('/api/v1/admin/clients/:id', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const params = readParams({ id: c.req.param('id') }, ClientParamsSchema);
    const client = await getAdminClient(adminDeps(c), params.id);
    return c.json(GetClientResponseSchema.parse({ client }), 200);
  });

  app.patch('/api/v1/admin/clients/:id', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const params = readParams({ id: c.req.param('id') }, ClientParamsSchema);
    const body = await readJsonBody(c, UpdateClientRequestSchema);
    const client = await updateAdminClient(
      adminDeps(c),
      params.id,
      body,
      admin.user.id,
      auditContext(c),
    );
    return c.json(UpdateClientResponseSchema.parse({ client }), 200);
  });

  app.delete('/api/v1/admin/clients/:id', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const params = readParams({ id: c.req.param('id') }, ClientParamsSchema);
    await deleteAdminClient(adminDeps(c), params.id, admin.user.id, auditContext(c));
    return c.body(null, 204);
  });

  app.post('/api/v1/admin/clients/:id/rotate-secret', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const params = readParams({ id: c.req.param('id') }, ClientParamsSchema);
    const body = await readOptionalJson(c, RotateClientSecretRequestSchema);
    const rotated = await rotateAdminClientSecret(
      adminDeps(c),
      params.id,
      body,
      admin.user.id,
      auditContext(c),
    );
    return c.json(RotateClientSecretResponseSchema.parse(rotated), 200);
  });

  app.get('/api/v1/admin/audit-logs', async (c) => {
    const admin = await requireAdmin(c);
    await enforceAdminLimit(c, admin.user.id);
    const query = readQuery(queryObject(c), ListAuditLogsQuerySchema);
    const result = await listAdminAuditLogs(c.get('db'), query);
    return c.json(ListAuditLogsResponseSchema.parse(result), 200);
  });
}

async function requireAdmin(c: Context<AppEnv>) {
  const loaded = c.get('currentSession');
  if (loaded === undefined) {
    throw new ApiRequestError('UNAUTHORIZED');
  }
  if (loaded.user.status !== 'active') {
    await denyAdmin(c, 'inactive_status');
    throw new ApiRequestError('FORBIDDEN');
  }
  if (loaded.user.role !== 'admin') {
    await denyAdmin(c, 'insufficient_role');
    throw new ApiRequestError('FORBIDDEN');
  }
  return loaded;
}

async function denyAdmin(
  c: Context<AppEnv>,
  reason: 'insufficient_role' | 'inactive_status' | 'mfa_required',
): Promise<void> {
  const loaded = c.get('currentSession');
  try {
    await writeAuditLog(
      c.get('db'),
      auditContext(c),
      {
        eventType: 'admin.access_denied',
        outcome: 'denied',
        metadata: { path: c.req.path, reason },
        actorUserId: loaded?.user.id ?? null,
        targetUserId: loaded?.user.id ?? null,
        sessionId: loaded?.session.id ?? null,
      },
      c.get('logger'),
    );
  } catch (error) {
    c.get('logger').warn({ err: error }, 'admin access denied audit failed');
  }
}

async function enforceAdminLimit(c: Context<AppEnv>, userId: string): Promise<void> {
  await enforceRateLimits(c.get('redis'), [
    {
      key: `rl:admin:user:${userId}`,
      ...RATE_LIMITS.adminUser,
    },
  ]);
}

function adminDeps(c: Context<AppEnv>) {
  return {
    db: c.get('db'),
    redis: c.get('redis'),
    env: c.get('env'),
    logger: c.get('logger'),
  };
}

function auditContext(c: Context<AppEnv>) {
  return {
    ipAddress: c.get('clientIp'),
    userAgent: c.req.header('user-agent'),
    requestId: c.get('requestId'),
  };
}

function queryObject(c: Context<AppEnv>): Record<string, string> {
  const query: Record<string, string> = {};
  for (const [key, value] of Object.entries(c.req.query())) {
    if (typeof value === 'string' && value.length > 0) {
      query[key] = value;
    }
  }
  return query;
}

async function readOptionalJson<Schema extends z.ZodType>(
  c: Context<AppEnv>,
  schema: Schema,
): Promise<z.infer<Schema>> {
  const contentType = c.req.header('content-type') ?? '';
  if (!contentType.includes('application/json')) {
    return schema.parse({});
  }
  return readJsonBody(c, schema);
}
