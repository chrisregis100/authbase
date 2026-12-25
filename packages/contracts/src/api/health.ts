import { z } from 'zod';

export const HealthzResponseSchema = z
  .object({
    status: z.literal('ok'),
    service: z.string().min(1),
    version: z.string().min(1),
    uptimeSec: z.number().min(0),
  })
  .meta({ id: 'HealthzResponse' });
export type HealthzResponse = z.infer<typeof HealthzResponseSchema>;

export const READINESS_PROBES = ['postgres', 'redis', 'jwks'] as const;
const ProbeStatusSchema = z.enum(['ok', 'error']);

export const ReadyzResponseSchema = z
  .object({
    status: z.literal('ready'),
    checks: z.object({
      postgres: z.literal('ok'),
      redis: z.literal('ok'),
      jwks: z.literal('ok'),
    }),
  })
  .meta({ id: 'ReadyzResponse' });
export type ReadyzResponse = z.infer<typeof ReadyzResponseSchema>;

/** Body of the `503` of `/readyz`: at least one probe reports `error`. */
export const ReadyzUnavailableResponseSchema = z
  .object({
    status: z.literal('not_ready'),
    checks: z.object({
      postgres: ProbeStatusSchema,
      redis: ProbeStatusSchema,
      jwks: ProbeStatusSchema,
    }),
  })
  .meta({ id: 'ReadyzUnavailableResponse' });
export type ReadyzUnavailableResponse = z.infer<typeof ReadyzUnavailableResponseSchema>;
