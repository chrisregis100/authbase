import { createHash, timingSafeEqual } from 'node:crypto';

/**
 * Constant-time comparison. Both values are hashed first so `timingSafeEqual` always receives
 * buffers of the same length. Empty values compare equal; callers must reject missing inputs first.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const digestA = createHash('sha256').update(a, 'utf8').digest();
  const digestB = createHash('sha256').update(b, 'utf8').digest();
  return timingSafeEqual(digestA, digestB);
}
