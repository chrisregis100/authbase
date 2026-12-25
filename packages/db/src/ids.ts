import { v7 as uuidv7 } from 'uuid';

/**
 * Returns a UUIDv7 (RFC 9562). Identifiers created by one process sort in
 * creation order, including within the same millisecond.
 */
export function newId(): string {
  return uuidv7();
}
