import { drizzle } from 'drizzle-orm/node-postgres';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import pg from 'pg';

import * as schema from './schema/index.js';

export type Database = NodePgDatabase<typeof schema>;
export type DatabaseTransaction = Parameters<Parameters<Database['transaction']>[0]>[0];
/** Accepted by code that must run both on the pool and inside a transaction. */
export type DatabaseExecutor = Database | DatabaseTransaction;

export interface DatabaseOptions {
  /** Maximum number of pooled connections. Defaults to 10. */
  maxConnections?: number;
  /** Time an unused connection stays open. Defaults to 30 s. */
  idleTimeoutMs?: number;
  /** Time to wait for a connection before a query fails. Defaults to 5 s. */
  connectionTimeoutMs?: number;
  /** Name reported in `pg_stat_activity`. Defaults to `authbase`. */
  applicationName?: string;
  /**
   * Called when an idle pooled connection fails, for example after a PostgreSQL
   * restart. The pool discards that connection and opens a new one on demand.
   */
  onIdleConnectionError?: (error: Error) => void;
}

export interface DatabaseConnection {
  db: Database;
  pool: pg.Pool;
  /** Waits for running queries, then closes every pooled connection. */
  close: () => Promise<void>;
}

/**
 * Opens a connection pool. Connections are established lazily: an unreachable
 * server surfaces on the first query, not here.
 */
export function createDatabase(url: string, options: DatabaseOptions = {}): DatabaseConnection {
  const pool = new pg.Pool({
    connectionString: url,
    max: options.maxConnections ?? 10,
    idleTimeoutMillis: options.idleTimeoutMs ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMs ?? 5_000,
    application_name: options.applicationName ?? 'authbase',
  });

  // Without a listener, Node.js turns this event into an uncaught exception.
  pool.on('error', (error) => {
    options.onIdleConnectionError?.(error);
  });

  return {
    db: drizzle({ client: pool, schema }),
    pool,
    close: () => pool.end(),
  };
}
