import { sql } from 'drizzle-orm';
import { check, index, integer, pgTable, text, uniqueIndex } from 'drizzle-orm/pg-core';

import { isOneOf, primaryId, timestamptz } from './columns.js';

export const USER_ROLES = ['user', 'admin'] as const;
export type UserRole = (typeof USER_ROLES)[number];

export const USER_STATUSES = ['active', 'suspended', 'deleted'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

// Specification 5.2, table 1.
export const users = pgTable(
  'users',
  {
    id: primaryId(),
    email: text('email').notNull(),
    emailVerifiedAt: timestamptz('email_verified_at'),
    passwordHash: text('password_hash').notNull(),
    name: text('name').notNull(),
    avatarUrl: text('avatar_url'),
    role: text('role', { enum: USER_ROLES }).notNull().default('user'),
    status: text('status', { enum: USER_STATUSES }).notNull().default('active'),
    failedLoginAttempts: integer('failed_login_attempts').notNull().default(0),
    lockedUntil: timestamptz('locked_until'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
    updatedAt: timestamptz('updated_at').notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex('users_email_lower_uidx').on(sql`lower(${table.email})`),
    index('users_status_idx').on(table.status),
    check('users_password_hash_check', sql`${table.passwordHash} LIKE '$argon2id$v=19$%'`),
    check('users_name_check', sql`char_length(${table.name}) BETWEEN 1 AND 100`),
    check('users_role_check', isOneOf(table.role, USER_ROLES)),
    check('users_status_check', isOneOf(table.status, USER_STATUSES)),
    check('users_failed_login_attempts_check', sql`${table.failedLoginAttempts} >= 0`),
  ],
);

export type User = typeof users.$inferSelect;
export type NewUser = typeof users.$inferInsert;
