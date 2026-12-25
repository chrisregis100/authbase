# @authbase/db

PostgreSQL schema (Drizzle), SQL migrations, pooled connection and development seeds.

## Local database

When `DATABASE_URL` is not set and `NODE_ENV` is not `production`, the CLI targets the throwaway
PostgreSQL of `infra/docker`:

```
postgres://authbase:authbase_dev_password@localhost:5432/authbase
```

```sh
pnpm db:migrate   # apply pending migrations
pnpm db:seed      # insert development accounts, signing keys and demo clients
pnpm db:reset     # drop everything, then apply all migrations
```

`seed` and `reset` run only when `NODE_ENV` is absent, `development` or `test`.

From migration `0001_audit_logs_append_only`, `UPDATE` and `DELETE` on `audit_logs` raise
`audit_logs is append-only`. `TRUNCATE` remains available so test databases can empty the
table; a production application role must hold only `INSERT` and `SELECT` on `audit_logs`.

## Development seed

`pnpm db:seed` is replayable: a second run leaves the existing rows in place. It inserts:

- admin `admin@authbase.local` / `authbase-admin-dev-password`
- verified user `user@authbase.local` / `authbase-user-dev-password`
- one `RS256` signing key `active` and one `next`, private keys sealed with `MASTER_ENCRYPTION_KEY_V1`
- confidential clients `demo-app-1` and `demo-app-2` (specification section 8.2)

These values are local throwaway credentials, on the same principle as the database URL above.
Never reuse them in a deployed environment. The seed does not print them.

| Variable                   | Local development value                                            |
| :------------------------- | :----------------------------------------------------------------- |
| `MASTER_ENCRYPTION_KEY_V1` | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |
| `CLIENT_SECRET_PEPPER`     | `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` |
| `demo-app-1` client secret | `ab_sec_local_dev_demo_app_1_client_secret_devlocal`               |
| `demo-app-2` client secret | `ab_sec_local_dev_demo_app_2_client_secret_devlocal`               |

When `MASTER_ENCRYPTION_KEY_V1` or `CLIENT_SECRET_PEPPER` is set, the seed uses that value instead
of the table above. Each must be 64 hexadecimal characters.
