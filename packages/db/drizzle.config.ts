import { defineConfig } from 'drizzle-kit';

// `generate` needs no database. The credentials are only read by the commands
// that connect (`drizzle-kit migrate`, `drizzle-kit studio`).
const databaseUrl = process.env.DATABASE_URL;

export default defineConfig({
  dialect: 'postgresql',
  schema: './src/schema/index.ts',
  out: './drizzle',
  strict: true,
  ...(databaseUrl === undefined ? {} : { dbCredentials: { url: databaseUrl } }),
});
