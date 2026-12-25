#!/usr/bin/env node
/**
 * Starts the Phase 1 stack used by conformance and Playwright.
 * Usage: node tests/e2e/scripts/start-stack.mjs [--e2e]
 */
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const e2e = process.argv.includes('--e2e');
const logDir = process.env.AUTHBASE_STACK_LOG_DIR ?? path.join(root, 'test-results/stack-logs');
mkdirSync(logDir, { recursive: true });

const publicOrigin = e2e
  ? (process.env.AUTHBASE_E2E_ORIGIN ?? 'http://localhost:3000')
  : (process.env.AUTHBASE_PUBLIC_ORIGIN ?? 'http://127.0.0.1:4000');

const shared = {
  NODE_ENV: 'development',
  DATABASE_URL:
    process.env.DATABASE_URL ?? 'postgres://authbase:authbase_dev_password@127.0.0.1:5432/authbase',
  REDIS_URL: process.env.REDIS_URL ?? 'redis://127.0.0.1:6379',
  REDIS_KEY_PREFIX: process.env.REDIS_KEY_PREFIX ?? 'authbase',
  MASTER_ENCRYPTION_KEY_V1:
    process.env.MASTER_ENCRYPTION_KEY_V1 ??
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  CLIENT_SECRET_PEPPER:
    process.env.CLIENT_SECRET_PEPPER ??
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
  COOKIE_SIGNING_SECRET: process.env.COOKIE_SIGNING_SECRET ?? 'local-dev-cookie-signing-secret-32b',
  AUTHBASE_COOKIE_SECURE: 'false',
  EMAIL_PROVIDER: 'smtp',
  SMTP_HOST: process.env.SMTP_HOST ?? '127.0.0.1',
  SMTP_PORT: process.env.SMTP_PORT ?? '1025',
  EMAIL_FROM: 'AuthBase <no-reply@authbase.local>',
  ARGON2_MEMORY_COST_KIB: process.env.ARGON2_MEMORY_COST_KIB ?? '19456',
  LOG_LEVEL: process.env.LOG_LEVEL ?? 'info',
};

const children = [];

function start(name, command, args, env) {
  const logFile = path.join(logDir, `${name}.log`);
  const child = spawn(command, args, {
    cwd: root,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const chunks = [];
  const append = (chunk) => {
    chunks.push(chunk);
    writeFileSync(logFile, Buffer.concat(chunks));
  };
  child.stdout.on('data', append);
  child.stderr.on('data', append);
  child.on('exit', (code) => {
    if (code !== 0 && code !== null) {
      process.stderr.write(`${name} exited with ${String(code)}\n`);
    }
  });
  children.push(child);
  return logFile;
}

async function waitFor(url, label) {
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok || response.status === 404) {
        return;
      }
    } catch {
      // still starting
    }
    await new Promise((resolve) => {
      setTimeout(resolve, 300);
    });
  }
  throw new Error(`${label} did not become ready: ${url}`);
}

function shutdown() {
  for (const child of children) {
    child.kill('SIGTERM');
  }
}

process.on('SIGINT', () => {
  shutdown();
  process.exit(0);
});
process.on('SIGTERM', () => {
  shutdown();
  process.exit(0);
});

const idpLog = start(
  'idp-api',
  'pnpm',
  ['--filter', '@authbase/idp-api', 'exec', 'tsx', 'src/index.ts'],
  {
    ...shared,
    HOST: '0.0.0.0',
    PORT: '4000',
    AUTHBASE_ISSUER: publicOrigin,
    AUTHBASE_PUBLIC_ORIGIN: publicOrigin,
    TRUST_PROXY: e2e ? 'true' : 'true',
    TRUSTED_PROXY_PEERS: e2e ? '127.0.0.1,::1' : '192.0.2.50',
  },
);

await waitFor('http://127.0.0.1:4000/healthz', 'idp-api');
await waitFor('http://127.0.0.1:4000/readyz', 'idp-api');

if (e2e) {
  start('web', 'pnpm', ['--filter', '@authbase/web', 'dev'], {
    ...shared,
    HOST: '0.0.0.0',
    PORT: '3000',
    AUTHBASE_PUBLIC_ORIGIN: publicOrigin,
    TRUST_PROXY: 'false',
    IDP_API_INTERNAL_URL: 'http://127.0.0.1:4000',
  });
  start('demo-app-1', 'pnpm', ['--filter', '@authbase/demo-app', 'dev:demo-app-1'], {
    ...shared,
    HOST: '0.0.0.0',
    PORT: '3001',
    APP_NAME: 'Demo App 1 (Tiers)',
    APP_THEME_COLOR: 'blue',
    AUTHBASE_ISSUER: publicOrigin,
    AUTHBASE_CLIENT_ID: 'demo-app-1',
    AUTHBASE_CLIENT_SECRET: 'ab_sec_local_dev_demo_app_1_client_secret_devlocal',
    AUTHBASE_REDIRECT_URI: 'http://localhost:3001/api/auth/callback',
    AUTHBASE_POST_LOGOUT_REDIRECT_URI: 'http://localhost:3001',
    DEMO_SESSION_SECRET: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
    NEXT_DIST_DIR: '.next-3001',
  });
  start('demo-app-2', 'pnpm', ['--filter', '@authbase/demo-app', 'dev:demo-app-2'], {
    ...shared,
    HOST: '0.0.0.0',
    PORT: '3002',
    APP_NAME: 'Demo App 2 (First-Party)',
    APP_THEME_COLOR: 'emerald',
    AUTHBASE_ISSUER: publicOrigin,
    AUTHBASE_CLIENT_ID: 'demo-app-2',
    AUTHBASE_CLIENT_SECRET: 'ab_sec_local_dev_demo_app_2_client_secret_devlocal',
    AUTHBASE_REDIRECT_URI: 'http://localhost:3002/api/auth/callback',
    AUTHBASE_POST_LOGOUT_REDIRECT_URI: 'http://localhost:3002',
    DEMO_SESSION_SECRET: 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
    NEXT_DIST_DIR: '.next-3002',
  });
  await waitFor('http://localhost:3000/login', 'web');
  await waitFor('http://localhost:3001/', 'demo-app-1');
  await waitFor('http://localhost:3002/', 'demo-app-2');
}

writeFileSync(
  path.join(logDir, 'ready.json'),
  JSON.stringify({ publicOrigin, idpLog, e2e }, null, 2),
);
process.stdout.write(`stack ready origin=${publicOrigin} idpLog=${idpLog}\n`);

await new Promise(() => {
  // Keep the parent alive until CI kills the process group.
});
