import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import next from 'next';

import { exitOnInvalidEnv, loadEnv } from '../config/env.js';

async function main(): Promise<void> {
  loadLocalEnvFiles();
  let env;
  try {
    env = loadEnv();
  } catch (error) {
    exitOnInvalidEnv(error);
  }

  const dev = env.nodeEnv !== 'production';
  const app = next({
    dev,
    hostname: env.host,
    port: env.port,
    dir: path.resolve(import.meta.dirname, '../..'),
  });
  await app.prepare();
  const handle = app.getRequestHandler();

  const server = createServer((request, response) => {
    void handle(request, response);
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(env.port, '0.0.0.0', () => {
      resolve();
    });
  });

  process.stdout.write(`demo-app listening on 0.0.0.0:${env.port}\n`);
}

function loadLocalEnvFiles(): void {
  const appDir = path.resolve(import.meta.dirname, '../..');
  const instanceFile = process.env.PORT === '3002' ? '.env.demo-app-2' : '.env.demo-app-1';
  for (const name of [process.env.DEMO_ENV_FILE, instanceFile, '.env']) {
    if (name === undefined || name === '') {
      continue;
    }
    const filePath = path.isAbsolute(name) ? name : path.join(appDir, name);
    if (existsSync(filePath)) {
      process.loadEnvFile(filePath);
    }
  }
  const isProduction = process.env.NODE_ENV === 'production';
  if (
    !isProduction &&
    (process.env.NEXT_DIST_DIR === undefined || process.env.NEXT_DIST_DIR === '')
  ) {
    process.env.NEXT_DIST_DIR = process.env.PORT === '3002' ? '.next-3002' : '.next-3001';
  }
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) {
    return false;
  }
  return import.meta.url === pathToFileURL(path.resolve(entry)).href;
}

if (isDirectRun()) {
  void main();
}
