import { createServer } from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import next from 'next';

import { exitOnInvalidEnv, loadEnv } from '../config/env.js';

async function main(): Promise<void> {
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
