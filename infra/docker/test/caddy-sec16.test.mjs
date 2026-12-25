import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, request as httpRequest } from 'node:http';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const dockerDir = dirname(fileURLToPath(new URL('../Caddyfile', import.meta.url)));
const caddyfilePath = join(dockerDir, 'Caddyfile');
const composePath = join(dockerDir, 'docker-compose.yml');
const envExamplePath = join(dockerDir, 'idp-api.env.example');
const readmePath = join(dockerDir, 'README.md');
const observePeerPath = join(dockerDir, 'observe-caddy-peer.mjs');

const requireCaddy = process.env.CI === 'true' || process.env.AUTHBASE_REQUIRE_CADDY === '1';

function readText(path) {
  return readFile(path, 'utf8');
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('expected a TCP address'));
        return;
      }
      resolve(address.port);
    });
    server.on('error', reject);
  });
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function createEchoServer(name) {
  return createServer((request, response) => {
    const payload = JSON.stringify({
      name,
      path: request.url,
      headers: request.headers,
      remoteAddress: request.socket.remoteAddress,
    });
    response.writeHead(200, {
      'content-type': 'application/json',
      'set-cookie': `${name}=1; Path=/; HttpOnly`,
    });
    response.end(payload);
  });
}

async function waitFor(url, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastError = new Error(`timed out waiting for ${url}`);
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(500) });
      if (response.ok || response.status === 502) return;
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error));
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw lastError;
}

function findCaddyBinary() {
  return process.env.CADDY_BIN || 'caddy';
}

async function caddyAvailable() {
  return await new Promise((resolve) => {
    const child = spawn(findCaddyBinary(), ['version'], { stdio: 'ignore' });
    child.on('error', () => resolve(false));
    child.on('exit', (code) => resolve(code === 0));
  });
}

describe('Caddy single-origin config (SEC-16)', () => {
  it('keeps canonical path routing and both local origins', async () => {
    const caddyfile = await readText(caddyfilePath);

    assert.match(caddyfile, /https:\/\/auth\.authbase\.local/);
    assert.match(caddyfile, /http:\/\/:8080/);
    assert.match(
      caddyfile,
      /@idp_api path \/\.well-known\/\* \/oauth\/\* \/api\/v1\/\* \/healthz \/readyz/,
    );
    assert.match(caddyfile, /reverse_proxy \{\$IDP_API_UPSTREAM:host\.docker\.internal:4000\}/);
    assert.match(caddyfile, /reverse_proxy \{\$WEB_UPSTREAM:host\.docker\.internal:3000\}/);
  });

  it('trusts no incoming proxy so client X-Forwarded-* cannot be honored', async () => {
    const caddyfile = await readText(caddyfilePath);

    assert.match(caddyfile, /^\s*trusted_proxies static\s*$/m);
    assert.doesNotMatch(caddyfile, /^\s*trusted_proxies static .+$/m);
    assert.doesNotMatch(caddyfile, /^\s*trusted_proxies\b.*private_ranges/m);
    assert.match(caddyfile, /SEC-16/);
  });

  it('wires TRUSTED_PROXY_PEERS from the observed host peer, not a pinned subnet', async () => {
    const compose = await readText(composePath);
    const envExample = await readText(envExamplePath);
    const readme = await readText(readmePath);
    const observePeer = await readText(observePeerPath);

    assert.doesNotMatch(compose, /ipv4_address:/);
    assert.doesNotMatch(compose, /subnet:/);
    assert.match(compose, /127\.0\.0\.1:443:443/);
    assert.match(compose, /127\.0\.0\.1:8080:8080/);
    assert.match(envExample, /^TRUST_PROXY=true$/m);
    assert.match(envExample, /^TRUSTED_PROXY_PEERS=$/m);
    assert.doesNotMatch(envExample, /^TRUSTED_PROXY_PEERS=.+$/m);
    assert.match(readme, /Docker Desktop/);
    assert.match(readme, /pnpm dev:infra:peer/);
    assert.match(readme, /Compose gateway/);
    assert.match(observePeer, /remoteAddress/);
    assert.match(observePeer, /server\.close/);
  });

  it('prints the TCP peer that a host process observes, then releases the port', async () => {
    const child = spawn(process.execPath, [observePeerPath], {
      env: { ...process.env, AUTHBASE_PEER_OBSERVE_PORT: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    try {
      const port = await new Promise((resolve, reject) => {
        let stderr = '';
        const timer = setTimeout(
          () => reject(new Error(`observer did not start: ${stderr}`)),
          3000,
        );
        child.stderr?.on('data', (chunk) => {
          stderr += String(chunk);
          const match = stderr.match(/listening on 0\.0\.0\.0:(\d+)/);
          if (!match) return;
          clearTimeout(timer);
          resolve(Number(match[1]));
        });
        child.on('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`observer exited before listening: ${code} ${stderr}`));
        });
      });

      const body = await new Promise((resolve, reject) => {
        const req = httpRequest(
          { hostname: '127.0.0.1', port, path: '/healthz', method: 'GET' },
          (res) => {
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8').trim()));
          },
        );
        req.on('error', reject);
        req.end();
      });

      assert.equal(body, '127.0.0.1');

      const exitCode = await Promise.race([
        new Promise((resolve) => child.once('exit', resolve)),
        new Promise((_, reject) =>
          setTimeout(
            () => reject(new Error('observer stayed bound after printing the peer')),
            3000,
          ),
        ),
      ]);
      assert.equal(exitCode, 0);

      const rebound = createServer();
      await new Promise((resolve, reject) => {
        rebound.listen(port, '127.0.0.1', resolve);
        rebound.on('error', reject);
      });
      await closeServer(rebound);
    } finally {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await Promise.race([
          new Promise((resolve) => child.once('exit', resolve)),
          new Promise((resolve) => setTimeout(resolve, 2000)),
        ]);
      }
    }
  });
});

describe('Caddy runtime proxy (SEC-16)', () => {
  /** @type {import('node:http').Server | undefined} */
  let idpServer;
  /** @type {import('node:http').Server | undefined} */
  let webServer;
  /** @type {import('node:child_process').ChildProcess | undefined} */
  let caddy;
  let httpPort = 0;
  let httpsPort = 0;
  let caddyReady = false;
  let skipReason = '';

  before(async () => {
    const hasCaddy = await caddyAvailable();
    if (!hasCaddy) {
      skipReason = 'caddy binary is not installed';
      if (requireCaddy) throw new Error(skipReason);
      return;
    }

    idpServer = createEchoServer('idp-api');
    webServer = createEchoServer('web');
    const idpPort = await listen(idpServer);
    const webPort = await listen(webServer);

    const probe = createServer();
    httpPort = await listen(probe);
    await closeServer(probe);
    const httpsProbe = createServer();
    httpsPort = await listen(httpsProbe);
    await closeServer(httpsProbe);

    const source = await readText(caddyfilePath);
    const rewritten = source
      .replace('https://auth.authbase.local', `https://127.0.0.1:${httpsPort}`)
      .replace('http://:8080', `http://:${httpPort}`)
      .replace(
        'skip_install_trust',
        'skip_install_trust\n\tadmin off\n\tauto_https disable_redirects',
      );

    const tempDir = await mkdtemp(join(tmpdir(), 'authbase-caddy-'));
    const runtimeConfig = join(tempDir, 'Caddyfile');
    await writeFile(runtimeConfig, rewritten);

    caddy = spawn(findCaddyBinary(), ['run', '--config', runtimeConfig, '--adapter', 'caddyfile'], {
      env: {
        ...process.env,
        IDP_API_UPSTREAM: `127.0.0.1:${idpPort}`,
        WEB_UPSTREAM: `127.0.0.1:${webPort}`,
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });

    let stderr = '';
    caddy.stderr?.on('data', (chunk) => {
      stderr += String(chunk);
    });
    caddy.on('exit', (code) => {
      if (!caddyReady && code !== 0) {
        skipReason = `caddy exited before becoming ready: ${stderr}`;
      }
    });

    try {
      await waitFor(`http://127.0.0.1:${httpPort}/login`, 8000);
      caddyReady = true;
    } catch (error) {
      skipReason = error instanceof Error ? error.message : String(error);
      if (requireCaddy) throw error;
    }
  });

  after(async () => {
    if (caddy && caddy.exitCode === null) {
      caddy.kill('SIGTERM');
      await Promise.race([
        new Promise((resolve) => caddy?.once('exit', resolve)),
        new Promise((resolve) => setTimeout(resolve, 2000)),
      ]);
      if (caddy.exitCode === null) caddy.kill('SIGKILL');
    }
    if (idpServer) await closeServer(idpServer);
    if (webServer) await closeServer(webServer);
  });

  async function proxyJson(path, headers = {}) {
    const response = await new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          hostname: '127.0.0.1',
          port: httpPort,
          path,
          method: 'GET',
          headers,
        },
        (res) => {
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => {
            resolve({
              status: res.statusCode,
              body: Buffer.concat(chunks).toString('utf8'),
              setCookie: res.headers['set-cookie'] ?? [],
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(response.status, 200);
    return {
      body: JSON.parse(response.body),
      setCookie: response.setCookie,
    };
  }

  it('validates the committed Caddyfile', async (t) => {
    if (!(await caddyAvailable())) {
      if (requireCaddy) throw new Error('caddy binary is not installed');
      t.skip('caddy binary is not installed');
      return;
    }

    const result = await new Promise((resolve) => {
      const child = spawn(findCaddyBinary(), ['validate', '--config', caddyfilePath], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let output = '';
      child.stdout?.on('data', (chunk) => {
        output += String(chunk);
      });
      child.stderr?.on('data', (chunk) => {
        output += String(chunk);
      });
      child.on('exit', (code) => resolve({ code, output }));
    });

    assert.equal(result.code, 0, result.output);
    assert.match(result.output, /Valid configuration/);
  });

  it('routes API paths to idp-api and UI paths to web', async (t) => {
    if (!caddyReady) {
      t.skip(skipReason || 'caddy runtime is unavailable');
      return;
    }

    for (const path of [
      '/.well-known/openid-configuration',
      '/oauth/authorize',
      '/api/v1/auth/login',
      '/healthz',
      '/readyz',
    ]) {
      const { body } = await proxyJson(path);
      assert.equal(body.name, 'idp-api', path);
      assert.equal(body.path, path);
    }

    const { body } = await proxyJson('/login');
    assert.equal(body.name, 'web');
  });

  it('overwrites spoofed X-Forwarded-* and preserves application headers', async (t) => {
    if (!caddyReady) {
      t.skip(skipReason || 'caddy runtime is unavailable');
      return;
    }

    const { body, setCookie } = await proxyJson('/api/v1/auth/login', {
      host: 'auth.authbase.local',
      cookie: 'sid=abc',
      origin: 'https://auth.authbase.local',
      referer: 'https://auth.authbase.local/login',
      authorization: 'Bearer tok',
      'x-csrf-token': 'csrf-token',
      'x-request-id': 'req-123',
      'x-forwarded-for': '1.2.3.4',
      'x-forwarded-proto': 'https',
      'x-forwarded-host': 'evil.example',
    });

    assert.equal(body.headers.host, 'auth.authbase.local');
    assert.equal(body.headers.cookie, 'sid=abc');
    assert.equal(body.headers.origin, 'https://auth.authbase.local');
    assert.equal(body.headers.referer, 'https://auth.authbase.local/login');
    assert.equal(body.headers.authorization, 'Bearer tok');
    assert.equal(body.headers['x-csrf-token'], 'csrf-token');
    assert.equal(body.headers['x-request-id'], 'req-123');
    assert.equal(body.headers['x-forwarded-for'], '127.0.0.1');
    assert.equal(body.headers['x-forwarded-proto'], 'http');
    assert.equal(body.headers['x-forwarded-host'], 'auth.authbase.local');
    assert.equal(body.remoteAddress, '127.0.0.1');
    assert.ok(setCookie.some((value) => value.startsWith('idp-api=1')));
  });
});
