import { createServer } from 'node:http';

const requestedPort = process.env.AUTHBASE_PEER_OBSERVE_PORT || '4000';
const port = requestedPort === '0' ? 0 : Number(requestedPort);

function normalizePeer(address) {
  if (!address) return '';
  return address.startsWith('::ffff:') ? address.slice('::ffff:'.length) : address;
}

let hasObserved = false;
let isClosing = false;

function shutdown(exitCode) {
  if (isClosing) return;
  isClosing = true;
  server.close(() => {
    process.exit(exitCode);
  });
}

const server = createServer((request, response) => {
  const peer = normalizePeer(request.socket.remoteAddress);
  if (!hasObserved) {
    hasObserved = true;
    process.stdout.write(`${peer}\n`);
  }
  response.writeHead(200, {
    'content-type': 'text/plain; charset=utf-8',
    connection: 'close',
  });
  response.end(`${peer}\n`, () => {
    shutdown(0);
  });
});

server.on('error', (error) => {
  const detail = error instanceof Error ? error.message : String(error);
  process.stderr.write(
    `unable to observe the Caddy peer on 0.0.0.0:${port}: ${detail}\n` +
      'Stop any process already bound to that port, or set AUTHBASE_PEER_OBSERVE_PORT and IDP_API_UPSTREAM.\n',
  );
  process.exit(1);
});

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));

server.listen(port, '0.0.0.0', () => {
  const address = server.address();
  const boundPort = address !== null && typeof address !== 'string' ? address.port : port;
  process.stderr.write(
    `listening on 0.0.0.0:${boundPort}\n` +
      'Send one request through Caddy, for example: curl -sS http://127.0.0.1:8080/healthz\n' +
      'Copy the printed address into TRUSTED_PROXY_PEERS. The observer then exits so apps/idp-api can bind this port.\n',
  );
});
