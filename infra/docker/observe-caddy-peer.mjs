import { createServer } from 'node:http';

const requestedPort = process.env.AUTHBASE_PEER_OBSERVE_PORT || '4000';
const port = requestedPort === '0' ? 0 : Number(requestedPort);

function normalizePeer(address) {
  if (!address) return '';
  return address.startsWith('::ffff:') ? address.slice('::ffff:'.length) : address;
}

const server = createServer((request, response) => {
  const peer = normalizePeer(request.socket.remoteAddress);
  process.stdout.write(`${peer}\n`);
  response.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
  response.end(`${peer}\n`);
});

server.on('error', (error) => {
  const detail = error instanceof Error ? error.message : String(error);
  process.stderr.write(
    `unable to observe the Caddy peer on 0.0.0.0:${port}: ${detail}\n` +
      'Stop any process already bound to that port, or set AUTHBASE_PEER_OBSERVE_PORT and IDP_API_UPSTREAM.\n',
  );
  process.exitCode = 1;
});

server.listen(port, '0.0.0.0', () => {
  const address = server.address();
  const boundPort = address !== null && typeof address !== 'string' ? address.port : port;
  process.stderr.write(
    `listening on 0.0.0.0:${boundPort}\n` +
      'Send one request through Caddy, for example: curl -sS http://127.0.0.1:8080/healthz\n' +
      'Copy the printed address into TRUSTED_PROXY_PEERS.\n',
  );
});
