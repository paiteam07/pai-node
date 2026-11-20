#!/usr/bin/env node
// pai-relay: runs the reference relay.
//
//   pai-relay --data <file> [--port 4725] [--host 127.0.0.1] [--trust-proxy]
//
// The relay speaks plain HTTP. Put a TLS terminator in front of it: PAI
// clients only talk to a relay over HTTPS.
import { parseArgs } from 'node:util';
import { Relay } from './server.ts';

const { values } = parseArgs({
  options: {
    data: { type: 'string' },
    port: { type: 'string', default: '4725' },
    host: { type: 'string', default: '127.0.0.1' },
    'trust-proxy': { type: 'boolean', default: false },
    help: { type: 'boolean', default: false },
  },
});

if (values.help || !values.data) {
  process.stderr.write('Usage: pai-relay --data <file> [--port 4725] [--host 127.0.0.1] [--trust-proxy]\n');
  process.exit(values.help ? 0 : 2);
}
const port = Number(values.port);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  process.stderr.write('--port must be a port number\n');
  process.exit(2);
}

const relay = new Relay({ dbPath: values.data, trustProxy: values['trust-proxy'] });
const bound = await relay.listen(port, values.host);
process.stderr.write(`pai-relay: listening on http://${bound.host}:${bound.port} (plain HTTP; put TLS in front)\n`);

let closing = false;
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    if (closing) return;
    closing = true;
    void relay.close().then(() => process.exit(0));
  });
}
