// The reference relay against the Relay profile (spec 8.2, 12.1): the API, sizes, retention, limits.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { b64u, randomBytes, utf8 } from '../src/crypto.ts';
import { DROP_LIFETIME_MS, INBOX_IDLE_MS, MESSAGE_RETENTION_MS, Relay, type RelayLimits } from '../src/relay/server.ts';
import { newInboxId } from '../src/wire/base32.ts';
import { ENVELOPE_SIZES, sealEnvelope } from '../src/wire/envelope.ts';
import { relayAuthHeader } from '../src/wire/relay-auth.ts';
import { RelayClient, RelayError } from '../src/wire/relay-client.ts';
import { newEncryptionKeyPair, newSigningKeyPair } from '../src/wire/signed.ts';

const RELAY_URL = 'https://relay.pai.test';
const T0 = Date.parse('2026-12-01T00:00:30Z');

interface Bench {
  relay: Relay;
  client: RelayClient;
  base: string;
  advance(ms: number): void;
  now(): number;
  close(): Promise<void>;
}

async function bench(limits: Partial<RelayLimits> = {}): Promise<Bench> {
  let clock = T0;
  const relay = new Relay({ dbPath: ':memory:', now: () => clock, limits });
  const { port } = await relay.listen(0);
  const base = `http://127.0.0.1:${port}`;
  const client = new RelayClient(RELAY_URL, { now: () => clock, devMap: new Map([[RELAY_URL, base]]) });
  return { relay, client, base, advance: (ms) => { clock += ms; }, now: () => clock, close: () => relay.close() };
}

const enc = newEncryptionKeyPair();
const envelope = (text = '{}') => sealEnvelope(text, enc.publicKey);

async function status(fn: () => Promise<unknown>): Promise<number> {
  try {
    await fn();
  } catch (err) {
    if (err instanceof RelayError) return err.status;
    throw err;
  }
  return 200;
}

describe('relay: inboxes and messages', () => {
  let b: Bench;
  before(async () => { b = await bench(); });
  after(() => b.close());

  it('creates an inbox for the key that signs the request, and only for it', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    await b.client.createInbox(id, key); // repeating has no further effect
    assert.equal(await status(() => b.client.createInbox(id, newSigningKeyPair())), 409);
    // The body names one key, the signature is by another.
    const other = newSigningKeyPair();
    const body = utf8.encode(JSON.stringify({ owner_pk: b64u(key.publicKey) }));
    const path = `/v1/inboxes/${newInboxId()}`;
    const res = await fetch(b.base + path, { method: 'PUT', body, headers: { Authorization: relayAuthHeader('PUT', path, body, other.privateKey, b.now()) } });
    assert.equal(res.status, 401);
    assert.equal((await fetch(b.base + path, { method: 'PUT', body })).status, 401);
    assert.equal((await fetch(`${b.base}/v1/inboxes/not-an-id`, { method: 'PUT', body })).status, 404);
  });

  it('delivers without authentication, hands messages to the owner in arrival order, and deletes on acknowledgement', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const sent = [envelope('{"n":1}'), envelope('{"n":2}'), envelope('x'.repeat(2000))];
    const ids: string[] = [];
    for (const e of sent) ids.push(await b.client.deliver(id, e));
    assert.equal(new Set(ids).size, 3);

    const first = await b.client.fetchMessages(id, key.privateKey, { limit: 2 });
    assert.deepEqual(first.messages.map((m) => m.msg_id), ids.slice(0, 2));
    assert.deepEqual(first.messages.map((m) => Buffer.from(m.envelope)), sent.slice(0, 2).map((e) => Buffer.from(e)));
    assert.ok(first.next);
    const rest = await b.client.fetchMessages(id, key.privateKey, { after: first.next!, limit: 2 });
    assert.deepEqual(rest.messages.map((m) => m.msg_id), ids.slice(2));
    assert.equal(rest.next, null);
    // Minute precision only.
    assert.equal(first.messages[0].received_at, '2026-12-01T00:00:00Z');

    // Fetching does not delete; acknowledging does.
    assert.equal((await b.client.fetchMessages(id, key.privateKey)).messages.length, 3);
    await b.client.ack(id, key.privateKey, ids.slice(0, 2));
    assert.deepEqual((await b.client.fetchMessages(id, key.privateKey)).messages.map((m) => m.msg_id), ids.slice(2));
    await b.client.ack(id, key.privateKey, ids); // already gone ones are ignored
    assert.equal((await b.client.fetchMessages(id, key.privateKey)).messages.length, 0);
    assert.equal(b.relay.stats().bytes, 0);
  });

  it('lets only the owner fetch, acknowledge, listen and delete', async () => {
    const key = newSigningKeyPair();
    const stranger = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const msg = await b.client.deliver(id, envelope());
    assert.equal(await status(() => b.client.fetchMessages(id, stranger.privateKey)), 401);
    assert.equal(await status(() => b.client.ack(id, stranger.privateKey, [msg])), 401);
    assert.equal(await status(() => b.client.listen(id, stranger.privateKey, () => undefined, AbortSignal.timeout(2000))), 401);
    assert.equal(await status(() => b.client.deleteInbox(id, stranger.privateKey)), 401);
    for (const path of [`/v1/inboxes/${id}/messages`, `/v1/inboxes/${id}/listen`]) assert.equal((await fetch(b.base + path)).status, 401);
    assert.equal((await b.client.fetchMessages(id, key.privateKey)).messages.length, 1);

    // An owner's acknowledgement cannot remove a message from someone else's inbox.
    const otherKey = newSigningKeyPair();
    const otherId = newInboxId();
    await b.client.createInbox(otherId, otherKey);
    const theirs = await b.client.deliver(otherId, envelope());
    await b.client.ack(id, key.privateKey, [theirs]);
    assert.deepEqual((await b.client.fetchMessages(otherId, otherKey.privateKey)).messages.map((m) => m.msg_id), [theirs]);

    await b.client.deleteInbox(id, key.privateKey);
    assert.equal(await status(() => b.client.fetchMessages(id, key.privateKey)), 404);
    assert.equal(await status(() => b.client.deliver(id, envelope())), 404);
  });

  it('refuses a signed request outside the 300-second window, or replayed on another path', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const path = `/v1/inboxes/${id}/messages?limit=20`;
    const call = (header: string, target = path) => fetch(b.base + target, { headers: { Authorization: header } });
    assert.equal((await call(relayAuthHeader('GET', path, undefined, key.privateKey, b.now()))).status, 200);
    assert.equal((await call(relayAuthHeader('GET', path, undefined, key.privateKey, b.now() - 301_000))).status, 401);
    assert.equal((await call(relayAuthHeader('GET', path, undefined, key.privateKey, b.now() + 301_000))).status, 401);
    const header = relayAuthHeader('GET', path, undefined, key.privateKey, b.now());
    assert.equal((await call(header, `/v1/inboxes/${id}/messages?limit=50`)).status, 401);
    assert.equal((await call(header, `/v1/inboxes/${id}/listen`)).status, 401);
  });

  it('accepts only the four envelope lengths', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const post = (bytes: number) => fetch(`${b.base}/v1/inboxes/${id}/messages`, { method: 'POST', body: new Uint8Array(bytes) });
    for (const size of ENVELOPE_SIZES) assert.equal((await post(size)).status, 201, String(size));
    for (const size of [0, 1, 1071, 1073, 4143, 65583]) assert.equal((await post(size)).status, 400, String(size));
    // Too long is a wrong length like any other (spec 8.2).
    assert.equal((await post(65585)).status, 400);
    assert.equal((await post(1_000_000)).status, 400);
    assert.equal((await b.client.fetchMessages(id, key.privateKey)).messages.length, 4);
  });

  it('answers unknown paths and methods without detail', async () => {
    assert.equal((await fetch(`${b.base}/v1/nothing`)).status, 404);
    assert.equal((await fetch(`${b.base}/v1/inboxes/${newInboxId()}`, { method: 'GET' })).status, 405);
    assert.equal((await fetch(`${b.base}/v1/inboxes/${newInboxId()}/../x`)).status, 404);
    const res = await fetch(`${b.base}/`);
    assert.deepEqual(await res.json(), { relay: 'pai', v: '0.1' });
    assert.equal(res.headers.get('access-control-allow-origin'), null);
  });
});

describe('relay: listen', () => {
  let b: Bench;
  before(async () => { b = await bench({ listenersPerInbox: 2 }); });
  after(() => b.close());

  it('says "new" when a message arrives, and at once if one is already waiting', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const stop = new AbortController();
    let events = 0;
    let wake: (() => void) | undefined;
    const next = () => new Promise<void>((resolve) => { wake = resolve; });
    const stream = b.client.listen(id, key.privateKey, () => { events++; wake?.(); }, stop.signal).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(events, 0);
    let waiting = next();
    await b.client.deliver(id, envelope());
    await waiting;
    assert.equal(events, 1);
    stop.abort();
    await stream;

    // A second listener opened later hears about the waiting message without a new delivery.
    const stop2 = new AbortController();
    waiting = next();
    const stream2 = b.client.listen(id, key.privateKey, () => { events++; wake?.(); }, stop2.signal).catch(() => undefined);
    await waiting;
    assert.equal(events, 2);
    stop2.abort();
    await stream2;
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(b.relay.stats().listeners, 0);
  });

  it('keeps at most the allowed number of streams per inbox, closing the oldest', async () => {
    const key = newSigningKeyPair();
    const id = newInboxId();
    await b.client.createInbox(id, key);
    const stop = new AbortController();
    const streams = [0, 1, 2].map(() => b.client.listen(id, key.privateKey, () => undefined, stop.signal).catch(() => undefined));
    await Promise.race([streams[0], new Promise((r) => setTimeout(r, 1000))]);
    assert.equal(b.relay.stats().listeners, 2);
    stop.abort();
    await Promise.all(streams);
  });
});

describe('relay: pairing drops', () => {
  let b: Bench;
  before(async () => { b = await bench(); });
  after(() => b.close());
  const lookup = () => newInboxId().slice(4);

  it('hands a drop out once', async () => {
    const id = lookup();
    const body = randomBytes(300);
    await b.client.putDrop(id, body);
    assert.equal(await status(() => b.client.putDrop(id, randomBytes(300))), 409);
    assert.deepEqual(Buffer.from((await b.client.getDrop(id))!), Buffer.from(body));
    assert.equal(await b.client.getDrop(id), undefined);
    assert.equal(b.relay.stats().drops, 0);
  });

  it('forgets a drop after ten minutes', async () => {
    const id = lookup();
    await b.client.putDrop(id, randomBytes(300));
    b.advance(DROP_LIFETIME_MS);
    assert.equal(await b.client.getDrop(id), undefined);
    // The address is free again.
    await b.client.putDrop(id, randomBytes(300));
    assert.ok(await b.client.getDrop(id));
  });

  it('refuses drops that are too large or too small', async () => {
    const put = (bytes: number) => fetch(`${b.base}/v1/drops/${lookup()}`, { method: 'PUT', body: new Uint8Array(bytes) });
    assert.equal((await put(4096)).status, 201);
    assert.equal((await put(4097)).status, 413);
    assert.equal((await put(40)).status, 400);
    assert.equal((await fetch(`${b.base}/v1/drops/short`, { method: 'PUT', body: new Uint8Array(100) })).status, 404);
  });
});

describe('relay: retention (spec 8.2)', () => {
  it('deletes unacknowledged messages after 30 days and idle inboxes after 90', async () => {
    const b = await bench();
    try {
      const key = newSigningKeyPair();
      const id = newInboxId();
      await b.client.createInbox(id, key);
      await b.client.deliver(id, envelope());
      b.advance(MESSAGE_RETENTION_MS - 60_000);
      await b.client.deliver(id, envelope());
      assert.equal(b.relay.sweep().messages, 0);
      b.advance(120_000);
      assert.equal(b.relay.sweep().messages, 1);
      assert.equal((await b.client.fetchMessages(id, key.privateKey)).messages.length, 1);
      assert.equal(b.relay.stats().bytes, 1072);

      const idle = newInboxId();
      await b.client.createInbox(idle, newSigningKeyPair());
      b.advance(INBOX_IDLE_MS - 60_000);
      await b.client.fetchMessages(id, key.privateKey); // the first inbox is still in use
      b.advance(120_000);
      assert.equal(b.relay.sweep().inboxes, 1);
      assert.equal(b.relay.stats().inboxes, 1);
      assert.equal(await status(() => b.client.deliver(idle, envelope())), 404);
    } finally {
      await b.close();
    }
  });
});

describe('relay: limits', () => {
  it('limits deliveries per inbox, requests per address and drop lookups per address', async () => {
    const b = await bench({ deliveriesPerInboxPerMinute: 3, dropLookupsPerMinute: 2 });
    try {
      const key = newSigningKeyPair();
      const id = newInboxId();
      await b.client.createInbox(id, key);
      for (let i = 0; i < 3; i++) await b.client.deliver(id, envelope());
      const err = await b.client.deliver(id, envelope()).then(() => undefined, (e: RelayError) => e);
      assert.equal(err?.status, 429);
      assert.ok((err?.retryAfter ?? 0) >= 1);
      b.advance(60_000);
      await b.client.deliver(id, envelope());

      await b.client.getDrop('0'.repeat(26));
      await b.client.getDrop('0'.repeat(26));
      assert.equal(await status(() => b.client.getDrop('0'.repeat(26))), 429);
    } finally {
      await b.close();
    }
    const c = await bench({ requestsPerMinute: 5 });
    try {
      const codes: number[] = [];
      for (let i = 0; i < 7; i++) codes.push((await fetch(`${c.base}/`)).status);
      assert.deepEqual(codes, [200, 200, 200, 200, 200, 429, 429]);
    } finally {
      await c.close();
    }
  });

  it('refuses deliveries into a full inbox and into a full relay, and inboxes beyond the hourly allowance', async () => {
    const b = await bench({ messagesPerInbox: 2, inboxesPerHour: 2 });
    try {
      const key = newSigningKeyPair();
      const id = newInboxId();
      await b.client.createInbox(id, key);
      await b.client.deliver(id, envelope());
      const second = await b.client.deliver(id, envelope());
      assert.equal(await status(() => b.client.deliver(id, envelope())), 507);
      await b.client.ack(id, key.privateKey, [second]);
      await b.client.deliver(id, envelope());

      await b.client.createInbox(newInboxId(), newSigningKeyPair());
      assert.equal(await status(() => b.client.createInbox(newInboxId(), newSigningKeyPair())), 429);
      await b.client.createInbox(id, key); // an existing inbox is not counted again
    } finally {
      await b.close();
    }
    const c = await bench({ totalBytes: 2000 });
    try {
      const id = newInboxId();
      await c.client.createInbox(id, newSigningKeyPair());
      await c.client.deliver(id, envelope());
      assert.equal(await status(() => c.client.deliver(id, envelope())), 507);
    } finally {
      await c.close();
    }
  });
});
