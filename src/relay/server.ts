// A reference PAI relay (spec chapter 8, Relay profile in 12.1).
//
// It stores and forwards ciphertext and nothing else: no accounts, no user
// identifiers, no record of who talks to which inbox. It speaks plain HTTP and
// is meant to sit behind a TLS terminator; clients refuse a relay that is not
// reached over HTTPS.
import { chmodSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { b64u, fromB64u, randomBytes } from '../crypto.ts';
import { base32Encode } from '../wire/base32.ts';
import { ENVELOPE_SIZES, isEnvelopeSize } from '../wire/envelope.ts';
import { DROP_MAX_BYTES } from '../wire/pairing.ts';
import { checkRelayAuth } from '../wire/relay-auth.ts';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export interface RelayLimits {
  /** Requests of any kind per client address per minute. */
  requestsPerMinute: number;
  /** Deliveries into one inbox per minute, from anyone. */
  deliveriesPerInboxPerMinute: number;
  /** Drop lookups per client address per minute (spec 7.4: lookups MUST be rate-limited). */
  dropLookupsPerMinute: number;
  /** Drops stored per client address per hour. */
  dropsPerHour: number;
  /** Inboxes created per client address per hour. */
  inboxesPerHour: number;
  /** Messages one inbox may hold. Deliveries beyond it are refused until the owner fetches and acknowledges. */
  messagesPerInbox: number;
  /** Bytes of envelopes one inbox may hold. */
  bytesPerInbox: number;
  /** Bytes of envelopes one client address may deliver per hour. */
  bytesPerAddressPerHour: number;
  /** Bytes of envelopes the whole relay may hold. */
  totalBytes: number;
  /** Open `listen` streams per inbox, and in total. */
  listenersPerInbox: number;
  listenersTotal: number;
}

export const DEFAULT_LIMITS: RelayLimits = {
  requestsPerMinute: 600,
  deliveriesPerInboxPerMinute: 120,
  dropLookupsPerMinute: 10,
  dropsPerHour: 30,
  inboxesPerHour: 60,
  messagesPerInbox: 5000,
  bytesPerInbox: 32 * 1024 * 1024,
  bytesPerAddressPerHour: 64 * 1024 * 1024,
  totalBytes: 8 * 1024 * 1024 * 1024,
  listenersPerInbox: 4,
  listenersTotal: 20_000,
};

/** Retention (spec 8.2): messages 30 days, drops 10 minutes, inboxes nobody fetched from for 90 days. */
export const MESSAGE_RETENTION_MS = 30 * DAY;
export const DROP_LIFETIME_MS = 10 * MINUTE;
export const INBOX_IDLE_MS = 90 * DAY;
const LISTEN_MAX_MS = DAY;

export interface RelayOptions {
  /** The SQLite file, or ":memory:". */
  dbPath: string;
  now?: () => number;
  limits?: Partial<RelayLimits>;
  /**
   * Take the client address from the last entry of X-Forwarded-For. Turn this
   * on only when the relay is reachable solely through a proxy that sets it.
   */
  trustProxy?: boolean;
}

const INBOX_PATH = /^\/v1\/inboxes\/(ibx_[0-9A-HJKMNP-TV-Z]{26})(?:\/(messages|acks|listen))?$/;
const DROP_PATH = /^\/v1\/drops\/([0-9A-HJKMNP-TV-Z]{26})$/;
const MSG_ID_RE = /^rm_[0-9A-HJKMNP-TV-Z]{26}$/;

class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfter?: number;
  constructor(status: number, code: string, message: string, retryAfter?: number) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

/** Fixed-window counters, kept in memory only. Nothing here is written to disk. */
class Counters {
  private readonly windows = new Map<string, { start: number; count: number; windowMs: number }>();
  private static readonly MAX_KEYS = 200_000;

  /** Counts `amount` (one event by default). Returns 0 if it is allowed, else the seconds until the window ends. */
  hit(key: string, limit: number, windowMs: number, nowMs: number, amount = 1): number {
    const w = this.windows.get(key);
    if (!w || nowMs - w.start >= w.windowMs) {
      if (!w && this.windows.size >= Counters.MAX_KEYS) {
        this.prune(nowMs);
        // Still full of live windows: refuse rather than let the table grow without bound.
        if (this.windows.size >= Counters.MAX_KEYS) return 60;
      }
      this.windows.set(key, { start: nowMs, count: amount, windowMs });
      return amount > limit ? Math.max(1, Math.ceil(windowMs / 1000)) : 0;
    }
    if (w.count + amount > limit) return Math.max(1, Math.ceil((w.start + w.windowMs - nowMs) / 1000));
    w.count += amount;
    return 0;
  }

  /** Removes every window that has ended. Each key is judged by its own window, so a minute's worth of keys is gone after a minute. */
  prune(nowMs: number): void {
    for (const [key, w] of this.windows) if (nowMs - w.start >= w.windowMs) this.windows.delete(key);
  }
}

/**
 * The key a client is rate-limited under. An IPv6 client usually controls a
 * whole /64, so those addresses count as one; otherwise a single machine
 * could present itself as millions of clients.
 */
export function addressKey(address: string): string {
  const plain = address.startsWith('::ffff:') && address.includes('.') ? address.slice(7) : address;
  if (!plain.includes(':')) return plain;
  const [head, tail = ''] = plain.split('::');
  const groups = head.split(':').filter(Boolean);
  const after = tail.split(':').filter(Boolean);
  while (groups.length + after.length < 8) groups.push('0');
  return `${[...groups, ...after].slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

export class Relay {
  private readonly db: DatabaseSync;
  private readonly clock: () => number;
  readonly limits: RelayLimits;
  private readonly trustProxy: boolean;
  private readonly counters = new Counters();
  private readonly listeners = new Map<string, Set<ServerResponse>>();
  private listenerCount = 0;
  private storedBytes: number;
  private server: Server | undefined;
  private timers: NodeJS.Timeout[] = [];

  constructor(opts: RelayOptions) {
    this.clock = opts.now ?? Date.now;
    this.limits = { ...DEFAULT_LIMITS, ...opts.limits };
    this.trustProxy = opts.trustProxy === true;
    this.db = new DatabaseSync(opts.dbPath);
    if (opts.dbPath !== ':memory:') chmodSync(opts.dbPath, 0o600);
    this.db.exec(`
      PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS inboxes (id TEXT PRIMARY KEY, owner_pk BLOB NOT NULL, created_ms INTEGER NOT NULL, last_fetch_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS messages (cursor INTEGER PRIMARY KEY AUTOINCREMENT, inbox TEXT NOT NULL, msg_id TEXT NOT NULL UNIQUE, received_ms INTEGER NOT NULL, envelope BLOB NOT NULL);
      CREATE INDEX IF NOT EXISTS messages_inbox ON messages (inbox, cursor);
      CREATE INDEX IF NOT EXISTS messages_received ON messages (received_ms);
      CREATE TABLE IF NOT EXISTS drops (lookup_id TEXT PRIMARY KEY, body BLOB NOT NULL, expires_ms INTEGER NOT NULL);
    `);
    this.storedBytes = (this.db.prepare('SELECT COALESCE(SUM(LENGTH(envelope)), 0) AS n FROM messages').get() as { n: number }).n;
  }

  // ---- lifecycle -------------------------------------------------------------

  async listen(port: number, host = '127.0.0.1'): Promise<{ port: number; host: string }> {
    const server = createServer((req, res) => void this.handle(req, res));
    // Bound how long a client may take to send a request, so idle sockets cannot pile up.
    server.headersTimeout = 10_000;
    server.requestTimeout = 30_000;
    server.keepAliveTimeout = 5_000;
    server.maxHeadersCount = 50;
    this.server = server;
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve());
    });
    this.timers.push(setInterval(() => this.sweep(), 10 * MINUTE), setInterval(() => this.heartbeat(), 25_000));
    for (const t of this.timers) t.unref();
    return { port: (server.address() as AddressInfo).port, host };
  }

  async close(): Promise<void> {
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    for (const set of this.listeners.values()) for (const res of set) res.end();
    this.listeners.clear();
    this.listenerCount = 0;
    const server = this.server;
    this.server = undefined;
    if (server) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    }
    this.db.close();
  }

  /** Applies the retention rules (spec 8.2). Runs every ten minutes while listening. */
  sweep(): { messages: number; drops: number; inboxes: number } {
    const now = this.clock();
    this.counters.prune(now);
    return this.tx(() => {
      const messages = Number(this.db.prepare('DELETE FROM messages WHERE received_ms < ?').run(now - MESSAGE_RETENTION_MS).changes);
      const drops = Number(this.db.prepare('DELETE FROM drops WHERE expires_ms <= ?').run(now).changes);
      const idle = this.db.prepare('SELECT id FROM inboxes WHERE last_fetch_ms < ?').all(now - INBOX_IDLE_MS) as { id: string }[];
      for (const { id } of idle) this.removeInbox(id);
      this.storedBytes = (this.db.prepare('SELECT COALESCE(SUM(LENGTH(envelope)), 0) AS n FROM messages').get() as { n: number }).n;
      return { messages, drops, inboxes: idle.length };
    });
  }

  private heartbeat(): void {
    for (const set of this.listeners.values()) for (const res of set) res.write(': hb\n\n');
  }

  private tx<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.db.exec('COMMIT');
      return out;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  // ---- request handling ---------------------------------------------------------

  /** Handles one HTTP request. Exposed so the relay can be mounted in another server or driven by tests. */
  async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const address = this.clientAddress(req);
      this.limit(`req:${address}`, this.limits.requestsPerMinute, MINUTE);
      const target = req.url ?? '/';
      const queryAt = target.indexOf('?');
      const path = queryAt < 0 ? target : target.slice(0, queryAt);
      const query = new URLSearchParams(queryAt < 0 ? '' : target.slice(queryAt + 1));
      const method = req.method ?? 'GET';

      const inbox = INBOX_PATH.exec(path);
      if (inbox) {
        const [, id, sub] = inbox;
        if (sub === undefined && method === 'PUT') return await this.createInbox(req, res, id, target, address);
        if (sub === undefined && method === 'DELETE') return await this.deleteInbox(req, res, id, target);
        if (sub === 'messages' && method === 'POST') return await this.deliver(req, res, id, address);
        if (sub === 'messages' && method === 'GET') return await this.fetch(req, res, id, target, query);
        if (sub === 'acks' && method === 'POST') return await this.ack(req, res, id, target);
        if (sub === 'listen' && method === 'GET') return await this.listenStream(req, res, id, target);
        throw new HttpError(405, 'method_not_allowed', 'This method is not available here.');
      }
      const drop = DROP_PATH.exec(path);
      if (drop) {
        if (method === 'PUT') return await this.putDrop(req, res, drop[1], address);
        if (method === 'GET') return this.getDrop(res, drop[1], address);
        throw new HttpError(405, 'method_not_allowed', 'This method is not available here.');
      }
      if (path === '/' && method === 'GET') return this.json(res, 200, { relay: 'pai', v: '0.1' });
      throw new HttpError(404, 'not_found', 'No such resource.');
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (err instanceof HttpError) {
        const headers: Record<string, string> = err.retryAfter !== undefined ? { 'Retry-After': String(err.retryAfter) } : {};
        return this.json(res, err.status, { error: { code: err.code, message: err.message } }, headers);
      }
      // Nothing about the failure is passed on: it could describe stored data.
      return this.json(res, 500, { error: { code: 'internal', message: 'The relay could not complete this request.' } });
    }
  }

  private clientAddress(req: IncomingMessage): string {
    if (this.trustProxy) {
      const forwarded = req.headers['x-forwarded-for'];
      const last = (Array.isArray(forwarded) ? forwarded[forwarded.length - 1] : forwarded)?.split(',').pop()?.trim();
      if (last) return addressKey(last);
    }
    return addressKey(req.socket.remoteAddress ?? 'unknown');
  }

  private limit(key: string, limit: number, windowMs: number, amount = 1): void {
    const wait = this.counters.hit(key, limit, windowMs, this.clock(), amount);
    if (wait > 0) throw new HttpError(429, 'rate_limited', 'Too many requests. Try again later.', wait);
  }

  private json(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
    const text = JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text), 'Cache-Control': 'no-store', ...headers });
    res.end(text);
  }

  private empty(res: ServerResponse, status: number): void {
    res.writeHead(status, { 'Content-Length': '0', 'Cache-Control': 'no-store' });
    res.end();
  }

  /** Reads the request body, refusing anything longer than `max` bytes without buffering it. */
  private async body(req: IncomingMessage, max: number, tooLarge: 400 | 413 = 413): Promise<Uint8Array> {
    const declared = req.headers['content-length'];
    if (declared !== undefined && (!/^[0-9]+$/.test(declared) || Number(declared) > max)) {
      throw new HttpError(tooLarge, tooLarge === 413 ? 'too_large' : 'bad_request', 'The request body is too large.');
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > max) {
        req.destroy();
        throw new HttpError(tooLarge, tooLarge === 413 ? 'too_large' : 'bad_request', 'The request body is too large.');
      }
      chunks.push(chunk);
    }
    return new Uint8Array(Buffer.concat(chunks));
  }

  private jsonBody(bytes: Uint8Array): Record<string, unknown> {
    try {
      const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
    } catch { /* fall through */ }
    throw new HttpError(400, 'bad_request', 'The request body is not a JSON object.');
  }

  private ownerKey(id: string): Uint8Array {
    const row = this.db.prepare('SELECT owner_pk FROM inboxes WHERE id = ?').get(id) as { owner_pk: Uint8Array } | undefined;
    if (!row) throw new HttpError(404, 'not_found', 'No such inbox.');
    return row.owner_pk;
  }

  /** Checks the PAI-Sig header against a key. The signed path is the request target exactly as it was sent. */
  private authenticate(req: IncomingMessage, target: string, body: Uint8Array | undefined, ownerPk: Uint8Array): void {
    const header = req.headers.authorization;
    const failure = checkRelayAuth(typeof header === 'string' ? header : undefined, req.method ?? 'GET', target, body, ownerPk, this.clock());
    if (failure) throw new HttpError(401, 'unauthorized', failure === 'stale' ? 'The request time is too far from the relay clock.' : 'The request is not signed by the inbox owner.');
  }

  // ---- inboxes ----------------------------------------------------------------------

  private async createInbox(req: IncomingMessage, res: ServerResponse, id: string, target: string, address: string): Promise<void> {
    const bytes = await this.body(req, 256);
    const body = this.jsonBody(bytes);
    const text = body.owner_pk;
    let ownerPk: Uint8Array | undefined;
    if (typeof text === 'string' && /^[A-Za-z0-9_-]{43}$/.test(text) && Object.keys(body).length === 1) {
      try { ownerPk = fromB64u(text); } catch { /* not base64url */ }
    }
    if (!ownerPk || ownerPk.length !== 32) throw new HttpError(400, 'bad_request', 'The body must be {"owner_pk": "<32-byte key, base64url>"}.');
    // Signed by the key being registered: nobody can register an inbox under a key they do not hold.
    this.authenticate(req, target, bytes, ownerPk);
    const now = this.clock();
    const outcome = this.tx(() => {
      const existing = this.db.prepare('SELECT owner_pk FROM inboxes WHERE id = ?').get(id) as { owner_pk: Uint8Array } | undefined;
      if (existing) return Buffer.compare(existing.owner_pk, ownerPk!) === 0 ? 'same' : 'taken';
      this.limit(`inbox:${address}`, this.limits.inboxesPerHour, HOUR);
      this.db.prepare('INSERT INTO inboxes (id, owner_pk, created_ms, last_fetch_ms) VALUES (?, ?, ?, ?)').run(id, ownerPk!, now, now);
      return 'created';
    });
    if (outcome === 'taken') throw new HttpError(409, 'conflict', 'This inbox id belongs to another key.');
    this.empty(res, outcome === 'created' ? 201 : 204);
  }

  private removeInbox(id: string): void {
    this.db.prepare('DELETE FROM messages WHERE inbox = ?').run(id);
    this.db.prepare('DELETE FROM inboxes WHERE id = ?').run(id);
    const set = this.listeners.get(id);
    if (set) {
      for (const res of set) res.end();
      this.listenerCount -= set.size;
      this.listeners.delete(id);
    }
  }

  private async deleteInbox(req: IncomingMessage, res: ServerResponse, id: string, target: string): Promise<void> {
    const bytes = await this.body(req, 0);
    this.authenticate(req, target, bytes, this.ownerKey(id));
    this.tx(() => {
      const freed = (this.db.prepare('SELECT COALESCE(SUM(LENGTH(envelope)), 0) AS n FROM messages WHERE inbox = ?').get(id) as { n: number }).n;
      this.removeInbox(id);
      this.storedBytes -= freed;
    });
    this.empty(res, 204);
  }

  private async deliver(req: IncomingMessage, res: ServerResponse, id: string, address: string): Promise<void> {
    // Unauthenticated by design: the sender is hidden from the relay (spec 8.3).
    // An envelope of any length but the four is a bad request (spec 8.2), too long included.
    const envelope = await this.body(req, ENVELOPE_SIZES[ENVELOPE_SIZES.length - 1], 400);
    if (!isEnvelopeSize(envelope.length)) throw new HttpError(400, 'bad_request', 'An envelope must have one of the four allowed lengths.');
    const now = this.clock();
    const msgId = `rm_${base32Encode(randomBytes(16))}`;
    this.tx(() => {
      const inbox = this.db.prepare('SELECT 1 FROM inboxes WHERE id = ?').get(id);
      if (!inbox) throw new HttpError(404, 'not_found', 'No such inbox.');
      // Counted only for inboxes that exist, so made-up ids cannot fill the counter table.
      this.limit(`deliver:${id}`, this.limits.deliveriesPerInboxPerMinute, MINUTE);
      const held = this.db.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(envelope)), 0) AS bytes FROM messages WHERE inbox = ?').get(id) as { n: number; bytes: number };
      if (held.n >= this.limits.messagesPerInbox || held.bytes + envelope.length > this.limits.bytesPerInbox) throw new HttpError(507, 'inbox_full', 'This inbox is full.');
      // One client cannot fill the relay: what it may deliver in an hour is bounded in bytes as well as in requests.
      this.limit(`bytes:${address}`, this.limits.bytesPerAddressPerHour, HOUR, envelope.length);
      if (this.storedBytes + envelope.length > this.limits.totalBytes) throw new HttpError(507, 'relay_full', 'The relay is full.');
      this.db.prepare('INSERT INTO messages (inbox, msg_id, received_ms, envelope) VALUES (?, ?, ?, ?)').run(id, msgId, now, envelope);
      this.storedBytes += envelope.length;
    });
    this.json(res, 201, { msg_id: msgId });
    this.notify(id);
  }

  private async fetch(req: IncomingMessage, res: ServerResponse, id: string, target: string, query: URLSearchParams): Promise<void> {
    const bytes = await this.body(req, 0);
    this.authenticate(req, target, bytes, this.ownerKey(id));
    const afterText = query.get('after') ?? '0';
    const limitText = query.get('limit') ?? '50';
    if (!/^[0-9]{1,15}$/.test(afterText) || !/^[0-9]{1,3}$/.test(limitText)) throw new HttpError(400, 'bad_request', 'Bad cursor or limit.');
    const limit = Math.min(Math.max(Number(limitText), 1), 100);
    const now = this.clock();
    const rows = this.db.prepare('SELECT cursor, msg_id, received_ms, envelope FROM messages WHERE inbox = ? AND cursor > ? ORDER BY cursor LIMIT ?')
      .all(id, Number(afterText), limit) as { cursor: number; msg_id: string; received_ms: number; envelope: Uint8Array }[];
    this.db.prepare('UPDATE inboxes SET last_fetch_ms = ? WHERE id = ?').run(now, id);
    this.json(res, 200, {
      messages: rows.map((r) => ({
        msg_id: r.msg_id,
        cursor: String(r.cursor),
        // Minute precision (spec 8.2): the relay does not hand out finer timing than it must.
        received_at: new Date(Math.floor(r.received_ms / MINUTE) * MINUTE).toISOString().replace('.000Z', 'Z'),
        envelope: b64u(r.envelope),
      })),
      next: rows.length === limit ? String(rows[rows.length - 1].cursor) : null,
    });
  }

  private async ack(req: IncomingMessage, res: ServerResponse, id: string, target: string): Promise<void> {
    const bytes = await this.body(req, 64 * 1024);
    this.authenticate(req, target, bytes, this.ownerKey(id));
    const ids = this.jsonBody(bytes).msg_ids;
    if (!Array.isArray(ids) || ids.length > 1000 || !ids.every((m) => typeof m === 'string' && MSG_ID_RE.test(m))) {
      throw new HttpError(400, 'bad_request', 'The body must be {"msg_ids": [...]} with at most 1000 ids.');
    }
    this.tx(() => {
      const size = this.db.prepare('SELECT LENGTH(envelope) AS n FROM messages WHERE inbox = ? AND msg_id = ?');
      const del = this.db.prepare('DELETE FROM messages WHERE inbox = ? AND msg_id = ?');
      for (const msgId of ids as string[]) {
        const row = size.get(id, msgId) as { n: number } | undefined;
        if (!row) continue;
        del.run(id, msgId);
        this.storedBytes -= row.n;
      }
    });
    this.empty(res, 204);
  }

  // ---- listen (spec 8.2): a stream that carries only "new", with no content ------------

  private async listenStream(req: IncomingMessage, res: ServerResponse, id: string, target: string): Promise<void> {
    const bytes = await this.body(req, 0);
    this.authenticate(req, target, bytes, this.ownerKey(id));
    let set = this.listeners.get(id);
    if (!set) {
      set = new Set();
      this.listeners.set(id, set);
    }
    if (set.size >= this.limits.listenersPerInbox) {
      // The oldest stream gives way, so a client that reconnects is never locked out by its own stale connections.
      const oldest = set.values().next().value as ServerResponse;
      oldest.end();
      this.dropListener(id, oldest);
    }
    if (this.listenerCount >= this.limits.listenersTotal) throw new HttpError(503, 'busy', 'Too many open streams. Poll instead.', 60);
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.write(': ok\n\n');
    set.add(res);
    this.listenerCount++;
    // A stream is closed after 24 hours; the client reconnects with a fresh signature (spec 8.2).
    const expire = setTimeout(() => res.end(), LISTEN_MAX_MS);
    expire.unref();
    res.on('close', () => {
      clearTimeout(expire);
      this.dropListener(id, res);
    });
    // Anything already waiting is announced at once, so a client that listens first and fetches on "new" misses nothing.
    if (this.db.prepare('SELECT 1 FROM messages WHERE inbox = ? LIMIT 1').get(id)) res.write('event: new\ndata: {}\n\n');
  }

  private dropListener(id: string, res: ServerResponse): void {
    const set = this.listeners.get(id);
    if (!set || !set.delete(res)) return;
    this.listenerCount--;
    if (set.size === 0) this.listeners.delete(id);
  }

  private notify(id: string): void {
    const set = this.listeners.get(id);
    if (set) for (const res of set) res.write('event: new\ndata: {}\n\n');
  }

  // ---- pairing drops (spec 7.4, 8.2) --------------------------------------------------------

  private async putDrop(req: IncomingMessage, res: ServerResponse, lookupId: string, address: string): Promise<void> {
    const body = await this.body(req, DROP_MAX_BYTES);
    // A nonce (24), an authentication tag (16) and at least one byte of content.
    if (body.length <= 40) throw new HttpError(400, 'bad_request', 'The drop is too short.');
    this.limit(`drop-put:${address}`, this.limits.dropsPerHour, HOUR);
    const now = this.clock();
    const stored = this.tx(() => {
      const existing = this.db.prepare('SELECT expires_ms FROM drops WHERE lookup_id = ?').get(lookupId) as { expires_ms: number } | undefined;
      if (existing && existing.expires_ms > now) return false;
      this.db.prepare('INSERT INTO drops (lookup_id, body, expires_ms) VALUES (?, ?, ?) ON CONFLICT (lookup_id) DO UPDATE SET body = excluded.body, expires_ms = excluded.expires_ms')
        .run(lookupId, body, now + DROP_LIFETIME_MS);
      return true;
    });
    if (!stored) throw new HttpError(409, 'conflict', 'A drop is already stored under this id.');
    this.empty(res, 201);
  }

  private getDrop(res: ServerResponse, lookupId: string, address: string): void {
    this.limit(`drop-get:${address}`, this.limits.dropLookupsPerMinute, MINUTE);
    const now = this.clock();
    // Read and delete in one transaction: a drop is handed out once.
    const body = this.tx(() => {
      const row = this.db.prepare('SELECT body, expires_ms FROM drops WHERE lookup_id = ?').get(lookupId) as { body: Uint8Array; expires_ms: number } | undefined;
      if (!row) return undefined;
      this.db.prepare('DELETE FROM drops WHERE lookup_id = ?').run(lookupId);
      return row.expires_ms > now ? row.body : undefined;
    });
    if (!body) throw new HttpError(404, 'not_found', 'No such drop.');
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': body.length, 'Cache-Control': 'no-store' });
    res.end(Buffer.from(body));
  }

  // ---- for tests and operators -----------------------------------------------------------------

  stats(): { inboxes: number; messages: number; drops: number; bytes: number; listeners: number } {
    const count = (table: string) => (this.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
    return { inboxes: count('inboxes'), messages: count('messages'), drops: count('drops'), bytes: this.storedBytes, listeners: this.listenerCount };
  }
}
