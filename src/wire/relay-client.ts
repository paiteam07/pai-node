// A client for the relay API (spec 8.2), used by the node and by devices.
//
// The relay is not trusted: every response is read with a size cap and checked
// for shape before use, and nothing it returns is believed beyond "here are
// some bytes" (their content is verified end to end by the caller).
import { b64u, fromB64u, utf8 } from '../crypto.ts';
import { ENVELOPE_SIZES, isEnvelopeSize } from './envelope.ts';
import { DROP_MAX_BYTES } from './pairing.ts';
import { relayAuthHeader } from './relay-auth.ts';
import type { KeyPair } from './signed.ts';

export class RelayError extends Error {
  /** The HTTP status, or 0 when the relay could not be reached or answered with something unusable. */
  readonly status: number;
  readonly retryAfter?: number;
  constructor(status: number, message: string, retryAfter?: number) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

const RELAY_URL_RE = /^https:\/\/[^\s/?#]+(?:\/[^\s]*)?$/;

function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
}

/**
 * Reads PAI_RELAY_DEV_MAP: "https://relay.example=http://127.0.0.1:4725", comma separated.
 * It lets a relay under test run without a certificate. The protocol objects
 * keep the https URL; only the connection goes to the loopback address. A
 * target that is not plain HTTP on a loopback address is refused, so this
 * cannot be used to send traffic anywhere else unencrypted.
 */
export function parseDevMap(text: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of (text ?? '').split(',').map((e) => e.trim()).filter(Boolean)) {
    const at = entry.indexOf('=');
    if (at < 0) throw new Error('PAI_RELAY_DEV_MAP entries have the form https://relay=http://127.0.0.1:port');
    const from = normalizeRelayUrl(entry.slice(0, at));
    const to = new URL(entry.slice(at + 1));
    if (to.protocol !== 'http:' || !isLoopbackHost(to.host.replace(/:\d+$/, '')) || to.pathname !== '/' || to.search !== '' || to.username !== '') {
      throw new Error('PAI_RELAY_DEV_MAP may only point at plain HTTP on a loopback address, for example http://127.0.0.1:4725');
    }
    map.set(from, to.origin);
  }
  return map;
}

/** Checks a relay URL (spec: https only) and returns it without a trailing slash. Throws for anything else. */
export function normalizeRelayUrl(url: string): string {
  if (typeof url !== 'string' || url.length > 256 || !RELAY_URL_RE.test(url)) throw new RelayError(0, 'A relay address must start with https://');
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new RelayError(0, 'The relay address is not a valid URL.');
  }
  if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '' || parsed.search !== '' || parsed.hash !== '') {
    throw new RelayError(0, 'A relay address is an https URL without credentials, query or fragment.');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

/**
 * Whether a relay address taken from an invitation looks like a public host.
 * A service that accepts invitations from its users makes requests to
 * whatever host the invitation names, so it must not be pointed at its own
 * network: addresses given as numbers, single-label names and loopback names
 * are refused. A service with stricter needs passes its own allow-list.
 */
export function isPublicRelayHost(url: string): boolean {
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host.startsWith('[') || /^[0-9.]+$/.test(host) || /^0x/i.test(host)) return false;
  if (!host.includes('.') || host.endsWith('.')) return false;
  return !/(?:^|\.)(?:localhost|local|internal|lan|home|intranet|corp|test|invalid|example)$/.test(host);
}

export interface RelayMessage {
  msg_id: string;
  cursor: string;
  received_at: string;
  envelope: Uint8Array;
}

export interface RelayClientOptions {
  fetch?: typeof fetch;
  now?: () => number;
  devMap?: Map<string, string>;
  timeoutMs?: number;
}

const OPAQUE_RE = /^[A-Za-z0-9_-]{1,64}$/;

async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel();
      throw new RelayError(0, 'The relay sent more than it should.');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

export class RelayClient {
  /** The relay's address as it appears in certificates and invitations. */
  readonly url: string;
  private readonly connectTo: string;
  private readonly pathPrefix: string;
  private readonly doFetch: typeof fetch;
  private readonly now: () => number;
  private readonly timeoutMs: number;

  constructor(url: string, opts: RelayClientOptions = {}) {
    this.url = normalizeRelayUrl(url);
    const parsed = new URL(this.url);
    this.pathPrefix = parsed.pathname.replace(/\/+$/, '');
    // With a dev mapping the connection goes to the loopback target; paths and signatures stay the same.
    const mapped = opts.devMap?.get(this.url);
    this.connectTo = mapped ?? parsed.origin;
    this.doFetch = opts.fetch ?? fetch;
    this.now = opts.now ?? Date.now;
    this.timeoutMs = opts.timeoutMs ?? 20_000;
  }

  private async request(method: string, path: string, opts: { body?: Uint8Array; signSk?: Uint8Array; contentType?: string; signal?: AbortSignal; stream?: boolean } = {}): Promise<Response> {
    const target = this.pathPrefix + path;
    const headers: Record<string, string> = {};
    if (opts.signSk) headers.Authorization = relayAuthHeader(method, target, opts.body, opts.signSk, this.now());
    if (opts.body && opts.contentType) headers['Content-Type'] = opts.contentType;
    const signal = opts.stream ? opts.signal : AbortSignal.any([AbortSignal.timeout(this.timeoutMs), ...(opts.signal ? [opts.signal] : [])]);
    let res: Response;
    try {
      res = await this.doFetch(this.connectTo + target, { method, headers, body: opts.body as RequestInit['body'], signal, redirect: 'error' });
    } catch (err) {
      if (opts.signal?.aborted) throw err;
      throw new RelayError(0, 'The relay could not be reached.');
    }
    return res;
  }

  private async fail(res: Response): Promise<never> {
    await res.body?.cancel().catch(() => undefined);
    const retry = Number(res.headers.get('retry-after'));
    throw new RelayError(res.status, `The relay answered ${res.status}.`, Number.isFinite(retry) && retry > 0 ? retry : undefined);
  }

  /** Creates an inbox owned by `key`. Repeating the call has no further effect (spec 8.2). */
  async createInbox(inboxId: string, key: KeyPair): Promise<void> {
    const body = utf8.encode(JSON.stringify({ owner_pk: b64u(key.publicKey) }));
    const res = await this.request('PUT', `/v1/inboxes/${inboxId}`, { body, signSk: key.privateKey, contentType: 'application/json' });
    if (res.status !== 201 && res.status !== 204) await this.fail(res);
    await res.body?.cancel().catch(() => undefined);
  }

  async deleteInbox(inboxId: string, signSk: Uint8Array): Promise<void> {
    const res = await this.request('DELETE', `/v1/inboxes/${inboxId}`, { signSk });
    if (res.status !== 204 && res.status !== 404) await this.fail(res);
    await res.body?.cancel().catch(() => undefined);
  }

  /** Delivers one envelope. Unauthenticated: the relay does not learn who sent it. */
  async deliver(inboxId: string, envelope: Uint8Array): Promise<string> {
    if (!isEnvelopeSize(envelope.length)) throw new Error('Not an envelope');
    const res = await this.request('POST', `/v1/inboxes/${inboxId}/messages`, { body: envelope, contentType: 'application/octet-stream' });
    if (res.status !== 201 && res.status !== 200) await this.fail(res);
    const parsed = this.parseJson(await readCapped(res, 1024));
    if (typeof parsed.msg_id !== 'string' || !OPAQUE_RE.test(parsed.msg_id)) throw new RelayError(0, 'The relay sent an unusable answer.');
    return parsed.msg_id;
  }

  private parseJson(bytes: Uint8Array): Record<string, unknown> {
    try {
      const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
    } catch { /* fall through */ }
    throw new RelayError(0, 'The relay sent an unusable answer.');
  }

  /** Fetches waiting messages in arrival order. Entries the relay made up badly are dropped here. */
  async fetchMessages(inboxId: string, signSk: Uint8Array, opts: { after?: string; limit?: number } = {}): Promise<{ messages: RelayMessage[]; next: string | null }> {
    const limit = Math.min(Math.max(opts.limit ?? 20, 1), 50);
    if (opts.after !== undefined && !OPAQUE_RE.test(opts.after)) throw new Error('Bad cursor');
    const query = `?${opts.after !== undefined ? `after=${opts.after}&` : ''}limit=${limit}`;
    const res = await this.request('GET', `/v1/inboxes/${inboxId}/messages${query}`, { signSk });
    if (res.status !== 200) await this.fail(res);
    const largest = ENVELOPE_SIZES[ENVELOPE_SIZES.length - 1];
    const parsed = this.parseJson(await readCapped(res, limit * (Math.ceil((largest * 4) / 3) + 512) + 1024));
    if (!Array.isArray(parsed.messages)) throw new RelayError(0, 'The relay sent an unusable answer.');
    const messages: RelayMessage[] = [];
    for (const raw of parsed.messages.slice(0, limit) as unknown[]) {
      if (raw === null || typeof raw !== 'object') continue;
      const m = raw as Record<string, unknown>;
      if (typeof m.msg_id !== 'string' || !OPAQUE_RE.test(m.msg_id) || typeof m.cursor !== 'string' || !OPAQUE_RE.test(m.cursor) || typeof m.envelope !== 'string') continue;
      let envelope: Uint8Array;
      try {
        envelope = fromB64u(m.envelope);
      } catch {
        continue;
      }
      messages.push({ msg_id: m.msg_id, cursor: m.cursor, received_at: typeof m.received_at === 'string' ? m.received_at.slice(0, 40) : '', envelope });
    }
    const next = typeof parsed.next === 'string' && OPAQUE_RE.test(parsed.next) ? parsed.next : null;
    return { messages, next };
  }

  /** Tells the relay which messages were stored or processed. It deletes them (spec 8.2). */
  async ack(inboxId: string, signSk: Uint8Array, msgIds: string[]): Promise<void> {
    for (let i = 0; i < msgIds.length; i += 500) {
      const body = utf8.encode(JSON.stringify({ msg_ids: msgIds.slice(i, i + 500) }));
      const res = await this.request('POST', `/v1/inboxes/${inboxId}/acks`, { body, signSk, contentType: 'application/json' });
      if (res.status !== 204 && res.status !== 200) await this.fail(res);
      await res.body?.cancel().catch(() => undefined);
    }
  }

  /**
   * Opens the `listen` stream and calls `onNew` for every "new" event, until
   * the stream ends or `signal` aborts. The stream carries no content: the
   * caller fetches when told something arrived.
   */
  async listen(inboxId: string, signSk: Uint8Array, onNew: () => void, signal: AbortSignal): Promise<void> {
    const res = await this.request('GET', `/v1/inboxes/${inboxId}/listen`, { signSk, signal, stream: true });
    if (res.status !== 200 || !res.body) await this.fail(res);
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    let pending = '';
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return;
        pending += decoder.decode(value, { stream: true });
        // Only the event name matters. Anything else on the stream is ignored, and the buffer stays small.
        let lineEnd: number;
        while ((lineEnd = pending.indexOf('\n')) >= 0) {
          const line = pending.slice(0, lineEnd).replace(/\r$/, '');
          pending = pending.slice(lineEnd + 1);
          if (line === 'event: new') onNew();
        }
        if (pending.length > 4096) pending = '';
      }
    } finally {
      await reader.cancel().catch(() => undefined);
    }
  }

  /** Stores a sealed invitation for the pairing-code path. It lives ten minutes and is handed out once. */
  async putDrop(lookupId: string, body: Uint8Array): Promise<void> {
    const res = await this.request('PUT', `/v1/drops/${lookupId}`, { body, contentType: 'application/octet-stream' });
    if (res.status !== 201 && res.status !== 204) await this.fail(res);
    await res.body?.cancel().catch(() => undefined);
  }

  /** Fetches a drop, or undefined if none is stored under this id. */
  async getDrop(lookupId: string): Promise<Uint8Array | undefined> {
    const res = await this.request('GET', `/v1/drops/${lookupId}`);
    if (res.status === 404) {
      await res.body?.cancel().catch(() => undefined);
      return undefined;
    }
    if (res.status !== 200) await this.fail(res);
    return readCapped(res, DROP_MAX_BYTES);
  }
}
