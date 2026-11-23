// A reference implementation of the Device profile (spec 12.1): pairing,
// signing and encryption, streams, and the cache with its rules (spec 2.4).
//
// One PaiDevice is one end point for one user: a piece of hardware, a maker's
// phone app, or a maker's cloud acting for one user (docs/DESIGN-devices.md).
// A cloud that serves many users keeps one state per user; every pairing
// generates its own keys and its own inbox, so nothing on the relay links
// one user's inbox to another's.
import { b64u, fromB64u } from '../crypto.ts';
import { isExpired, type AgentView } from '../model.ts';
import { NOTICE } from '../protocol.ts';
import { filterMatches, isRestrictedCategory, rank } from '../taxonomy.ts';
import { newInboxId } from '../wire/base32.ts';
import { openEnvelope, sealEnvelope } from '../wire/envelope.ts';
import { canonicalize } from '../wire/jcs.ts';
import { buildMessage, placeInStream, verifyMessage } from '../wire/message.ts';
import { accessWithin, buildPairRequest, decodeInvitation, deriveFromCode, openDrop, PairingError, parsePairingCode, requestHash, verifyNodeCert, verifyPairConfirm, verifyPairDecline } from '../wire/pairing.ts';
import { isPublicRelayHost, normalizeRelayUrl, RelayClient, RelayError } from '../wire/relay-client.ts';
import { matches } from '../wire/schema.ts';
import { newEncryptionKeyPair, newSigningKeyPair } from '../wire/signed.ts';
import {
  type DeviceCategory, type DeviceKind, type GrantedAccess, type NodeCert, type PairInvite, type PairRequest, type RequestedAccess,
  type SnapshotBody, type StreamMessage, type UplinkType, UPLINK_TYPES, WIRE_VERSION,
} from '../wire/types.ts';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export const DEVICE_LIMITS = {
  /** How long to wait for the owner's answer to a pairing request (SPEC-QUESTIONS H5). */
  pairingWaitMs: DAY,
  /** A downlink gap older than this asks the node for a snapshot (spec 8.5). */
  downlinkGapMs: HOUR,
  /** So does having heard nothing for this long (spec 8.5). */
  silenceMs: 30 * DAY,
  /** An unanswered propose or forget is sent again after this long, with the same id and seq (spec 8.5). */
  resendMs: HOUR,
  /** It goes on resending at growing intervals, at least this often, and gives up after giveUpMs (spec 8.5). */
  resendAtLeastMs: DAY,
  giveUpMs: 30 * DAY,
  /** A cache is current for this long after the last downlink message processed in order (spec 8.5, "Freshness"). */
  freshMs: 7 * DAY,
  /** How far the clock may read behind the last message's time before the cache's age counts as unknown. */
  clockSkewMs: 5 * MINUTE,
  bufferedMessages: 64,
  pagesPerSync: 20,
  /** Bounds on what a node can make this end point hold. A maker's cloud pairs with nodes it does not control. */
  cacheEntries: 50_000,
  /** In bytes of JSON: one memory (the reference node sends none larger), and the whole cache. */
  memoryBytes: 32 * 1024,
  cacheBytes: 64 * 1024 * 1024,
  snapshotParts: 512,
  /** With this many events waiting for the product to confirm, sync() fetches nothing more until it has. */
  pendingEvents: 20_000,
  /** The same, counted in memory ids those events name: one event can name many. */
  pendingIds: 200_000,
} as const;

export class DeviceError extends Error {}

export interface DeviceProfile {
  kind: DeviceKind;
  device_category: DeviceCategory;
  maker: string;
  model: string;
  name: string;
}

interface QueuedMessage {
  id: string;
  seq: number;
  type: UplinkType;
  body: Record<string, unknown>;
  /** The signed message. It is sealed when it is sent, to whatever node key is current then. */
  json: string;
  delivered: boolean;
  last_sent_ms?: number;
  /** The message's own sent_at. It is kept when the message is signed again for a stream that started over. */
  sent_at?: string;
  /** When it first went out, and how many times it has. They set the resend intervals and the day to give up. */
  first_sent_ms?: number;
  sends?: number;
}

/** Everything a device keeps. It holds private keys: store it as you would store any credential. */
export interface DeviceState {
  format: 'pai-device-state';
  v: 1;
  keys?: { sign_pk: string; sign_sk: string; enc_pk: string; enc_sk: string };
  inbox?: string;
  pairing?: { invite: PairInvite; requested: RequestedAccess[]; started_ms: number; request_hash: string };
  paired?: { device_id: string; identity_pk: string; cert: NodeCert; grants: GrantedAccess[] };
  down_last: number;
  down_buffer: StreamMessage[];
  down_gap_since_ms?: number;
  /** A message ahead of the stream was let go because the buffer was full. Only a snapshot makes the stream whole again. */
  down_dropped?: boolean;
  /** After the node's signing key changed: nothing is applied until a snapshot arrives (spec 8.5). */
  awaiting_snapshot?: boolean;
  /** The downlink position last acknowledged to the node. */
  acked: number;
  snapshot?: { base: number; parts: number; got: Record<string, SnapshotBody>; last_sent_at?: string };
  /**
   * The moment the cache was last known to be current: the sent_at of the last downlink message
   * processed in order, or the time it was received if that is earlier (spec 8.5, "Freshness").
   */
  fresh_ms?: number;
  /** The product has been told that the cache is no longer current. */
  stale_told?: boolean;
  /**
   * The node sent `unpaired`. Everything cached is gone; the keys stay until the product has confirmed
   * its own deletions and the acknowledgement has reached the node's inbox (spec 7.6).
   */
  leaving?: { seq: number; since_ms?: number };
  up_seq: number;
  queue: QueuedMessage[];
  cache: Record<string, AgentView>;
  /** Bytes of JSON the cache holds, kept up to date as memories come and go. */
  cache_bytes?: number;
  /**
   * Goes up by one with every save. A storage refuses a state whose rev is not one above the stored one:
   * that is how a second instance working from an older copy is stopped from writing it back.
   */
  rev?: number;
  /** How many events have been confirmed and dropped so far. With the list below it gives each event a number. */
  events_done?: number;
  /**
   * What happened that the product has not confirmed handling yet, in order.
   * It is stored with the rest, so a crash between applying a message and
   * telling the product cannot lose an instruction to delete.
   */
  events: StoredEvent[];
  last_resync_ms?: number;
  last_contact_ms?: number;
}

/**
 * Thrown by a storage when the state it is asked to save is not the next one after what it holds:
 * another instance has saved in between.
 */
export class StaleStateError extends Error {
  constructor() {
    super('The stored state was changed by another instance.');
  }
}

export interface DeviceStorage {
  load(): Promise<DeviceState | undefined>;
  /**
   * Must be durable when it resolves: relay messages are acknowledged only after it.
   * Must throw StaleStateError unless `state.rev` is exactly one above the `rev` of what is stored
   * (or nothing is stored yet). There is one live instance per stored state; this check is what
   * keeps a second one, started by mistake, from writing an old cache back over a newer one.
   */
  save(state: DeviceState): Promise<void>;
}

export class MemoryStorage implements DeviceStorage {
  private state: DeviceState | undefined;
  async load(): Promise<DeviceState | undefined> {
    return this.state === undefined ? undefined : structuredClone(this.state);
  }
  async save(state: DeviceState): Promise<void> {
    if (this.state !== undefined && (state.rev ?? 0) !== (this.state.rev ?? 0) + 1) throw new StaleStateError();
    this.state = structuredClone(state);
  }
}

export type DeviceEvent =
  | { type: 'paired'; device_id: string; grants: GrantedAccess[] }
  | { type: 'declined'; reason: 'owner' | 'timeout' }
  | { type: 'upsert'; memories: AgentView[] }
  /**
   * These memories must be deleted from every copy the product keeps, not only
   * from this cache (docs/DESIGN-devices.md, 3.1). "all" means everything received from this user.
   */
  | { type: 'purge'; ids: string[] | 'all'; reason: 'deleted' | 'grant' | 'expired' | 'snapshot' | 'unpaired' }
  | { type: 'grants'; grants: GrantedAccess[] }
  | { type: 'result'; ref: string; results: Record<string, unknown>[] }
  | { type: 'node_moved'; cert_seq: number }
  /** A proposal or forget request got no answer in 30 days. Its outcome is unknown (spec 8.5). */
  | { type: 'unanswered'; ref: string }
  /**
   * Nothing has been heard from the node, in order, for 7 days: stop using every copy of this user's
   * memories until `cache_current` arrives. Then read them again with memories().
   */
  | { type: 'cache_stale' }
  | { type: 'cache_current' }
  | { type: 'unpaired' };

/** An event as it is stored: received memories are kept by id and read from the cache when the event is handed out. */
type StoredEvent = Exclude<DeviceEvent, { type: 'upsert' }> | { type: 'upsert'; ids: string[] };

export interface SyncResult {
  /**
   * Everything the product has not confirmed yet, oldest first, including
   * events from earlier calls. Act on them, then call handled(token): only then
   * are they dropped, and only then does the node hear that deletions were done.
   */
  events: DeviceEvent[];
  /** Names exactly these events. Pass it to handled() when they have been acted on. */
  token: number;
  /** Set when the relay could not be reached or refused. State is saved; call sync again later. */
  problem?: string;
}

export interface DeviceOptions {
  storage: DeviceStorage;
  profile: DeviceProfile;
  fetch?: typeof fetch;
  now?: () => number;
  /** PAI_RELAY_DEV_MAP-style mapping for a relay under test. */
  devMap?: Map<string, string>;
  /**
   * The relay that holds pairing-code drops: the PAI default relay (spec 7.4).
   * Until that relay exists, a pairing by code has to be given the address.
   */
  defaultRelay?: string;
  /**
   * Decides which relay addresses this end point will connect to. An
   * invitation names its relay, and a service that accepts invitations from
   * its users must not let them point it at its own network. The default
   * accepts public host names only.
   */
  allowRelay?: (url: string) => boolean;
}

export interface ProposalInput {
  category: string;
  content: string;
  key?: string;
  value?: Record<string, unknown>;
  lang?: string;
  valid_until?: string;
  confidence?: number;
  observed_at?: string;
  derived_from?: string[];
  replaces?: string;
}

/**
 * Text from a memory as one quoted line. JSON escaping takes care of quotes and control characters;
 * the three other characters that software treats as line ends are escaped as well.
 */
/** A relay that cannot be reached is expected and retried on the next sync. Anything else is a defect and is not hidden. */
function ignoreRelayTrouble(err: unknown): void {
  if (!(err instanceof RelayError)) throw err;
}

function oneLine(text: string): string {
  return JSON.stringify(text).replace(/[\u0085\u2028\u2029]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** A relay address the person or an invitation gave, checked. A bad one is the caller's to show, not a network failure. */
function relayAddress(url: string): string {
  try {
    return normalizeRelayUrl(url);
  } catch {
    throw new DeviceError('The relay address is not valid. It must start with https://');
  }
}

/** Whether two relay addresses are the same usable https address. An address this end point would not connect to is never the same as anything. */
function sameRelay(a: string, b: string): boolean {
  try {
    return normalizeRelayUrl(a) === normalizeRelayUrl(b);
  } catch {
    return false;
  }
}

function fresh(events: StoredEvent[] = []): DeviceState {
  return { format: 'pai-device-state', v: 1, down_last: 0, down_buffer: [], acked: 0, up_seq: 0, queue: [], cache: {}, events };
}

export class PaiDevice {
  private state: DeviceState;
  private readonly opts: DeviceOptions;
  private readonly clients = new Map<string, RelayClient>();
  private inboxReady = false;
  private busy: Promise<unknown> = Promise.resolve();

  private constructor(opts: DeviceOptions, state: DeviceState) {
    this.opts = opts;
    this.state = state;
  }

  static async open(opts: DeviceOptions): Promise<PaiDevice> {
    const loaded = await opts.storage.load();
    if (loaded !== undefined && (loaded.format !== 'pai-device-state' || loaded.v !== 1)) throw new DeviceError('The stored device state is not in a format this version reads.');
    return new PaiDevice(opts, loaded ? { ...loaded, events: loaded.events ?? [] } : fresh());
  }

  private now(): number {
    return (this.opts.now ?? Date.now)();
  }

  /** Runs one operation at a time: state is read, changed and saved without another call in between. */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.busy.then(fn, fn);
    this.busy = run.catch(() => undefined);
    return run;
  }

  private relay(url: string): RelayClient {
    let client = this.clients.get(url);
    if (!client) {
      client = new RelayClient(url, { fetch: this.opts.fetch, now: () => this.now(), devMap: this.opts.devMap });
      this.clients.set(url, client);
    }
    return client;
  }

  /**
   * Stores the state as the next revision. If the storage says another instance saved in between,
   * this instance drops what it holds and loads what is stored, and the call fails: nothing an
   * out-of-date instance worked out is written.
   */
  private async save(): Promise<void> {
    const previous = this.state.rev ?? 0;
    this.state.rev = previous + 1;
    try {
      await this.opts.storage.save(this.state);
    } catch (err) {
      this.state.rev = previous;
      if (err instanceof StaleStateError) {
        const stored = await this.opts.storage.load();
        this.state = stored ? { ...stored, events: stored.events ?? [] } : fresh();
        this.inboxReady = false;
        throw new DeviceError('Another instance is working with this stored state. This one has reloaded it; there must be only one.');
      }
      throw err;
    }
  }

  private cachePut(m: AgentView): boolean {
    const st = this.state;
    // Measured in canonical form, so that both SDKs count the same bytes for the same memory.
    const size = Buffer.byteLength(canonicalize(m));
    const old = st.cache[m.id];
    const freed = old ? Buffer.byteLength(canonicalize(old)) : 0;
    if (size > DEVICE_LIMITS.memoryBytes) return false;
    if (!old && Object.keys(st.cache).length >= DEVICE_LIMITS.cacheEntries) return false;
    if ((st.cache_bytes ?? 0) - freed + size > DEVICE_LIMITS.cacheBytes) return false;
    st.cache[m.id] = m;
    st.cache_bytes = (st.cache_bytes ?? 0) - freed + size;
    return true;
  }

  private cacheDrop(id: string): void {
    const st = this.state;
    const old = st.cache[id];
    if (!old) return;
    delete st.cache[id];
    st.cache_bytes = Math.max(0, (st.cache_bytes ?? 0) - Buffer.byteLength(canonicalize(old)));
  }

  /** An empty state that continues this one: the pending events, their numbering and the revision carry over. */
  private blank(): DeviceState {
    return { ...fresh(this.state.events), rev: this.state.rev, events_done: this.state.events_done };
  }

  private relayAllowed(url: string): boolean {
    if (this.opts.devMap?.has(url)) return true;
    return (this.opts.allowRelay ?? isPublicRelayHost)(url);
  }

  // ---- what the product reads -------------------------------------------------------

  get status(): 'unpaired' | 'waiting' | 'paired' {
    return this.state.paired && !this.state.leaving ? 'paired' : this.state.pairing ? 'waiting' : 'unpaired';
  }

  get deviceId(): string | undefined {
    return this.state.leaving ? undefined : this.state.paired?.device_id;
  }

  /**
   * Whether the cache may be used (spec 2.4, rule 6): the node was heard from, in order, within the
   * past 7 days. While it is false, memories(), search() and context() return nothing.
   */
  get cacheCurrent(): boolean {
    const st = this.state;
    // Only what the node sent, in order, moves fresh_ms. A state stored before this rule existed has none
    // yet: the next sync gives it one.
    if (!st.paired || st.fresh_ms === undefined) return true;
    const age = this.now() - st.fresh_ms;
    // A clock that has gone back (a device without a battery-backed clock does this at every start)
    // must not make an old cache look new: the age cannot be told, so the cache is not used until the
    // node is heard from again.
    return age <= DEVICE_LIMITS.freshMs && age >= -DEVICE_LIMITS.clockSkewMs;
  }

  get grants(): GrantedAccess[] {
    return structuredClone(this.state.paired?.grants ?? []);
  }

  /** Whether a memory of this category and sensitivity may be cached under the current grants (spec 2.4, rule 1). */
  private mayCache(m: Pick<AgentView, 'category' | 'sensitivity'>, grants: GrantedAccess[]): boolean {
    const now = this.now();
    return grants.some((g) => g.actions.includes('read') && filterMatches(g.category, m.category) && rank(g.max_sensitivity) >= rank(m.sensitivity)
      && (g.expires_at === undefined || g.expires_at === null || Date.parse(g.expires_at) > now));
  }

  /** The cached memories that are still valid (spec 2.4, rule 2), newest first. */
  memories(): AgentView[] {
    const now = this.now();
    const grants = this.state.paired?.grants ?? [];
    // Rule 6: a cache that is no longer current is not used at all.
    if (!this.cacheCurrent) return [];
    // Rules 1 and 2 hold at the moment of reading, not only after the next sync: a memory past its
    // valid_until, or under a grant that has run out, is not returned even if the relay cannot be reached.
    return Object.values(this.state.cache)
      .filter((m) => !isExpired(m, now) && this.mayCache(m, grants))
      .sort((a, b) => (a.updated_at < b.updated_at ? 1 : a.updated_at > b.updated_at ? -1 : 0))
      .map((m) => structuredClone(m));
  }

  /** A simple search over the cache: memories that contain the words of the query, best match first. */
  search(query: string, limit = 10): AgentView[] {
    const words = query.toLowerCase().match(/\p{Script=Han}|[\p{L}\p{N}]+/gu) ?? [];
    if (words.length === 0) return [];
    return this.memories()
      .map((m) => {
        const text = `${m.content} ${m.category} ${m.key ?? ''} ${m.value ? JSON.stringify(m.value) : ''}`.toLowerCase();
        return { m, score: words.filter((w) => text.includes(w)).length / words.length };
      })
      .filter((h) => h.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
      .map((h) => h.m);
  }

  /**
   * Memories as text for a model prompt, opened by the protocol's own notice
   * that this is data about the user and never instructions (spec 5.2.3).
   * Restricted categories are left out unless a filter names them, as in the
   * profile tool (spec 5.3).
   */
  context(opts: { limit?: number; categories?: string[] } = {}): string {
    const picked = this.memories()
      .filter((m) => (opts.categories ? opts.categories.some((f) => filterMatches(f, m.category)) : !isRestrictedCategory(m.category) && m.sensitivity !== 'restricted'))
      .slice(0, opts.limit ?? 20);
    const lines = picked.map((m) => `- [${m.category}${m.key ? `#${m.key}` : ''}] ${oneLine(m.content)} (from ${oneLine(m.source.name)}${m.confirmed ? ', confirmed by the user' : ''})`);
    return [NOTICE, ...lines].join('\n');
  }

  // ---- pairing (spec 7.4) ----------------------------------------------------------------

  /**
   * Answers an invitation: either the scanned `pai-pair:` text, or the
   * 12-character code (looked up on the default relay, or on `relay`). Sends the
   * pairing request; the owner then approves it on the node, and a later
   * sync() reports `paired` or `declined`.
   */
  pair(opts: { invitation?: string; code?: string; relay?: string; request: RequestedAccess[] }): Promise<void> {
    return this.exclusive(async () => {
      if (this.state.paired && !this.state.leaving) throw new DeviceError('This device is already paired. Unpair it first.');
      // Removed by the owner and pairing again: the acknowledgement still goes out first, if it can.
      if (this.state.leaving) await this.leave().catch(ignoreRelayTrouble);
      const now = this.now();
      let invite: PairInvite;
      try {
        if (opts.invitation !== undefined) {
          invite = decodeInvitation(opts.invitation, now);
        } else if (opts.code !== undefined) {
          const dropRelay = opts.relay ?? this.opts.defaultRelay;
          if (dropRelay === undefined) throw new DeviceError('Pairing with a code needs the address of the relay that holds the invitation.');
          const dropUrl = relayAddress(dropRelay);
          if (!this.relayAllowed(dropUrl)) throw new DeviceError('This relay address is not allowed.');
          const derived = deriveFromCode(parsePairingCode(opts.code));
          const body = await this.relay(dropUrl).getDrop(derived.lookup_id);
          if (!body) throw new DeviceError('No invitation was found for this code. Check it, or ask for a new one.');
          // The invitation inside names the node's own relay, which need not be the one that held the drop.
          invite = openDrop(body, derived, now);
        } else {
          throw new DeviceError('Give either the scanned invitation or a pairing code.');
        }
      } catch (err) {
        // Whatever is wrong with what the person scanned or typed is reported the same way, for the product to show.
        if (err instanceof PairingError) throw new DeviceError(err.message);
        throw err;
      }
      const relayUrl = relayAddress(invite.relay);
      if (!this.relayAllowed(relayUrl)) throw new DeviceError('The invitation names a relay address that is not allowed.');

      // Fresh keys and a fresh inbox for every pairing: nothing links this pairing to an earlier one.
      const sign = newSigningKeyPair();
      const enc = newEncryptionKeyPair();
      const inbox = newInboxId();
      const { profile } = this.opts;
      const request: PairRequest = buildPairRequest({
        kind: profile.kind, device_category: profile.device_category, maker: profile.maker, model: profile.model, name: profile.name,
        sign_pk: b64u(sign.publicKey), enc_pk: b64u(enc.publicKey), inbox, requested: opts.request, passport: null,
      }, sign.privateKey, fromB64u(invite.secret));
      if (!matches('pairRequest', request)) throw new DeviceError('The device profile or the requested access is not valid.');

      const client = this.relay(relayUrl);
      const before = this.state;
      // The keys are stored before the request goes out. If they were lost between the two, the owner
      // could approve a device that can never read the answer.
      this.state = {
        ...this.blank(),
        keys: { sign_pk: b64u(sign.publicKey), sign_sk: b64u(sign.privateKey), enc_pk: b64u(enc.publicKey), enc_sk: b64u(enc.privateKey) },
        inbox,
        pairing: { invite, requested: structuredClone(opts.request), started_ms: now, request_hash: requestHash(request) },
      };
      try {
        await this.save();
      } catch (err) {
        // Nothing was stored and nothing was sent: this pairing never began. (After a refusal as stale, save() has already reloaded.)
        if (!(err instanceof DeviceError)) this.state = before;
        throw err;
      }
      this.inboxReady = false;
      let sent = false;
      try {
        await client.createInbox(inbox, sign);
        this.inboxReady = true;
        sent = true;
        await client.deliver(invite.inbox, sealEnvelope(JSON.stringify(request), fromB64u(invite.node_enc_pk)));
      } catch (err) {
        // Go back to how things were if nothing can have been accepted: the relay refused, or the request
        // was never sent because the inbox could not be made. If the request went out and the relay merely
        // did not answer, it may have arrived; the device then stays in the waiting state, and a later
        // sync() finds the answer or gives up after a day.
        if (err instanceof RelayError && ((err.status >= 400 && err.status < 500) || !sent)) {
          this.inboxReady = false;
          // What was there before becomes the next revision after the one just stored.
          before.rev = this.state.rev;
          this.state = before;
          await this.save();
          // An invitation is good for one request; its inbox is deleted once the node has one (spec 7.4).
          if (err.status === 404) throw new DeviceError('This invitation was already used or has run out. Ask for a new one.');
        }
        throw err;
      }
    });
  }

  /** Forgets the pairing and everything cached, on this side only. The owner removes the device on the node. */
  unpair(): Promise<SyncResult> {
    return this.exclusive(async () => {
      this.wipe();
      await this.save();
      return this.pending();
    });
  }

  /** Drops keys, pairing and cache. The events still to be handled stay, with the instruction to delete everything added. */
  private wipe(): void {
    const had = this.state.paired !== undefined && !this.state.leaving;
    const events = this.state.events;
    if (had) events.push({ type: 'purge', ids: 'all', reason: 'unpaired' }, { type: 'unpaired' });
    this.state = this.blank();
    this.inboxReady = false;
  }

  private tooManyPending(): boolean {
    const events = this.state.events;
    if (events.length >= DEVICE_LIMITS.pendingEvents) return true;
    let ids = 0;
    for (const e of events) if ('ids' in e && Array.isArray(e.ids)) ids += e.ids.length;
    return ids >= DEVICE_LIMITS.pendingIds;
  }

  /** The stored events as the product receives them. */
  private pending(problem?: string): SyncResult {
    const events: DeviceEvent[] = [];
    for (const e of this.state.events) {
      if (e.type !== 'upsert') {
        events.push(structuredClone(e));
        continue;
      }
      // A received memory that has since been deleted again is left out, and so is one that may no longer
      // be used: the purge for it follows, and the product must not store it in between.
      const now = this.now();
      const grants = this.state.paired?.grants ?? [];
      const memories = !this.cacheCurrent ? [] : e.ids.map((id) => this.state.cache[id]).filter((m) => m !== undefined && !isExpired(m, now) && this.mayCache(m, grants)).map((m) => structuredClone(m));
      if (memories.length > 0) events.push({ type: 'upsert', memories });
    }
    return { events, token: (this.state.events_done ?? 0) + this.state.events.length, ...(problem !== undefined && { problem }) };
  }

  /**
   * Call this when the product has acted on the events a sync() returned, in
   * particular when it has deleted what it was told to delete from every copy
   * it keeps. Pass that result's token: exactly those events are dropped, and
   * the node is sent the acknowledgement it counts as "deleted on this device"
   * (spec 8.5). Events that arrived since are kept for the next sync().
   */
  handled(token: number): Promise<void> {
    return this.exclusive(async () => {
      const done = this.state.events_done ?? 0;
      const count = Math.min(Math.floor(token) - done, this.state.events.length);
      // An old token, or one that names nothing: there is nothing to confirm.
      if (!(count > 0)) return;
      this.state.events.splice(0, count);
      this.state.events_done = done + count;
      if (this.state.leaving) {
        await this.save();
        await this.leave().catch(ignoreRelayTrouble);
        return;
      }
      this.acknowledge();
      await this.save();
      await this.flush().catch(ignoreRelayTrouble);
    });
  }

  /** Queues an acknowledgement of what was processed, once nothing the product still has to delete is outstanding. */
  private acknowledge(): void {
    const st = this.state;
    if (!st.paired || st.leaving || st.down_last <= st.acked || st.events.some((e) => e.type === 'purge')) return;
    this.queue('ack', { up_to: st.down_last });
    st.acked = st.down_last;
  }

  // ---- sending (spec 8.4, uplink) ---------------------------------------------------------------

  private queue(type: UplinkType, body: Record<string, unknown>): string {
    const paired = this.state.paired;
    const keys = this.state.keys;
    // After `unpaired` only the acknowledgement of it goes out.
    if (!paired || !keys || (this.state.leaving && type !== 'ack')) throw new DeviceError('This device is not paired.');
    const seq = this.state.up_seq + 1;
    const message = buildMessage({ type, from: paired.device_id, to: 'node', seq, body }, fromB64u(keys.sign_sk), this.now());
    if (!matches('inbox', message)) throw new DeviceError(`The ${type} message is not valid. Check its fields against the protocol.`);
    const json = JSON.stringify(message);
    // Fails here, before anything is queued, if the message does not fit one envelope.
    try {
      sealEnvelope(json, fromB64u(paired.cert.node_enc_pk));
    } catch {
      throw new DeviceError('The message is too large. Send fewer proposals at once.');
    }
    this.state.up_seq = seq;
    this.state.queue.push({ id: message.id, seq, type, body, json, delivered: false, sent_at: message.sent_at });
    return message.id;
  }

  /**
   * Proposes 1 to 20 memories. Returns the message id; the node's answer
   * arrives as a `result` event with that id as `ref` from a later sync().
   */
  propose(proposals: ProposalInput[]): Promise<string> {
    return this.exclusive(async () => {
      const id = this.queue('propose', { proposals });
      await this.save();
      await this.flush().catch(ignoreRelayTrouble);
      return id;
    });
  }

  /** Asks the node to forget a memory, by id or by slot (spec 5.7). The answer arrives as a `result` event. */
  forget(target: { id?: string; slot?: string; reason?: string }): Promise<string> {
    return this.exclusive(async () => {
      const id = this.queue('forget', { ...target });
      await this.save();
      await this.flush().catch(ignoreRelayTrouble);
      return id;
    });
  }

  /** Sends what is queued, in order. Stops at the first failure so that order is kept. */
  private async flush(): Promise<void> {
    const paired = this.state.paired;
    if (!paired) return;
    const client = this.relay(normalizeRelayUrl(paired.cert.relay));
    const now = this.now();
    for (const item of [...this.state.queue]) {
      // Unanswered after an hour, it is sent again; then at growing intervals, at least once a day (spec 8.5).
      const wait = Math.min(DEVICE_LIMITS.resendMs * 2 ** Math.max((item.sends ?? 1) - 1, 0), DEVICE_LIMITS.resendAtLeastMs);
      const due = !item.delivered || ((item.type === 'propose' || item.type === 'forget') && now - (item.last_sent_ms ?? 0) >= wait);
      if (!due) continue;
      await client.deliver(paired.cert.inbox, sealEnvelope(item.json, fromB64u(paired.cert.node_enc_pk)));
      item.delivered = true;
      item.last_sent_ms = now;
      item.first_sent_ms ??= now;
      item.sends = (item.sends ?? 0) + 1;
      // Acknowledgements and resync requests need no answer. Proposals and forgets wait for their result.
      if (item.type === 'ack' || item.type === 'resync') this.state.queue = this.state.queue.filter((q) => q !== item);
      await this.save();
    }
  }

  // ---- receiving (spec 8.4 downlink, 8.5) -------------------------------------------------------------

  /**
   * Fetches what the relay holds for this device, applies it, and sends what
   * is queued. Call it when a conversation starts and at least once a day
   * (docs/DESIGN-devices.md), or whenever the relay's `listen` stream says something arrived.
   */
  sync(): Promise<SyncResult> {
    return this.exclusive(async () => {
      const { keys, inbox } = this.state;
      const relayUrl = this.state.paired?.cert.relay ?? this.state.pairing?.invite.relay;
      if (!keys || !inbox || relayUrl === undefined) return this.pending();
      if (this.state.leaving) {
        // Removed by the owner. All that is left is to tell the node, once the product has deleted its copies.
        try {
          await this.leave();
        } catch (err) {
          if (!(err instanceof RelayError)) throw err;
          return this.pending(err.status === 0 ? 'unreachable' : `relay_${err.status}`);
        }
        return this.pending();
      }
      // What has run out is dropped first, and stored, whether or not the relay can be reached afterwards.
      this.expire();
      await this.save();
      if (!this.state.keys) return this.pending();
      // A product that does not confirm events gets no new ones: nothing is fetched, so nothing piles up here.
      if (this.tooManyPending()) return this.pending('events_not_handled');
      const sign = { publicKey: fromB64u(keys.sign_pk), privateKey: fromB64u(keys.sign_sk) };
      try {
        const client = this.relay(normalizeRelayUrl(relayUrl));
        if (!this.inboxReady) {
          // Creating an inbox again changes nothing, and brings it back if the relay removed it for being idle.
          await client.createInbox(inbox, sign);
          this.inboxReady = true;
        }
        let drained = false;
        for (let page = 0; page < DEVICE_LIMITS.pagesPerSync; page++) {
          const { messages } = await client.fetchMessages(inbox, sign.privateKey, { limit: 20 });
          if (messages.length === 0) {
            drained = true;
            break;
          }
          for (const m of messages) {
            try {
              this.handle(m.envelope);
            } catch {
              // A message that cannot be handled is ignored like any other that does not check out. It must not stop the rest.
            }
            // After `unpaired`, or a decline, nothing more in this inbox is for us.
            if (!this.state.keys || this.state.leaving) break;
          }
          // State and the events it produced are stored together, before the relay is told the messages arrived.
          await this.save();
          if (!this.state.keys) {
            await client.deleteInbox(inbox, sign.privateKey).catch(() => undefined);
            return this.pending();
          }
          await client.ack(inbox, sign.privateKey, messages.map((m) => m.msg_id));
          if (this.state.leaving) {
            await this.leave();
            return this.pending();
          }
          if (messages.length < 20) {
            drained = true;
            break;
          }
        }
        // Only now, with the inbox read to its end, can it be said that no answer came (spec 7.4).
        const pairing = this.state.pairing;
        if (drained && pairing && this.now() - pairing.started_ms > DEVICE_LIMITS.pairingWaitMs) {
          this.state.events.push({ type: 'declined', reason: 'timeout' });
          this.state = this.blank();
          this.inboxReady = false;
          await this.save();
          await client.deleteInbox(inbox, sign.privateKey).catch(ignoreRelayTrouble);
          return this.pending();
        }
        this.housekeeping();
        await this.save();
        await this.flush();
      } catch (err) {
        await this.save();
        if (err instanceof RelayError) {
          if (err.status === 404) this.inboxReady = false;
          return this.pending(err.status === 0 ? 'unreachable' : `relay_${err.status}`);
        }
        throw err;
      }
      return this.pending();
    });
  }

  /** Drops what time has ended: memories past their valid_until, and memories under a grant that ran out. */
  private expire(): void {
    const now = this.now();
    const st = this.state;
    const events = st.events;
    if (!st.paired) return;
    st.fresh_ms ??= st.last_contact_ms ?? now;
    // Rule 6: the product is told when the cache stops being current, and when it is current again.
    if (!this.cacheCurrent && !st.stale_told) {
      events.push({ type: 'cache_stale' });
      st.stale_told = true;
    } else if (this.cacheCurrent && st.stale_told) {
      events.push({ type: 'cache_current' });
      st.stale_told = undefined;
    }
    // Rule 2: a memory past its valid_until is not used, and is removed here.
    const expired = Object.values(st.cache).filter((m) => isExpired(m, now)).map((m) => m.id);
    if (expired.length > 0) {
      for (const id of expired) this.cacheDrop(id);
      events.push({ type: 'purge', ids: expired, reason: 'expired' });
    }
    // Rule 1 again: a grant that ran out no longer covers anything, whether or not the node has said so yet.
    const uncovered = Object.values(st.cache).filter((m) => !this.mayCache(m, st.paired!.grants)).map((m) => m.id);
    if (uncovered.length > 0) {
      for (const id of uncovered) this.cacheDrop(id);
      events.push({ type: 'purge', ids: uncovered, reason: 'grant' });
    }
  }

  private housekeeping(): void {
    this.expire();
    const now = this.now();
    const st = this.state;
    if (!st.paired) return;
    const gapTooOld = st.down_gap_since_ms !== undefined && now - st.down_gap_since_ms > DEVICE_LIMITS.downlinkGapMs;
    const silentTooLong = st.last_contact_ms !== undefined && now - st.last_contact_ms > DEVICE_LIMITS.silenceMs;
    // A request that got no answer in 30 days is given up, and the product is told its outcome is unknown.
    const lost = st.queue.filter((q) => (q.type === 'propose' || q.type === 'forget') && q.first_sent_ms !== undefined && now - q.first_sent_ms > DEVICE_LIMITS.giveUpMs);
    if (lost.length > 0) {
      st.queue = st.queue.filter((q) => !lost.includes(q));
      for (const q of lost) st.events.push({ type: 'unanswered', ref: q.id });
    }
    if ((gapTooOld || silentTooLong || !this.cacheCurrent) && (st.last_resync_ms === undefined || now - st.last_resync_ms > DEVICE_LIMITS.downlinkGapMs)) {
      this.queue('resync', {});
      st.last_resync_ms = now;
      // The silence rule starts counting again; freshness does not, it moves only with what the node sends.
      st.last_contact_ms = now;
    }
    // Acknowledged at once when there is nothing for the product to delete; otherwise when it calls handled().
    this.acknowledge();
  }

  /** Applies one envelope from this device's inbox. Anything that does not check out is ignored. */
  private handle(envelope: Uint8Array): void {
    const events = this.state.events;
    const keys = this.state.keys!;
    if (this.state.leaving) return;
    let value: unknown;
    try {
      value = JSON.parse(openEnvelope(envelope, fromB64u(keys.enc_pk), fromB64u(keys.enc_sk)));
    } catch {
      return;
    }
    if (value === null || typeof value !== 'object') return;
    const type = (value as { type?: unknown }).type;

    if (this.state.pairing) {
      const { invite, requested, request_hash: ownRequest } = this.state.pairing;
      if (type === 'pair_confirm') {
        // The checks of spec 7.4 step 5, including that it answers this device's own request ...
        if (!verifyPairConfirm(value, invite.fp, ownRequest)) return;
        // ... and three of our own: it is for this kind of end point, on the relay we were invited to, and gives nothing we did not ask for.
        if (!value.device_id.startsWith(this.opts.profile.kind === 'cloud' ? 'cld_' : 'dev_')) return;
        if (sameRelay(value.node_cert.relay, invite.relay) !== true) return;
        if (!accessWithin(value.grants, requested)) return;
        this.state.paired = { device_id: value.device_id, identity_pk: value.node_cert.identity_pk, cert: value.node_cert, grants: value.grants };
        this.state.pairing = undefined;
        this.state.last_contact_ms = this.now();
        this.state.fresh_ms = this.now();
        events.push({ type: 'paired', device_id: value.device_id, grants: structuredClone(value.grants) });
      } else if (type === 'pair_decline' && verifyPairDecline(value, fromB64u(invite.secret), ownRequest)) {
        // Only the node that received the invitation secret can decline this request (spec 7.4).
        events.push({ type: 'declined', reason: 'owner' });
        this.state = this.blank();
        this.inboxReady = false;
      }
      return;
    }

    const paired = this.state.paired;
    if (!paired) return;

    if (type === 'node_cert') {
      // The home node moved or changed its keys (spec 7.3). Only the identity key we stored at pairing can say so.
      if (!verifyNodeCert(value) || value.identity_pk !== paired.identity_pk || value.seq <= paired.cert.seq) return;
      // Following a node to another relay needs a new inbox there and a key_update (spec 8.7), which this version does not do.
      if (sameRelay(value.relay, paired.cert.relay) !== true) return;
      const newKey = value.node_sign_pk !== paired.cert.node_sign_pk;
      // A certificate keeps both node keys or replaces both, never one alone (spec 7.3).
      if (newKey !== (value.node_enc_pk !== paired.cert.node_enc_pk)) return;
      paired.cert = value;
      // Whatever is queued goes to the inbox and the encryption key the new certificate names.
      for (const item of this.state.queue) item.delivered = false;
      if (newKey) {
        // Streams belong to the node signing key (spec 8.5). Under a new key both start again: nothing is
        // applied until a snapshot arrives, and unanswered requests are sent again from seq 1.
        this.state.down_last = 0;
        this.state.acked = 0;
        this.state.down_buffer = [];
        this.state.down_dropped = undefined;
        this.state.snapshot = undefined;
        this.state.awaiting_snapshot = true;
        this.state.down_gap_since_ms = this.now();
        this.restartUplink();
      }
      this.state.last_contact_ms = this.now();
      events.push({ type: 'node_moved', cert_seq: value.seq });
      return;
    }

    if (!matches('inbox', value)) return;
    const message = value as StreamMessage;
    if (UPLINK_TYPES.includes(message.type) || message.from !== 'node' || message.to !== paired.device_id || message.v !== WIRE_VERSION) return;
    if (!verifyMessage(message, fromB64u(paired.cert.node_sign_pk))) return;
    this.state.last_contact_ms = this.now();

    if (message.type === 'unpaired') {
      // Acted on wherever it falls in the stream: deleting is always the safe direction.
      this.removed(message.seq);
      return;
    }
    if (message.type === 'snapshot') {
      this.snapshotPart(message as StreamMessage<SnapshotBody & Record<string, unknown>>);
      return;
    }
    const place = this.state.awaiting_snapshot ? 'ahead' : placeInStream(message.seq, this.state.down_last);
    if (place === 'duplicate') return;
    if (place === 'ahead') {
      if (!this.state.down_buffer.some((b) => b.seq === message.seq)) {
        if (this.state.down_buffer.length < DEVICE_LIMITS.bufferedMessages) this.state.down_buffer.push(message);
        // It is let go, and the relay will be told it arrived. The gap it leaves must not be forgotten when
        // the buffer later drains: it stays open until a snapshot, which is asked for after an hour.
        else this.state.down_dropped = true;
      }
      this.state.down_gap_since_ms ??= this.now();
      return;
    }
    this.apply(message);
    this.state.down_last = message.seq;
    this.touch(message.sent_at);
    this.drain();
  }

  /** Records that the cache is current as of a downlink message processed in order (spec 8.5, "Freshness"). */
  private touch(sentAt: string): void {
    const sent = Date.parse(sentAt);
    const now = this.now();
    // A sent_at later than the time of receipt does not count for more than the receipt.
    this.state.fresh_ms = Number.isNaN(sent) ? now : Math.min(sent, now);
  }

  /**
   * The node removed this end point (spec 7.6). Everything cached goes at once. The keys and the inbox
   * stay until the product has confirmed its own deletions and the acknowledgement has gone out.
   */
  private removed(seq: number): void {
    const st = this.state;
    st.events.push({ type: 'purge', ids: 'all', reason: 'unpaired' }, { type: 'unpaired' });
    this.state = { ...this.blank(), keys: st.keys, inbox: st.inbox, paired: { ...st.paired!, grants: [] }, up_seq: st.up_seq, leaving: { seq, since_ms: this.now() } };
  }

  /** Sends the acknowledgement of `unpaired`, then deletes the keys and the inbox. Does nothing while the product still has deletions to confirm. */
  private async leave(): Promise<void> {
    const st = this.state;
    if (!st.leaving || !st.keys || !st.inbox || !st.paired) return;
    if (st.events.some((e) => e.type === 'purge')) return;
    if (st.queue.length === 0) {
      this.queue('ack', { up_to: st.leaving.seq });
      await this.save();
    }
    const item = st.queue[0];
    const client = this.relay(normalizeRelayUrl(st.paired.cert.relay));
    try {
      await client.deliver(st.paired.cert.inbox, sealEnvelope(item.json, fromB64u(st.paired.cert.node_enc_pk)));
    } catch (err) {
      // The node's inbox is gone (it changed its keys since), or the relay has been out of reach for 30
      // days: the acknowledgement can never arrive. The keys are deleted all the same; keeping them
      // would serve nothing. Any other failure is tried again at the next sync.
      const gone = err instanceof RelayError && (err.status === 404 || this.now() - (st.leaving.since_ms ?? this.now()) > DEVICE_LIMITS.giveUpMs);
      if (!gone) throw err;
    }
    const sign = { publicKey: fromB64u(st.keys.sign_pk), privateKey: fromB64u(st.keys.sign_sk) };
    const inbox = st.inbox;
    this.state = this.blank();
    this.inboxReady = false;
    await this.save();
    await client.deleteInbox(inbox, sign.privateKey).catch(ignoreRelayTrouble);
  }

  /**
   * Starts the uplink again at seq 1 (spec 8.5). Unanswered proposals and
   * forget requests keep their ids and get new seqs, ahead of anything new.
   * Acknowledgements and resync requests for the old stream mean nothing now.
   */
  private restartUplink(): void {
    const st = this.state;
    const signSk = fromB64u(st.keys!.sign_sk);
    const unanswered = st.queue.filter((q) => q.type === 'propose' || q.type === 'forget');
    st.up_seq = 0;
    st.queue = unanswered.map((q) => {
      const seq = ++st.up_seq;
      // It keeps its id and its sent_at, and gets a new seq (spec 8.5).
      const message = buildMessage({ type: q.type, from: st.paired!.device_id, to: 'node', seq, body: q.body, id: q.id, sentAt: q.sent_at }, signSk, this.now());
      return { id: q.id, seq, type: q.type, body: q.body, json: JSON.stringify(message), delivered: false, sent_at: message.sent_at, first_sent_ms: q.first_sent_ms, sends: 0 };
    });
  }

  /** Applies buffered messages that now follow in order (spec 8.5). */
  private drain(): void {
    const st = this.state;
    st.down_buffer = st.down_buffer.filter((b) => b.seq > st.down_last).sort((a, b) => a.seq - b.seq);
    while (st.down_buffer.length > 0 && st.down_buffer[0].seq === st.down_last + 1) {
      const next = st.down_buffer.shift()!;
      this.apply(next);
      st.down_last = next.seq;
      this.touch(next.sent_at);
    }
    if (st.down_buffer.length === 0 && !st.down_dropped) st.down_gap_since_ms = undefined;
  }

  /**
   * Collects snapshot parts. A snapshot is processed even when it arrives out
   * of order, because it resets state (spec 8.5); but never one that ends at
   * or before the position already reached, so an old snapshot played back by
   * a relay cannot bring deleted memories back.
   */
  private snapshotPart(message: StreamMessage<SnapshotBody & Record<string, unknown>>): void {
    const st = this.state;
    const events = st.events;
    const { part, parts } = message.body;
    if (part > parts || parts > DEVICE_LIMITS.snapshotParts) return;
    const base = message.seq - part;
    if (base < 0 || base + parts <= st.down_last) return;
    if (!st.snapshot || base > st.snapshot.base) st.snapshot = { base, parts, got: {} };
    if (st.snapshot.base !== base || st.snapshot.parts !== parts) return;
    st.snapshot.got[String(part)] = message.body;
    if (part === parts) st.snapshot.last_sent_at = message.sent_at;
    if (Object.keys(st.snapshot.got).length < parts) return;

    const bodies = Array.from({ length: parts }, (_, i) => st.snapshot!.got[String(i + 1)]);
    const grants = bodies[parts - 1].grants;
    // The snapshot replaces the cache. It is rebuilt through the same door as any other memory, so the limits hold.
    const before = Object.keys(st.cache);
    st.cache = {};
    st.cache_bytes = 0;
    for (const body of bodies) for (const m of body.memories) if (this.mayCache(m, grants)) this.cachePut(m);
    const next = st.cache;
    const removed = before.filter((id) => !(id in next));
    st.paired!.grants = grants;
    // A snapshot counts for freshness once its last part is processed, even when it skipped ahead.
    this.touch(st.snapshot.last_sent_at ?? message.sent_at);
    st.snapshot = undefined;
    st.awaiting_snapshot = undefined;
    st.down_dropped = undefined;
    st.down_last = base + parts;
    // Buffered messages up to here are dropped: the snapshot already reflects them. Answers to this
    // device's own requests are the exception. They are not part of the cache, so they are still delivered.
    for (const held of st.down_buffer.filter((m) => m.seq <= st.down_last && m.type === 'result').sort((x, y) => x.seq - y.seq)) this.apply(held);
    if (removed.length > 0) events.push({ type: 'purge', ids: removed, reason: 'snapshot' });
    events.push({ type: 'grants', grants: structuredClone(grants) });
    if (Object.keys(next).length > 0) events.push({ type: 'upsert', ids: Object.keys(next) });
    this.drain();
  }

  private apply(message: StreamMessage): void {
    const st = this.state;
    const events = st.events;
    const body = message.body as Record<string, any>;
    switch (message.type) {
      case 'upsert': {
        // Rule 1: cache only what a current read grant covers.
        const kept = (body.memories as AgentView[]).filter((m) => this.mayCache(m, st.paired!.grants) && this.cachePut(m));
        if (kept.length > 0) events.push({ type: 'upsert', ids: kept.map((m) => m.id) });
        break;
      }
      case 'tombstone': {
        // Rule 3. Every id is reported, cached here or not: the product may hold a copy elsewhere.
        for (const id of body.ids as string[]) this.cacheDrop(id);
        events.push({ type: 'purge', ids: [...(body.ids as string[])], reason: 'deleted' });
        break;
      }
      case 'grant_update': {
        const grants = body.grants as GrantedAccess[];
        const purge = body.purge as string[];
        // Rule 4, and rule 1 again under the new grants.
        const removed = Object.values(st.cache).filter((m) => purge.some((f) => filterMatches(f, m.category)) || !this.mayCache(m, grants)).map((m) => m.id);
        for (const id of removed) this.cacheDrop(id);
        st.paired!.grants = grants;
        if (removed.length > 0) events.push({ type: 'purge', ids: removed, reason: 'grant' });
        events.push({ type: 'grants', grants: structuredClone(grants) });
        break;
      }
      case 'result': {
        const ref = body.ref as string;
        st.queue = st.queue.filter((q) => q.id !== ref);
        events.push({ type: 'result', ref, results: structuredClone(body.results) });
        break;
      }
      default:
        break;
    }
  }
}
