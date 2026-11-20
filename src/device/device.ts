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
  bufferedMessages: 64,
  pagesPerSync: 20,
  /** Bounds on what a node can make this end point hold. A maker's cloud pairs with nodes it does not control. */
  cacheEntries: 50_000,
  snapshotParts: 512,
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
  /** After the node's signing key changed: nothing is applied until a snapshot arrives (spec 8.5). */
  awaiting_snapshot?: boolean;
  /** The downlink position last acknowledged to the node. */
  acked: number;
  snapshot?: { base: number; parts: number; got: Record<string, SnapshotBody> };
  up_seq: number;
  queue: QueuedMessage[];
  cache: Record<string, AgentView>;
  /**
   * What happened that the product has not confirmed handling yet, in order.
   * It is stored with the rest, so a crash between applying a message and
   * telling the product cannot lose an instruction to delete.
   */
  events: StoredEvent[];
  last_resync_ms?: number;
  last_contact_ms?: number;
}

export interface DeviceStorage {
  load(): Promise<DeviceState | undefined>;
  /** Must be durable when it resolves: relay messages are acknowledged only after it. */
  save(state: DeviceState): Promise<void>;
}

export class MemoryStorage implements DeviceStorage {
  private state: DeviceState | undefined;
  async load(): Promise<DeviceState | undefined> {
    return this.state === undefined ? undefined : structuredClone(this.state);
  }
  async save(state: DeviceState): Promise<void> {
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
  | { type: 'unpaired' };

/** An event as it is stored: received memories are kept by id and read from the cache when the event is handed out. */
type StoredEvent = Exclude<DeviceEvent, { type: 'upsert' }> | { type: 'upsert'; ids: string[] };

export interface SyncResult {
  /**
   * Everything the product has not confirmed yet, oldest first, including
   * events from earlier calls. Act on them, then call handled(): only then
   * are they dropped, and only then does the node hear that deletions were done.
   */
  events: DeviceEvent[];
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
  /** How many stored events the last sync() handed out: the ones handled() will drop. */
  private handedOut = 0;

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

  private relayAllowed(url: string): boolean {
    if (this.opts.devMap?.has(url)) return true;
    return (this.opts.allowRelay ?? isPublicRelayHost)(url);
  }

  // ---- what the product reads -------------------------------------------------------

  get status(): 'unpaired' | 'waiting' | 'paired' {
    return this.state.paired ? 'paired' : this.state.pairing ? 'waiting' : 'unpaired';
  }

  get deviceId(): string | undefined {
    return this.state.paired?.device_id;
  }

  get grants(): GrantedAccess[] {
    return structuredClone(this.state.paired?.grants ?? []);
  }

  /** Whether a memory of this category and sensitivity may be cached under the current grants (spec 2.4, rule 1). */
  private mayCache(m: Pick<AgentView, 'category' | 'sensitivity'>, grants: GrantedAccess[]): boolean {
    const now = this.now();
    return grants.some((g) => g.actions.includes('read') && filterMatches(g.category, m.category) && rank(g.max_sensitivity) >= rank(m.sensitivity)
      && (g.expires_at === undefined || Date.parse(g.expires_at) > now));
  }

  /** The cached memories that are still valid (spec 2.4, rule 2), newest first. */
  memories(): AgentView[] {
    const now = this.now();
    return Object.values(this.state.cache)
      .filter((m) => !isExpired(m, now))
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
    const lines = picked.map((m) => `- [${m.category}${m.key ? `#${m.key}` : ''}] ${JSON.stringify(m.content)} (from ${m.source.name}${m.confirmed ? ', confirmed by the user' : ''})`);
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
      if (this.state.paired) throw new DeviceError('This device is already paired. Unpair it first.');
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
        ...fresh(before.events),
        keys: { sign_pk: b64u(sign.publicKey), sign_sk: b64u(sign.privateKey), enc_pk: b64u(enc.publicKey), enc_sk: b64u(enc.privateKey) },
        inbox,
        pairing: { invite, requested: structuredClone(opts.request), started_ms: now, request_hash: requestHash(request) },
      };
      await this.opts.storage.save(this.state);
      try {
        await client.createInbox(inbox, sign);
        await client.deliver(invite.inbox, sealEnvelope(JSON.stringify(request), fromB64u(invite.node_enc_pk)));
      } catch (err) {
        // The relay refused: nothing was accepted, so go back to how things were. If it merely could
        // not be reached, the request may still have arrived; the device then stays in the waiting
        // state, and a later sync() finds the answer or gives up after a day.
        if (err instanceof RelayError && err.status >= 400 && err.status < 500) {
          this.state = before;
          await this.opts.storage.save(this.state);
          // An invitation is good for one request; its inbox is deleted once the node has one (spec 7.4).
          if (err.status === 404) throw new DeviceError('This invitation was already used or has run out. Ask for a new one.');
        }
        throw err;
      }
      this.inboxReady = true;
    });
  }

  /** Forgets the pairing and everything cached, on this side only. The owner removes the device on the node. */
  unpair(): Promise<DeviceEvent[]> {
    return this.exclusive(async () => {
      this.wipe();
      await this.opts.storage.save(this.state);
      return this.pendingEvents();
    });
  }

  /** Drops keys, pairing and cache. The events still to be handled stay, with the instruction to delete everything added. */
  private wipe(): void {
    const had = this.state.paired !== undefined;
    const events = this.state.events;
    if (had) events.push({ type: 'purge', ids: 'all', reason: 'unpaired' }, { type: 'unpaired' });
    this.state = fresh(events);
    this.inboxReady = false;
  }

  /** The stored events as the product receives them. A received memory that has since been deleted again is left out. */
  private pendingEvents(): DeviceEvent[] {
    const out: DeviceEvent[] = [];
    for (const e of this.state.events) {
      if (e.type !== 'upsert') {
        out.push(structuredClone(e));
        continue;
      }
      const memories = e.ids.map((id) => this.state.cache[id]).filter((m) => m !== undefined).map((m) => structuredClone(m));
      if (memories.length > 0) out.push({ type: 'upsert', memories });
    }
    this.handedOut = this.state.events.length;
    return out;
  }

  /**
   * Call this when the product has acted on the events sync() returned, in
   * particular when it has deleted what it was told to delete from every copy
   * it keeps. The events are dropped, and the node is sent the acknowledgement
   * it counts as "deleted on this device" (spec 8.5).
   */
  handled(): Promise<void> {
    return this.exclusive(async () => {
      this.state.events.splice(0, this.handedOut);
      this.handedOut = 0;
      this.acknowledge();
      await this.opts.storage.save(this.state);
      await this.flush().catch(() => undefined);
    });
  }

  /** Queues an acknowledgement of what was processed, once nothing the product still has to delete is outstanding. */
  private acknowledge(): void {
    const st = this.state;
    if (!st.paired || st.down_last <= st.acked || st.events.some((e) => e.type === 'purge')) return;
    this.queue('ack', { up_to: st.down_last });
    st.acked = st.down_last;
  }

  // ---- sending (spec 8.4, uplink) ---------------------------------------------------------------

  private queue(type: UplinkType, body: Record<string, unknown>): string {
    const paired = this.state.paired;
    const keys = this.state.keys;
    if (!paired || !keys) throw new DeviceError('This device is not paired.');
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
    this.state.queue.push({ id: message.id, seq, type, body, json, delivered: false });
    return message.id;
  }

  /**
   * Proposes 1 to 20 memories. Returns the message id; the node's answer
   * arrives as a `result` event with that id as `ref` from a later sync().
   */
  propose(proposals: ProposalInput[]): Promise<string> {
    return this.exclusive(async () => {
      const id = this.queue('propose', { proposals });
      await this.opts.storage.save(this.state);
      await this.flush().catch(() => undefined);
      return id;
    });
  }

  /** Asks the node to forget a memory, by id or by slot (spec 5.7). The answer arrives as a `result` event. */
  forget(target: { id?: string; slot?: string; reason?: string }): Promise<string> {
    return this.exclusive(async () => {
      const id = this.queue('forget', { ...target });
      await this.opts.storage.save(this.state);
      await this.flush().catch(() => undefined);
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
      const due = !item.delivered || ((item.type === 'propose' || item.type === 'forget') && now - (item.last_sent_ms ?? 0) >= DEVICE_LIMITS.resendMs);
      if (!due) continue;
      await client.deliver(paired.cert.inbox, sealEnvelope(item.json, fromB64u(paired.cert.node_enc_pk)));
      item.delivered = true;
      item.last_sent_ms = now;
      // Acknowledgements and resync requests need no answer. Proposals and forgets wait for their result.
      if (item.type === 'ack' || item.type === 'resync') this.state.queue = this.state.queue.filter((q) => q !== item);
      await this.opts.storage.save(this.state);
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
      if (!keys || !inbox || relayUrl === undefined) return { events: this.pendingEvents() };
      const client = this.relay(normalizeRelayUrl(relayUrl));
      const sign = { publicKey: fromB64u(keys.sign_pk), privateKey: fromB64u(keys.sign_sk) };
      try {
        if (!this.inboxReady) {
          // Creating an inbox again changes nothing, and brings it back if the relay removed it for being idle.
          await client.createInbox(inbox, sign);
          this.inboxReady = true;
        }
        for (let page = 0; page < DEVICE_LIMITS.pagesPerSync; page++) {
          const { messages } = await client.fetchMessages(inbox, sign.privateKey, { limit: 20 });
          if (messages.length === 0) break;
          for (const m of messages) {
            try {
              this.handle(m.envelope);
            } catch {
              // A message that cannot be handled is ignored like any other that does not check out. It must not stop the rest.
            }
            // An `unpaired` wiped the keys: nothing after it in this inbox is for us.
            if (!this.state.keys) break;
          }
          // State and the events it produced are stored together, before the relay is told the messages arrived.
          await this.opts.storage.save(this.state);
          if (!this.state.keys) {
            await client.deleteInbox(inbox, sign.privateKey).catch(() => undefined);
            return { events: this.pendingEvents() };
          }
          await client.ack(inbox, sign.privateKey, messages.map((m) => m.msg_id));
          if (messages.length < 20) break;
        }
        this.housekeeping();
        await this.opts.storage.save(this.state);
        await this.flush();
      } catch (err) {
        await this.opts.storage.save(this.state);
        if (err instanceof RelayError) {
          if (err.status === 404) this.inboxReady = false;
          return { events: this.pendingEvents(), problem: err.status === 0 ? 'unreachable' : `relay_${err.status}` };
        }
        throw err;
      }
      return { events: this.pendingEvents() };
    });
  }

  private housekeeping(): void {
    const now = this.now();
    const st = this.state;
    const events = st.events;
    if (st.pairing && now - st.pairing.started_ms > DEVICE_LIMITS.pairingWaitMs) {
      events.push({ type: 'declined', reason: 'timeout' });
      this.state = fresh(events);
      this.inboxReady = false;
      return;
    }
    if (!st.paired) return;
    // Rule 2: a memory past its valid_until is not used, and is removed here.
    const expired = Object.values(st.cache).filter((m) => isExpired(m, now)).map((m) => m.id);
    if (expired.length > 0) {
      for (const id of expired) delete st.cache[id];
      events.push({ type: 'purge', ids: expired, reason: 'expired' });
    }
    // Rule 1 again: a grant that ran out no longer covers anything, whether or not the node has said so yet.
    const uncovered = Object.values(st.cache).filter((m) => !this.mayCache(m, st.paired!.grants)).map((m) => m.id);
    if (uncovered.length > 0) {
      for (const id of uncovered) delete st.cache[id];
      events.push({ type: 'purge', ids: uncovered, reason: 'grant' });
    }
    const gapTooOld = st.down_gap_since_ms !== undefined && now - st.down_gap_since_ms > DEVICE_LIMITS.downlinkGapMs;
    const silentTooLong = st.last_contact_ms !== undefined && now - st.last_contact_ms > DEVICE_LIMITS.silenceMs;
    if ((gapTooOld || silentTooLong) && (st.last_resync_ms === undefined || now - st.last_resync_ms > DEVICE_LIMITS.downlinkGapMs)) {
      this.queue('resync', {});
      st.last_resync_ms = now;
      st.last_contact_ms = now;
    }
    // Acknowledged at once when there is nothing for the product to delete; otherwise when it calls handled().
    this.acknowledge();
  }

  /** Applies one envelope from this device's inbox. Anything that does not check out is ignored. */
  private handle(envelope: Uint8Array): void {
    const events = this.state.events;
    const keys = this.state.keys!;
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
        events.push({ type: 'paired', device_id: value.device_id, grants: structuredClone(value.grants) });
      } else if (type === 'pair_decline' && verifyPairDecline(value, fromB64u(invite.secret), ownRequest)) {
        // Only the node that received the invitation secret can decline this request (spec 7.4).
        events.push({ type: 'declined', reason: 'owner' });
        this.state = fresh(events);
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
      paired.cert = value;
      // Whatever is queued goes to the inbox and the encryption key the new certificate names.
      for (const item of this.state.queue) item.delivered = false;
      if (newKey) {
        // Streams belong to the node signing key (spec 8.5). Under a new key both start again: nothing is
        // applied until a snapshot arrives, and unanswered requests are sent again from seq 1.
        this.state.down_last = 0;
        this.state.acked = 0;
        this.state.down_buffer = [];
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
      this.wipe();
      return;
    }
    if (message.type === 'snapshot') {
      this.snapshotPart(message as StreamMessage<SnapshotBody & Record<string, unknown>>);
      return;
    }
    const place = this.state.awaiting_snapshot ? 'ahead' : placeInStream(message.seq, this.state.down_last);
    if (place === 'duplicate') return;
    if (place === 'ahead') {
      if (this.state.down_buffer.length < DEVICE_LIMITS.bufferedMessages && !this.state.down_buffer.some((b) => b.seq === message.seq)) {
        this.state.down_buffer.push(message);
      }
      this.state.down_gap_since_ms ??= this.now();
      return;
    }
    this.apply(message);
    this.state.down_last = message.seq;
    this.drain();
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
      const message = buildMessage({ type: q.type, from: st.paired!.device_id, to: 'node', seq, body: q.body, id: q.id }, signSk, this.now());
      return { id: q.id, seq, type: q.type, body: q.body, json: JSON.stringify(message), delivered: false };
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
    }
    if (st.down_buffer.length === 0) st.down_gap_since_ms = undefined;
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
    if (Object.keys(st.snapshot.got).length < parts) return;

    const bodies = Array.from({ length: parts }, (_, i) => st.snapshot!.got[String(i + 1)]);
    const grants = bodies[parts - 1].grants;
    const next: Record<string, AgentView> = {};
    let kept = 0;
    for (const body of bodies) {
      for (const m of body.memories) {
        if (!this.mayCache(m, grants) || (!(m.id in next) && kept >= DEVICE_LIMITS.cacheEntries)) continue;
        if (!(m.id in next)) kept++;
        next[m.id] = m;
      }
    }
    const removed = Object.keys(st.cache).filter((id) => !(id in next));
    st.cache = next;
    st.paired!.grants = grants;
    st.snapshot = undefined;
    st.awaiting_snapshot = undefined;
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
        let room = DEVICE_LIMITS.cacheEntries - Object.keys(st.cache).length;
        const kept = (body.memories as AgentView[]).filter((m) => this.mayCache(m, st.paired!.grants) && (m.id in st.cache || room-- > 0));
        for (const m of kept) st.cache[m.id] = m;
        if (kept.length > 0) events.push({ type: 'upsert', ids: kept.map((m) => m.id) });
        break;
      }
      case 'tombstone': {
        // Rule 3. Every id is reported, cached here or not: the product may hold a copy elsewhere.
        for (const id of body.ids as string[]) delete st.cache[id];
        events.push({ type: 'purge', ids: [...(body.ids as string[])], reason: 'deleted' });
        break;
      }
      case 'grant_update': {
        const grants = body.grants as GrantedAccess[];
        const purge = body.purge as string[];
        // Rule 4, and rule 1 again under the new grants.
        const removed = Object.values(st.cache).filter((m) => purge.some((f) => filterMatches(f, m.category)) || !this.mayCache(m, grants)).map((m) => m.id);
        for (const id of removed) delete st.cache[id];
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
