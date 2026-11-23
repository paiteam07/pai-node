// The link worker: the one part of the node that talks to the relay.
//
// It runs in every process that keeps the node open: the desktop app,
// `pai-node ui`, `pai-node run`, and the servers that AI clients start. A
// tombstone, a grant change or a `checkpoint` must go out whenever the node
// runs, including when it runs only to serve an agent (spec 3.5, step 4). The
// lease lets one of them at a time talk to the relay. All a worker
// does is move envelopes: what link.ts left in the outbox goes to the relay,
// and what the relay holds for the node goes to link.ts. Every decision is
// made there, in one transaction on the shared store, so a second worker that
// starts by mistake repeats network requests but cannot corrupt a stream. The
// lease keeps that from happening in the first place.
import { b64u, randomBytes } from '../crypto.ts';
import type { PaiNode } from '../node.ts';
import { parseDevMap, RelayClient, RelayError } from '../wire/relay-client.ts';
import { type Link, LinkError } from './link.ts';

export interface WorkerOptions {
  /** PAI_RELAY_DEV_MAP-style mapping for a relay under test. */
  devMap?: Map<string, string>;
  fetch?: typeof fetch;
  /** Wall clock for the lease and relay request signatures. Defaults to the node's clock. */
  now?: () => number;
  log?: (line: string) => void;
  /** The relay that holds pairing-code drops, if it is not the node's own. Defaults to PAI_DEFAULT_RELAY. */
  defaultRelay?: string;
  /** How often the node inbox is fetched when no "new" event asked for it. Tests pass 0 to fetch on every pass. */
  pollEveryMs?: number;
}

export interface TickReport {
  /** False when the link is off or another process holds the lease. */
  active: boolean;
  received: number;
  queued: number;
  delivered: number;
  pairingRequests: number;
  /** Set when the relay could not be reached or refused; the next tick tries again. */
  problem?: string;
}

const UPLINK_PAGES_PER_TICK = 10;
/** Outcomes of `Link.receive` for a message that was dealt with as its sender meant. Any other outcome is a drop, and is logged. */
const HANDLED = new Set(['processed', 'processed_late', 'answered_again', 'too_old', 'duplicate', 'buffered', 'unpair_confirmed']);
const POISON_ATTEMPTS = 3;
const IDLE_RETRY_MS = 10 * 60_000;

/** Whether an error says the store was locked by another process, rather than that something is wrong. */
function isBusy(err: unknown): boolean {
  const e = err as { errcode?: number; message?: string };
  return e?.errcode === 5 || e?.errcode === 6 || /database is locked|database table is locked|SQLITE_BUSY/i.test(e?.message ?? '');
}

export class LinkWorker {
  private readonly link: Link;
  private readonly node: PaiNode;
  private readonly opts: WorkerOptions;
  private readonly holder = `worker_${b64u(randomBytes(9))}`;
  private client: RelayClient | undefined;
  private inboxReady = false;
  private registeredInbox: string | undefined;
  private readonly failures = new Map<string, number>();
  private dropped: Record<string, number> = {};
  private lastDroppedLogMs = 0;
  private running: Promise<TickReport> | undefined;
  private timer: NodeJS.Timeout | undefined;
  private listenAbort: AbortController | undefined;
  private wantFetch = true;
  private wantSync = true;
  private lastFetchMs = 0;
  private lastSyncMs = 0;
  private lastPruneMs = 0;
  private lastUnreachableMs: number | undefined;
  private unreachableInbox: string | undefined;
  private lastDataVersion = -1;
  private lastGeneration = -1;
  private status: TickReport = { active: false, received: 0, queued: 0, delivered: 0, pairingRequests: 0 };

  constructor(link: Link, node: PaiNode, opts: WorkerOptions = {}) {
    this.link = link;
    this.node = node;
    this.opts = opts;
  }

  private now(): number {
    return (this.opts.now ?? (() => this.node.now()))();
  }

  private relay(): RelayClient {
    const config = this.link.config()!;
    if (!this.client || this.client.url !== config.relay) {
      this.client = new RelayClient(config.relay, { fetch: this.opts.fetch, now: () => this.now(), devMap: this.opts.devMap ?? parseDevMap(process.env.PAI_RELAY_DEV_MAP) });
      this.inboxReady = false;
    }
    return this.client;
  }

  /**
   * Where pairing-code drops go. The spec puts them on the PAI default relay,
   * whichever relay the node uses otherwise (spec 7.4), so that a device that
   * knows nothing else knows where to look. Until that relay exists its
   * address comes from PAI_DEFAULT_RELAY, and without it drops go to the
   * node's own relay.
   */
  private dropRelay(own: RelayClient): RelayClient {
    const url = this.opts.defaultRelay ?? process.env.PAI_DEFAULT_RELAY;
    if (url === undefined || url === '' || url === own.url) return own;
    return new RelayClient(url, { fetch: this.opts.fetch, now: () => this.now(), devMap: this.opts.devMap ?? parseDevMap(process.env.PAI_RELAY_DEV_MAP) });
  }

  /** Something changed that devices may need to hear about. The next tick syncs. */
  private kicked = false;

  nudge(): void {
    this.wantSync = true;
  }

  lastReport(): TickReport {
    return this.status;
  }

  /** Runs one pass. Calls never overlap: a call made while a pass is running waits for that pass. */
  tick(): Promise<TickReport> {
    if (this.running) return this.running;
    this.running = this.pass().finally(() => { this.running = undefined; });
    return this.running;
  }

  private async pass(): Promise<TickReport> {
    const report: TickReport = { active: false, received: 0, queued: 0, delivered: 0, pairingRequests: 0 };
    try {
      // A node that another node has replaced serves no devices (spec 10.3): nothing is fetched, queued or sent.
      if (this.node.stopped()) return (this.status = { ...report, problem: 'moved' });
      if (!this.link.config() || !this.link.acquireLease(this.holder, this.now())) return (this.status = report);
      // With nothing paired, invited or waiting, the only reason to reach the relay is to register the
      // node's inbox (spec 7.2: "when it can"). If the relay cannot be reached, that is tried again
      // every ten minutes, not on every pass.
      if (!this.inboxReady && this.unreachableInbox === this.link.config()!.inbox && this.lastUnreachableMs !== undefined && this.now() - this.lastUnreachableMs < IDLE_RETRY_MS && this.link.idle()) {
        return (this.status = { ...report, active: true, problem: 'unreachable' });
      }
      report.active = true;
      const relay = this.relay();
      const config = this.link.config()!;
      const key = this.link.signingKey();
      // A new certificate (a relay change, a node key rotation) comes with a new inbox, which has to be registered too.
      if (this.registeredInbox !== config.inbox) this.inboxReady = false;
      if (!this.inboxReady) {
        await relay.createInbox(config.inbox, key);
        this.inboxReady = true;
        this.registeredInbox = config.inbox;
      }
      report.pairingRequests = await this.invitations(relay);
      report.received = await this.uplink(relay);
      this.link.acquireLease(this.holder, this.now());

      const now = this.now();
      const version = (this.node.store.db.prepare('PRAGMA data_version').get() as { data_version: number }).data_version;
      // Sync when something may have changed: here (the store counts its own writes), in another
      // process (SQLite's data_version), through an uplink message, or simply with time (expiry).
      const generation = this.node.store.generation;
      if (this.wantSync || report.received > 0 || version !== this.lastDataVersion || generation !== this.lastGeneration || now - this.lastSyncMs >= 30_000) {
        this.lastDataVersion = version;
        this.lastGeneration = generation;
        this.wantSync = false;
        this.lastSyncMs = now;
        this.link.skipStaleGaps();
        report.queued = this.link.sync();
        if (this.link.syncFailures > 0) this.opts.log?.(`link: ${this.link.syncFailures} device(s) could not be brought up to date`);
      }
      if (now - this.lastPruneMs >= 3_600_000) {
        this.lastPruneMs = now;
        this.link.prune();
        // A device that has not answered under a new certificate is sent it again every 7 days (spec 7.3, step 5).
        this.link.resendCertificate();
      }
      report.delivered = await this.flush(relay);
      // After the node's keys were replaced: the inbox it used before is deleted once every device has
      // switched to the new certificate, or after 30 days (spec 7.6).
      for (const old of this.link.oldInboxesToDelete()) {
        try {
          await relay.deleteInbox(old.inbox, old.key.privateKey);
          this.link.oldInboxDeleted(old.inbox);
        } catch (err) {
          // Gone already is as good as deleted. Anything else is tried again on a later pass.
          if (err instanceof RelayError && err.status === 404) this.link.oldInboxDeleted(old.inbox);
          else if (err instanceof RelayError && err.status === 0) throw err;
        }
      }
    } catch (err) {
      // A relay that is down or slow is normal. Everything is still in the store and the next pass tries again.
      report.problem = err instanceof RelayError ? (err.status === 0 ? 'unreachable' : `relay_${err.status}`) : err instanceof LinkError ? err.message : 'internal';
      if (err instanceof RelayError && err.status === 404) this.inboxReady = false;
      this.lastUnreachableMs = err instanceof RelayError && err.status === 0 ? this.now() : undefined;
      // The back-off is for this inbox on this relay only: after a relay change the new one is tried at once.
      this.unreachableInbox = this.link.config()?.inbox;
      if (!(err instanceof RelayError)) this.opts.log?.(`link: ${err instanceof Error ? err.message : 'error'}`);
    }
    return (this.status = report);
  }

  /** Publishes new invitations, collects pairing requests for open ones, and clears expired ones. */
  private async invitations(relay: RelayClient): Promise<number> {
    let requests = 0;
    let unreachable: unknown;
    for (const invite of this.link.listInvites()) {
      // Each pairing inbox has its own key, so the relay cannot tell it belongs to this node (spec 8.1).
      const key = this.link.inviteKey(invite);
      // Run out or withdrawn: nothing more to do here, it is cleared below.
      if (this.node.now() > Date.parse(invite.exp)) continue;
      // One invitation that goes wrong must not stop the others, or the rest of the pass.
      try {
        if (invite.state === 'new') {
          await relay.createInbox(invite.inbox, key);
          if (invite.mode === 'code') {
            const drop = this.link.drop(invite);
            await this.dropRelay(relay).putDrop(drop.lookup_id, drop.body);
          }
          this.link.markPublished(invite.id);
        } else if (invite.state === 'open') {
          const { messages } = await relay.fetchMessages(invite.inbox, key.privateKey, { limit: 20 });
          let accepted = false;
          for (const m of messages) accepted = this.link.receivePairRequest(invite.id, m.envelope, m.received_at) || accepted;
          if (accepted) requests++;
          else if (messages.length > 0) await relay.ack(invite.inbox, key.privateKey, messages.map((m) => m.msg_id));
        }
      } catch (err) {
        if (err instanceof RelayError && err.status === 0) unreachable = err;
        else if (err instanceof RelayError && err.status === 404) this.link.cancelInvite(invite.id);
        else this.opts.log?.(`link: an invitation could not be handled (${err instanceof RelayError ? `relay ${err.status}` : 'error'})`);
      }
    }
    this.link.expireInvites();
    // Pairing inboxes that are used up or ran out are deleted on the relay, and that is tried again if it fails.
    for (const gone of this.link.pendingCleanups()) {
      try {
        await relay.deleteInbox(gone.inbox, gone.key.privateKey);
        this.link.cleanedUp(gone.inbox);
      } catch (err) {
        if (err instanceof RelayError && err.status === 0) unreachable = err;
      }
    }
    // A relay that cannot be reached at all is a problem for the whole pass, and is reported as one.
    if (unreachable) throw unreachable;
    return requests;
  }

  /**
   * Publishes one invitation right away and reports a failure to the caller,
   * so the owner is not shown a code that no device can use.
   */
  async publish(inviteId: string): Promise<void> {
    await this.tick();
    const invite = this.link.getInvite(inviteId);
    if (invite?.state === 'new') {
      this.link.cancelInvite(inviteId);
      throw new LinkError(this.status.active ? 'The relay could not be reached. Check the connection and try again.' : 'Another PAI window on this computer is handling devices. Use that one, or close it.');
    }
  }

  private async uplink(relay: RelayClient): Promise<number> {
    const now = this.now();
    if (!this.wantFetch && now - this.lastFetchMs < (this.opts.pollEveryMs ?? 15_000)) return 0;
    this.wantFetch = false;
    this.lastFetchMs = now;
    const config = this.link.config()!;
    const key = this.link.signingKey();
    let handled = 0;
    for (let page = 0; page < UPLINK_PAGES_PER_TICK; page++) {
      const { messages } = await relay.fetchMessages(config.inbox, key.privateKey, { limit: 20 });
      if (messages.length === 0) break;
      const done: string[] = [];
      let busy = false;
      for (const m of messages) {
        let outcome: string;
        try {
          outcome = this.link.receive(m.envelope);
          this.failures.delete(m.msg_id);
        } catch (err) {
          // A store that is busy is not the message's fault: stop here and take it up again on the next pass.
          if (isBusy(err)) {
            busy = true;
            break;
          }
          // Anything else is tried a few times, then the message is dropped so it cannot block the ones behind it.
          const attempts = (this.failures.get(m.msg_id) ?? 0) + 1;
          this.failures.set(m.msg_id, attempts);
          if (attempts < POISON_ATTEMPTS) break;
          this.failures.delete(m.msg_id);
          outcome = 'failed';
        }
        done.push(m.msg_id);
        if (HANDLED.has(outcome)) handled++;
        else this.dropped[outcome] = (this.dropped[outcome] ?? 0) + 1;
      }
      if (done.length > 0) await relay.ack(config.inbox, key.privateKey, done);
      if (busy || done.length < messages.length) break;
      // More may be waiting: fetch again on the next pass even without a "new" event.
      this.wantFetch = messages.length === 20;
    }
    // Dropped messages are logged (spec 8.4), as one line per ten minutes, so that junk sent to the inbox cannot flood the log.
    if (Object.keys(this.dropped).length > 0 && now - this.lastDroppedLogMs >= 10 * 60_000) {
      this.node.audit('anonymous', 'inbox.dropped', [], 'dropped', this.dropped);
      this.dropped = {};
      this.lastDroppedLogMs = now;
    }
    return handled;
  }

  /**
   * Hands queued envelopes to the relay, keeping the order within each inbox.
   * An inbox the relay will not take a delivery for (gone, full, or over its
   * rate limit) holds back only its own envelopes: the others are still sent.
   */
  private async flush(relay: RelayClient): Promise<number> {
    let delivered = 0;
    const blocked = new Set<string>();
    let limited = 0;
    for (let batch = 0; batch < 10; batch++) {
      const rows = this.link.outbox(200, [...blocked]);
      if (rows.length === 0) break;
      for (const row of rows) {
        if (blocked.has(row.inbox)) continue;
        // Withdrawn since these rows were read (its device was removed, spec 7.6): it is not sent.
        if (!this.link.queued(row.id)) continue;
        try {
          await relay.deliver(row.inbox, row.envelope);
        } catch (err) {
          if (!(err instanceof RelayError) || ![404, 429, 507].includes(err.status)) throw err;
          blocked.add(row.inbox);
          // Refused for many inboxes in a row means the relay is limiting this node as a whole: stop for now.
          if (err.status === 429 && ++limited >= 5) return delivered;
          continue;
        }
        this.link.delivered(row.id);
        delivered++;
      }
    }
    return delivered;
  }

  // ---- running continuously ---------------------------------------------------------

  /**
   * Starts ticking, and keeps a `listen` stream open so uplink messages are fetched as they arrive (spec 8.5).
   * With `listen: false` it only ticks, and fetches the inbox every `pollEveryMs`: for a process that must
   * be able to end by itself, such as a server an AI client started, which an open stream would keep alive.
   */
  start(intervalMs = 2000, opts: { listen?: boolean } = {}): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), intervalMs);
    this.timer.unref();
    if (opts.listen !== false) {
      this.listenAbort = new AbortController();
      void this.listenLoop(this.listenAbort.signal);
    }
    void this.tick();
  }

  /**
   * Runs a pass right away instead of at the next interval: the relay has just said that something arrived,
   * and a device is waiting for its answer. Several signals in a row cause one pass.
   */
  private soon(): void {
    if (this.kicked) return;
    this.kicked = true;
    setImmediate(() => {
      this.kicked = false;
      void this.tick();
    });
  }

  private async listenLoop(signal: AbortSignal): Promise<void> {
    let wait = 2000;
    while (!signal.aborted) {
      try {
        if (this.link.config() && this.status.active && this.inboxReady) {
          const config = this.link.config()!;
          await this.relay().listen(config.inbox, this.link.signingKey().privateKey, () => { this.wantFetch = true; wait = 2000; this.soon(); }, signal);
        }
      } catch { /* reconnect below */ }
      if (signal.aborted) return;
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, wait);
        t.unref();
        signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true });
      });
      wait = Math.min(wait * 2, 60_000);
    }
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
    this.listenAbort?.abort();
    this.listenAbort = undefined;
    await this.running?.catch(() => undefined);
    try {
      this.link.releaseLease(this.holder);
    } catch { /* the store may already be closed */ }
  }
}
