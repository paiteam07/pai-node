// The node's side of pairing and the encrypted inbox (spec 7.3, 7.4, chapter 8).
//
// Everything here works on the store alone: it decides what to send and what
// to do with what arrives, and leaves envelopes in an outbox. Talking to the
// relay is the worker's job (worker.ts). That keeps every rule testable
// without a network, and every state change inside one transaction.
import type { Access } from '../access.ts';
import { CertificateError, checkedRelay, issueCertificate, type LinkConfig, type NodeKeys } from '../certificate.ts';
import { b64u, fromB64u, randomBytes, sodium } from '../crypto.ts';
import { ToolError } from '../errors.ts';
import { newId } from '../ids.ts';
import { type RecoveryKeys, withRecoveryKey } from '../identity.ts';
import { type Grant, isExpired, type Memory, type Principal, timestamp } from '../model.ts';
import { AskOwner, type PaiNode } from '../node.ts';
import type { GrantInput, Owner } from '../owner.ts';
import { filterMatches } from '../taxonomy.ts';
import { INBOX_ID_RE, newInboxId } from '../wire/base32.ts';
import { EnvelopeError, MAX_PLAINTEXT_BYTES, openEnvelope, sealEnvelope } from '../wire/envelope.ts';
import { canonicalize } from '../wire/jcs.ts';
import { buildMessage, placeInStream, verifyMessage } from '../wire/message.ts';
import {
  accessWithin, buildPairConfirm, buildPairDecline, type CodeDerived, deriveFromCode, encodeInvitation, formatPairingCode, INVITE_LIFETIME_MS,
  newPairingCode, requestHash, sealDrop, verifyPairRequest,
} from '../wire/pairing.ts';
import { matches } from '../wire/schema.ts';
import type { KeyPair } from '../wire/signed.ts';
import {
  type DownlinkType, genericName, type GrantedAccess, type NodeCert, type PairInvite, type PairRequest, type StreamMessage, UPLINK_TYPES, WIRE_VERSION,
} from '../wire/types.ts';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export const LINK_LIMITS = {
  /** Invitations that may be open at once. A new one beyond this cancels the oldest. */
  openInvites: 4,
  /** How long the owner has to answer a pairing request before it is declined (SPEC-QUESTIONS H5). */
  requestAnswerMs: DAY,
  /** A request is accepted this long after the invitation's expiry, to allow for the time a fetch takes. */
  inviteGraceMs: MINUTE,
  pairedDevices: 100,
  /** Uplink messages kept while an earlier one is missing (spec 8.5), per device. */
  bufferedMessages: 64,
  /** After this long the node skips past an uplink gap (spec 8.5). */
  uplinkGapMs: DAY,
  /** A device may ask for a snapshot this often. */
  resyncEveryMs: 10 * MINUTE,
  /** A stored result is sent again for a repeated request at most this often. */
  resendResultEveryMs: 10 * MINUTE,
  /** Results are kept this long for a device that asks again (spec 8.5: it resends after an hour). */
  resultRetentionMs: 30 * DAY,
  /** Envelopes the relay would not take are dropped after this long; the device then gets a snapshot. */
  outboxRetentionMs: 30 * DAY,
  /** Room left in an envelope for the message wrapper and signature when filling it with memories. */
  messageOverheadBytes: 2048,
  tombstoneIdsPerMessage: 1000,
  /** Envelopes that may wait for one device. Beyond this nothing more is queued for it; it gets a snapshot once the backlog is gone. */
  queuedPerDevice: 400,
  /** Uplink messages one device may send per minute. More are dropped; it sends them again later (spec 8.5). */
  uplinkPerMinute: 60,
  /** Proposals one device may make per minute, across all its messages. */
  proposalsPerMinute: 100,
  /**
   * How long the node waits for a device to acknowledge what it was sent before sending the whole
   * state again. A message the relay lost would otherwise go unnoticed whenever nothing follows it,
   * and a withdrawn grant is exactly such a message. Each further wait is as long as the last entry.
   */
  resendAfterMs: [6 * HOUR, DAY, 3 * DAY],
  /** Pairing inboxes whose deletion on the relay failed are tried again for this long. */
  cleanupRetryMs: DAY,
  /** The largest memory, in its agent view, that is sent to a device. */
  memoryBytes: 32 * 1024,
  /** A new certificate is sent again this often to a device that has not answered under it (spec 7.3, step 5). */
  certResendMs: 7 * DAY,
} as const;

export class LinkError extends Error {}

/**
 * What the owner is told before approving a pairing request (docs/DESIGN-devices.md, 3.2).
 * A device's AI usually runs in its maker's cloud, so what it reads may go there.
 */
export function pairingNotice(kind: 'device' | 'cloud', maker: string): string {
  // The wording is the spec's (7.4, step 4). The maker's name is the device's own claim, so it is set in
  // quotation marks: text a device chose must not be able to pass for part of the notice.
  return kind === 'cloud'
    ? `This is \u201c${maker}\u201d\u2019s cloud service. It keeps a copy of what it may read, and must delete it when you forget a memory or remove this connection.`
    : `What this device reads may be sent to \u201c${maker}\u201d\u2019s AI service to answer you.`;
}

type StoredKeys = NodeKeys;

export type { LinkConfig };

export interface Invite {
  id: string;
  mode: 'qr' | 'code';
  /** The one-time pairing inbox. */
  inbox: string;
  /** The key that owns the pairing inbox: made for this invitation alone, so the relay cannot link it to the node inbox (spec 8.1). */
  inbox_pk: string;
  inbox_sk: string;
  secret: string;
  /** The 12 characters, without hyphens. Only for mode "code". */
  code?: string;
  exp: string;
  /** new: not on the relay yet. open: waiting for a device. requested: waiting for the owner. */
  state: 'new' | 'open' | 'requested';
  request?: PairRequest;
  requested_at?: string;
}

interface StreamState {
  down_seq: number;
  down_acked: number;
  up_last: number;
  up_gap_since_ms?: number;
  needs_snapshot: boolean;
  /** Rows in link_sent for this device. A different count in the table means it was edited outside the node. */
  sent_count: number;
  /** Since when something sent to the device has gone unacknowledged, and how often the state was sent again since. */
  unacked_since_ms?: number;
  resends: number;
  /** Canonical JSON of the grants the device was last told about. */
  grants_sent: string;
  read_filters: string[];
  last_seen_ms?: number;
  last_resync_ms?: number;
}

export interface OutboxRow {
  id: number;
  inbox: string;
  device: string | null;
  created_ms: number;
  envelope: Uint8Array;
}

export interface DeviceStatus {
  principal: Principal;
  grants: Grant[];
  /** What agents see as this source's name. */
  generic_name: string;
  last_seen_at: string | null;
  /** Envelopes not yet handed to the relay. */
  waiting_to_send: number;
  /** Forgotten memories this device has been told to delete but has not confirmed. */
  deletions_pending: number;
}

// C0 and C1 controls, the Arabic letter mark, zero-width and direction marks, line and paragraph separators,
// direction overrides and isolates, the byte order mark, and the invisible tag characters.
const UNSAFE_LABEL_CHARS = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\ufeff\\u{e0000}-\\u{e007f}]', 'gu');

/**
 * Text that came from a device or an agent and is shown to the owner: control,
 * invisible and direction-changing characters are removed, and it is cut by
 * whole characters. It is still only ever shown as text.
 */
export function cleanText(text: string, maxChars: number): string {
  const wellFormed = (text as unknown as { toWellFormed(): string }).toWellFormed().replace(/�/g, '');
  return [...wellFormed.normalize('NFC').replace(UNSAFE_LABEL_CHARS, '').trim()].slice(0, maxChars).join('');
}

/** A name a device gave for itself, its maker or its model. */
export function cleanLabel(text: string): string {
  const cleaned = cleanText(text, 64);
  return cleaned.length > 0 ? cleaned : 'Device';
}

function grantedAccess(grants: Grant[]): GrantedAccess[] {
  return grants
    .map((g): GrantedAccess => ({ category: g.category, actions: [...g.actions].sort(), max_sensitivity: g.max_sensitivity, auto_accept_up_to: g.auto_accept_up_to, ...(g.expires_at !== null && { expires_at: g.expires_at }) }))
    .sort((a, b) => (canonicalize(a) < canonicalize(b) ? -1 : 1));
}

function readFilters(grants: Grant[]): string[] {
  return [...new Set(grants.filter((g) => g.actions.includes('read')).map((g) => g.category))].sort();
}

/** Splits items into groups whose JSON fits in one envelope next to `fixedBytes` of other content. */
function chunksThatFit<T>(items: T[], fixedBytes: number): T[][] {
  const budget = MAX_PLAINTEXT_BYTES - LINK_LIMITS.messageOverheadBytes - fixedBytes;
  const groups: T[][] = [];
  let current: T[] = [];
  let size = 0;
  for (const item of items) {
    const bytes = Buffer.byteLength(JSON.stringify(item)) + 1;
    if (bytes > budget) throw new LinkError('A memory is too large to send in one envelope.');
    if (current.length > 0 && size + bytes > budget) {
      groups.push(current);
      current = [];
      size = 0;
    }
    current.push(item);
    size += bytes;
  }
  if (current.length > 0) groups.push(current);
  return groups;
}

export class Link {
  private readonly node: PaiNode;
  private readonly owner: Owner;

  constructor(owner: Owner) {
    this.owner = owner;
    this.node = owner.node;
  }

  private get store() {
    return this.node.store;
  }

  private get db() {
    return this.store.db;
  }

  // ---- keys, certificate, relay ------------------------------------------------

  config(): LinkConfig | undefined {
    return this.store.getSecret<LinkConfig>('link_config');
  }

  private requireConfig(): LinkConfig {
    const config = this.config();
    if (!config) throw new LinkError('No relay is set up yet.');
    return config;
  }

  private storedKeys(): StoredKeys | undefined {
    return this.store.getSecret<StoredKeys>('link_keys');
  }

  /** The node signing key pair (spec 7.1). */
  signingKey(): KeyPair {
    const k = this.storedKeys();
    if (!k) throw new LinkError('No relay is set up yet.');
    return { publicKey: fromB64u(k.sign_pk), privateKey: fromB64u(k.sign_sk) };
  }

  private encryptionKey(): KeyPair {
    const k = this.storedKeys();
    if (!k) throw new LinkError('No relay is set up yet.');
    return { publicKey: fromB64u(k.enc_pk), privateKey: fromB64u(k.enc_sk) };
  }

  /**
   * Every certificate after the first needs the identity key, which the node
   * does not keep (spec 7.2): the owner enters the recovery key each time.
   * Runs `fn` with its keys and erases them afterwards. A key of another
   * identity is refused before anything is touched.
   */
  private withOwnerKey<T>(recoveryKey: string | undefined, why: string, fn: (keys: RecoveryKeys) => T): T {
    if (recoveryKey === undefined || recoveryKey.trim() === '') throw new LinkError(`${why} needs a new node certificate, and only your recovery key can sign one. Enter your recovery key.`);
    const identity = this.owner.identity();
    if (!identity) throw new LinkError('This node has no identity yet. Run "pai-node recovery setup".');
    return withRecoveryKey(recoveryKey, (keys) => {
      if (keys.identity.identity_pk !== identity.identity_pk) throw new LinkError('That is not this node\'s recovery key.');
      try {
        return fn(keys);
      } catch (err) {
        throw err instanceof CertificateError ? new LinkError(err.message) : err;
      }
    });
  }

  /**
   * Chooses the relay. Every node has a certificate from setup, which names
   * a relay already; naming the same relay again changes nothing and needs
   * no key. Another relay means a new certificate (spec 8.7): the owner
   * enters the recovery key, the node keeps both its keys, and takes a new
   * inbox on the new relay.
   */
  enable(relayUrl: string, opts: { recoveryKey?: string } = {}): LinkConfig {
    let relay: string;
    try {
      relay = checkedRelay(relayUrl);
    } catch {
      throw new LinkError('A relay address must be an https URL, for example https://relay.example.');
    }
    const existing = this.config();
    if (!existing) throw new LinkError('Set up a recovery key first: devices trust the identity it creates.');
    if (existing.relay === relay) return existing;
    // Each device would have to follow with a key_update that names its inbox on the new relay (spec 8.7), which this node cannot read yet.
    if (this.owner.listDevices().length > 0) throw new LinkError('Changing the relay while devices are paired is not supported yet. Remove the devices first.');
    return this.withOwnerKey(opts.recoveryKey, 'Changing the relay', (keys) => this.store.tx(() => {
      const config = issueCertificate(this.store, keys, { relay, nowMs: this.node.now(), newNodeKeys: false });
      this.node.audit('user', 'owner.link.enable', [], 'ok', { cert_seq: config.cert.seq });
      return config;
    }));
  }

  /**
   * Sends every paired device the node's new certificate, and starts both
   * streams again under the new node keys (spec 7.3 step 5, 8.5). A device in
   * `unpair` gets the certificate and then `unpaired`, and no snapshot (spec
   * 10.3, "Checking devices"); it is removed like any unpaired device.
   */
  private announceNewKeys(config: LinkConfig, unpair: ReadonlySet<string>): void {
    const announced: Record<string, number> = {};
    for (const p of this.owner.listDevices()) {
      // The certificate first, as it is: it is signed by the identity key, which is all the device trusts.
      this.push(p.device!.inbox, p.id, JSON.stringify(config.cert), p.device!.enc_pk);
      // Streams belong to the node signing key (spec 8.5): under the new key both start again at 1.
      const st = this.freshStream();
      this.db.prepare('DELETE FROM link_sent WHERE device = ?').run(p.id);
      this.db.prepare('DELETE FROM link_buffer WHERE device = ?').run(p.id);
      if (unpair.has(p.id)) {
        this.enqueue(p, st, 'unpaired', {});
        this.store.deletePrincipal(p.id);
        this.node.audit('user', 'owner.device.unpair', [], 'ok', { principal: p.id, at: 'restore' });
      } else {
        this.saveStream(p.id, st);
        announced[p.id] = this.node.now();
      }
    }
    this.store.setSecret('cert_announced', { seq: config.cert.seq, sent: announced });
  }

  /**
   * Until a device's first uplink message under the new node keys arrives, the
   * node sends it the certificate again every 7 days (spec 7.3, step 5). A
   * relay keeps messages for at most 30 days, so a device that was offline
   * for longer still finds a recent copy. Returns how many were sent again.
   */
  resendCertificate(): number {
    return this.store.tx(() => {
      const state = this.store.getSecret<{ seq: number; sent: Record<string, number> }>('cert_announced');
      const config = this.config();
      if (!state || !config || state.seq !== config.cert.seq) return 0;
      const now = this.node.now();
      const sent: Record<string, number> = {};
      let again = 0;
      for (const [id, at] of Object.entries(state.sent)) {
        const p = this.store.getPrincipal(id);
        // Unpaired since, or heard from under the new keys (its stream started again with the certificate): done.
        if (!p?.device || this.stream(id).last_seen_ms !== undefined) continue;
        if (now - at >= LINK_LIMITS.certResendMs) {
          this.push(p.device.inbox, p.id, JSON.stringify(config.cert), p.device.enc_pk);
          sent[id] = now;
          again++;
        } else {
          sent[id] = at;
        }
      }
      if (JSON.stringify(sent) !== JSON.stringify(state.sent)) this.store.setSecret('cert_announced', { seq: state.seq, sent });
      return again;
    });
  }

  /**
   * Node key rotation (spec 7.6): the owner enters the recovery key; the node
   * generates both node keys and a new inbox, issues a certificate with a
   * higher seq, and sends it to every device, followed by a snapshot.
   */
  rotateNodeKeys(recoveryKey: string | undefined): LinkConfig {
    const existing = this.requireConfig();
    return this.withOwnerKey(recoveryKey, 'Replacing this node\'s keys', (keys) => this.store.tx(() => {
      const config = issueCertificate(this.store, keys, { relay: existing.relay, nowMs: this.node.now(), newNodeKeys: true });
      this.announceNewKeys(config, new Set());
      this.node.audit('user', 'owner.link.rotate_keys', [], 'ok', { cert_seq: config.cert.seq });
      return config;
    }));
  }

  /**
   * After a backup was restored (spec 7.3, steps 4 and 5): new node keys, a
   * new inbox, and a certificate whose seq is above `previousSeq`, the
   * highest seq the identity ever signed for a backup in the folder. Every
   * device in the store is sent the certificate; those in `unpair` are then
   * told `unpaired` and removed, the others get a snapshot with the next sync.
   * `keys` are the recovery key's, still open from reading the backups; the
   * caller erases them.
   */
  adoptAfterRestore(keys: RecoveryKeys, opts: { relay: string; previousSeq: number; unpair?: Iterable<string> }): LinkConfig {
    const identity = this.owner.identity();
    if (identity && identity.identity_pk !== keys.identity.identity_pk) throw new LinkError('The backup names another identity.');
    return this.store.tx(() => {
      if (this.config()) throw new LinkError('This node already has a certificate.');
      const config = issueCertificate(this.store, keys, { relay: opts.relay, nowMs: this.node.now(), previousSeq: opts.previousSeq, newNodeKeys: true });
      this.announceNewKeys(config, new Set(opts.unpair ?? []));
      return config;
    });
  }

  /**
   * Puts back the results a backup held for a device (spec 10.3, `answered`),
   * where the node keeps the results it has sent, so that a device that
   * resends a message the old node already answered can get that answer again.
   */
  restoreAnswered(device: string, answered: { ref: string; answered_at: string; results: Record<string, unknown>[] }[]): number {
    return this.store.tx(() => {
      if (!this.store.getPrincipal(device)?.device) return 0;
      const insert = this.db.prepare('INSERT INTO link_results (device, ref, at_ms, sealed) VALUES (?, ?, ?, ?) ON CONFLICT (device, ref) DO NOTHING');
      let kept = 0;
      for (const a of answered) {
        const at = Date.parse(a.answered_at);
        if (Number.isNaN(at)) continue;
        kept += Number(insert.run(device, a.ref, at, this.store.sealValue(`link_results:${device}:${a.ref}`, a.results)).changes);
      }
      return kept;
    });
  }

  /** True while nothing needs the relay: no device, no invitation, nothing waiting to be sent or cleaned up. */
  idle(): boolean {
    return this.owner.listDevices().length === 0 && this.listInvites().length === 0 && this.cleanups().length === 0
      && (this.db.prepare('SELECT COUNT(*) AS n FROM link_outbox').get() as { n: number }).n === 0;
  }

  // ---- the lease: one process talks to the relay at a time -------------------------

  /** Takes or renews the lease for `holder`. False if another live holder has it. */
  acquireLease(holder: string, nowMs: number, ttlMs = 30_000): boolean {
    return this.store.tx(() => {
      const lease = this.store.getSecret<{ holder: string; until_ms: number }>('link_lease');
      // A lease further ahead than its own lifetime was written before the clock moved back: it is not honoured.
      if (lease && lease.holder !== holder && lease.until_ms > nowMs && lease.until_ms <= nowMs + ttlMs) return false;
      this.store.setSecret('link_lease', { holder, until_ms: nowMs + ttlMs });
      return true;
    });
  }

  releaseLease(holder: string): void {
    this.store.tx(() => {
      const lease = this.store.getSecret<{ holder: string; until_ms: number }>('link_lease');
      if (lease?.holder === holder) this.store.setSecret('link_lease', { holder, until_ms: 0 });
    });
  }

  // ---- outbox -------------------------------------------------------------------------

  private push(inbox: string, device: string | null, plaintext: string, recipientEncPk: string): void {
    const envelope = sealEnvelope(plaintext, fromB64u(recipientEncPk));
    this.db.prepare('INSERT INTO link_outbox (inbox, device, created_ms, envelope) VALUES (?, ?, ?, ?)').run(inbox, device, this.node.now(), envelope);
  }

  /**
   * Envelopes waiting to be handed to the relay, oldest first. Order within
   * an inbox must be kept. Inboxes in `skip` are left out, so that one inbox
   * that cannot be delivered to never hides the envelopes of the others.
   */
  outbox(limit = 200, skip: string[] = []): OutboxRow[] {
    const marks = skip.map(() => '?').join(',');
    const where = skip.length > 0 ? `WHERE inbox NOT IN (${marks})` : '';
    return this.db.prepare(`SELECT id, inbox, device, created_ms, envelope FROM link_outbox ${where} ORDER BY id LIMIT ?`).all(...skip, limit) as unknown as OutboxRow[];
  }

  private backlog(device: string): number {
    return (this.db.prepare('SELECT COUNT(*) AS n FROM link_outbox WHERE device = ?').get(device) as { n: number }).n;
  }

  /** The relay took this envelope. */
  delivered(rowId: number): void {
    this.db.prepare('DELETE FROM link_outbox WHERE id = ?').run(rowId);
  }

  // ---- pairing (spec 7.4) -----------------------------------------------------------------

  private readInvite(row: { id: string; sealed: Uint8Array }): Invite {
    return this.store.openValue<Invite>(`link_invites:${row.id}`, row.sealed);
  }

  private writeInvite(invite: Invite): void {
    this.db.prepare('INSERT INTO link_invites (id, exp_ms, sealed) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET sealed = excluded.sealed')
      .run(invite.id, Date.parse(invite.exp), this.store.sealValue(`link_invites:${invite.id}`, invite));
  }

  listInvites(): Invite[] {
    return (this.db.prepare('SELECT id, sealed FROM link_invites ORDER BY rowid').all() as { id: string; sealed: Uint8Array }[]).map((r) => this.readInvite(r));
  }

  getInvite(id: string): Invite | undefined {
    const row = this.db.prepare('SELECT id, sealed FROM link_invites WHERE id = ?').get(id) as { id: string; sealed: Uint8Array } | undefined;
    return row ? this.readInvite(row) : undefined;
  }

  private removeInvite(id: string): void {
    this.db.prepare('DELETE FROM link_invites WHERE id = ?').run(id);
  }

  /**
   * Creates a one-time invitation with its own pairing inbox (spec 7.4, step 1).
   * "qr" carries a random secret in the QR text. "code" derives the secret
   * from a 12-character code, and the invitation is left on the relay sealed
   * under that code. The two are separate invitations, so the QR path never
   * depends on the strength of a typed code.
   */
  createInvite(mode: 'qr' | 'code'): Invite {
    this.requireConfig();
    return this.store.tx(() => {
      if (this.owner.listDevices().length >= LINK_LIMITS.pairedDevices) throw new LinkError('Too many devices are paired. Remove one first.');
      const waiting = this.listInvites().filter((i) => i.state !== 'requested');
      const live = waiting.filter((i) => Date.parse(i.exp) > 0);
      for (const old of live.slice(0, Math.max(0, live.length - (LINK_LIMITS.openInvites - 1)))) this.cancelInvite(old.id);
      const code = mode === 'code' ? newPairingCode() : undefined;
      const inboxKey = sodium.crypto_sign_keypair();
      const invite: Invite = {
        id: newId('inv', this.node.now()),
        mode,
        inbox: newInboxId(),
        inbox_pk: b64u(inboxKey.publicKey),
        inbox_sk: b64u(inboxKey.privateKey),
        secret: b64u(code ? deriveFromCode(code).secret : randomBytes(32)),
        ...(code && { code }),
        exp: timestamp(this.node.now() + INVITE_LIFETIME_MS),
        state: 'new',
      };
      this.writeInvite(invite);
      return invite;
    });
  }

  /** The invitation object a device receives (spec 7.4). */
  invitation(invite: Invite): PairInvite {
    const config = this.requireConfig();
    return { type: 'pair_invite', v: WIRE_VERSION, relay: config.relay, inbox: invite.inbox, node_enc_pk: config.cert.node_enc_pk, fp: config.cert.user_id.slice(4), secret: invite.secret, exp: invite.exp };
  }

  /** What the owner is shown: the QR text, or the code in groups of four. */
  presentation(invite: Invite): { qr?: string; code?: string } {
    return invite.mode === 'qr' ? { qr: encodeInvitation(this.invitation(invite)) } : { code: formatPairingCode(invite.code!) };
  }

  /** For mode "code": where the sealed invitation goes on the relay, and its bytes (spec 8.2). */
  drop(invite: Invite): { lookup_id: string; body: Uint8Array } {
    if (invite.mode !== 'code' || !invite.code) throw new LinkError('This invitation has no pairing code.');
    const derived: CodeDerived = deriveFromCode(invite.code);
    return { lookup_id: derived.lookup_id, body: sealDrop(this.invitation(invite), derived) };
  }

  /** The key pair that owns an invitation's pairing inbox on the relay. */
  inviteKey(invite: Invite): KeyPair {
    return { publicKey: fromB64u(invite.inbox_pk), privateKey: fromB64u(invite.inbox_sk) };
  }

  /** The pairing inbox, and the drop if any, are on the relay: devices can answer now. */
  markPublished(id: string): void {
    this.store.tx(() => {
      const invite = this.getInvite(id);
      if (invite?.state === 'new') this.writeInvite({ ...invite, state: 'open' });
    });
  }

  /**
   * Withdraws an invitation nobody has answered. It is marked as run out, so
   * the next pass of the worker deletes its pairing inbox on the relay. A
   * request that is already waiting for the owner is left alone: it has to be
   * approved or declined, so that the device is told.
   */
  cancelInvite(id: string): void {
    this.store.tx(() => {
      const invite = this.getInvite(id);
      if (!invite || invite.state === 'requested') return;
      this.writeInvite({ ...invite, state: 'open', exp: timestamp(0) });
      this.db.prepare('UPDATE link_invites SET exp_ms = 0 WHERE id = ?').run(id);
    });
  }

  /**
   * Handles one envelope from an invitation's pairing inbox (spec 7.4, steps
   * 3 and 4). The first request that carries a valid MAC under the invitation
   * secret and a valid signature wins; everything else is ignored. Returns
   * whether a request was accepted for the owner to look at. `receivedAt` is
   * the relay's arrival time for the envelope: a request MUST reach the pairing
   * inbox before the invitation runs out (spec 7.4).
   */
  receivePairRequest(inviteId: string, envelope: Uint8Array, receivedAt: string): boolean {
    const config = this.requireConfig();
    const enc = this.encryptionKey();
    let request: unknown;
    try {
      request = JSON.parse(openEnvelope(envelope, enc.publicKey, enc.privateKey));
    } catch {
      return false;
    }
    return this.store.tx(() => {
      const invite = this.getInvite(inviteId);
      const now = this.node.now();
      if (!invite || invite.state !== 'open' || now > Date.parse(invite.exp) + LINK_LIMITS.inviteGraceMs) return false;
      const arrived = Date.parse(receivedAt);
      if (!Number.isFinite(arrived) || arrived >= Date.parse(invite.exp)) return false;
      if (!verifyPairRequest(request, fromB64u(invite.secret))) return false;
      // A device's inbox is its own. One that names ours, or one already in use, is not a device we want.
      if (request.inbox === config.inbox || request.inbox === invite.inbox) return false;
      for (const p of this.owner.listDevices()) {
        if (p.device!.sign_pk === request.sign_pk || p.device!.enc_pk === request.enc_pk || p.device!.inbox === request.inbox) return false;
      }
      this.writeInvite({ ...invite, state: 'requested', request, requested_at: timestamp(now) });
      // The invitation is good for one request (spec 7.4): its pairing inbox is deleted, and that is retried if it fails.
      this.cleanUpLater(invite);
      this.node.audit('anonymous', 'inbox.pair_request', [], 'received', { invite: invite.id, kind: request.kind, device_category: request.device_category });
      return true;
    });
  }

  /**
   * The owner approves a pairing request, with the grants they chose (spec
   * 7.4, steps 4 and 5). Creates the principal and its grants and queues the
   * confirmation; the first snapshot follows on the next sync.
   */
  approve(inviteId: string, opts: { name?: string; grants: GrantInput[] }): Principal {
    const config = this.requireConfig();
    return this.store.tx(() => {
      const invite = this.getInvite(inviteId);
      if (!invite || invite.state !== 'requested' || !invite.request) throw new LinkError('There is no pairing request to approve.');
      const request = invite.request;
      const inputs = opts.grants.map((g) => this.owner.checkGrantInput(g));
      // At pairing the owner gives all, some or none of what was asked (spec 6.4). More can be granted later, on the Devices page.
      if (!accessWithin(inputs, request.requested)) throw new LinkError('A device can be given only what it asked for when it is paired. More can be added afterwards.');
      const now = this.node.now();
      const principal: Principal = {
        id: newId(request.kind === 'cloud' ? 'cld' : 'dev', now),
        kind: request.kind,
        name: cleanLabel(opts.name ?? request.name),
        created_at: timestamp(now),
        always_ask: false,
        has_key: false,
        device: { category: request.device_category, maker: cleanLabel(request.maker), model: cleanLabel(request.model), sign_pk: request.sign_pk, enc_pk: request.enc_pk, inbox: request.inbox },
      };
      this.store.putPrincipal(principal, null);
      const grants = inputs.map((g) => this.owner.writeGrant(principal.id, g));
      this.saveStream(principal.id, this.freshStream());
      const confirm = buildPairConfirm({ device_id: principal.id, request: requestHash(request), node_cert: config.cert, grants: grantedAccess(grants), issued_at: timestamp(now) }, this.signingKey().privateKey);
      this.push(request.inbox, principal.id, JSON.stringify(confirm), request.enc_pk);
      this.removeInvite(invite.id);
      this.node.audit('user', 'owner.device.pair', [], 'ok', { principal: principal.id, kind: principal.kind, grants: grants.length });
      return principal;
    });
  }

  /** The owner declines a request (spec 7.4): the device is told, and nothing is kept. */
  decline(inviteId: string): void {
    this.store.tx(() => {
      const invite = this.getInvite(inviteId);
      if (!invite) return;
      if (invite.state === 'requested' && invite.request) {
        try {
          const declined = buildPairDecline({ request: requestHash(invite.request), issued_at: timestamp(this.node.now()) }, fromB64u(invite.secret));
          this.push(invite.request.inbox, null, JSON.stringify(declined), invite.request.enc_pk);
        } catch {
          // Whatever stops the device from being told must not keep the request around.
        }
        this.node.audit('user', 'owner.device.decline', [], 'ok', { invite: invite.id });
      }
      this.removeInvite(invite.id);
    });
  }

  /**
   * Removes invitations nobody answered in time, and declines requests the
   * owner left unanswered for a day. The pairing inboxes of removed
   * invitations are put on the list of inboxes to delete on the relay.
   */
  expireInvites(): void {
    const now = this.node.now();
    for (const invite of this.listInvites()) {
      if (invite.state === 'requested') {
        if (now > Date.parse(invite.requested_at ?? invite.exp) + LINK_LIMITS.requestAnswerMs) this.decline(invite.id);
      } else if (now > Date.parse(invite.exp) + LINK_LIMITS.inviteGraceMs) {
        this.store.tx(() => {
          this.cleanUpLater(invite);
          this.removeInvite(invite.id);
        });
      }
    }
  }

  // ---- pairing inboxes still to be deleted on the relay -------------------------------------------------

  private cleanups(): { inbox: string; pk: string; sk: string; until_ms: number }[] {
    return this.store.getSecret<{ inbox: string; pk: string; sk: string; until_ms: number }[]>('link_cleanup') ?? [];
  }

  /** Remembers that an invitation's pairing inbox has to be deleted, so a failed attempt is tried again. */
  private cleanUpLater(invite: Invite): void {
    const list = this.cleanups().filter((c) => c.inbox !== invite.inbox);
    list.push({ inbox: invite.inbox, pk: invite.inbox_pk, sk: invite.inbox_sk, until_ms: this.node.now() + LINK_LIMITS.cleanupRetryMs });
    this.store.setSecret('link_cleanup', list.slice(-50));
  }

  /** Pairing inboxes the worker should delete on the relay now. */
  pendingCleanups(): { inbox: string; key: KeyPair }[] {
    const now = this.node.now();
    const list = this.cleanups();
    const live = list.filter((c) => c.until_ms > now);
    if (live.length !== list.length) this.store.setSecret('link_cleanup', live);
    return live.map((c) => ({ inbox: c.inbox, key: { publicKey: fromB64u(c.pk), privateKey: fromB64u(c.sk) } }));
  }

  /** The relay deleted this pairing inbox, or never had it. */
  cleanedUp(inbox: string): void {
    this.store.tx(() => this.store.setSecret('link_cleanup', this.cleanups().filter((c) => c.inbox !== inbox)));
  }

  // ---- devices -------------------------------------------------------------------------------

  private requireDevice(id: string): Principal {
    const p = this.store.getPrincipal(id);
    if (!p || !p.device) throw new LinkError(`No device "${id}".`);
    return p;
  }

  devices(): DeviceStatus[] {
    return this.owner.listDevices().map((p) => {
      const st = this.stream(p.id);
      return {
        principal: p,
        grants: this.store.listGrants(p.id),
        generic_name: genericName(p.kind as 'device' | 'cloud', p.device!.category),
        last_seen_at: st.last_seen_ms !== undefined ? timestamp(st.last_seen_ms) : null,
        waiting_to_send: this.backlog(p.id),
        deletions_pending: this.deletionRows('device = ?', [p.id]).filter((r) => !r.confirmed).length,
      };
    });
  }

  renameDevice(id: string, name: string): Principal {
    const p = this.requireDevice(id);
    const renamed = { ...p, name: cleanLabel(name) };
    this.store.putPrincipal(renamed);
    return renamed;
  }

  /**
   * Unpairs a device (spec 7.6): it is told to delete everything it cached,
   * then its keys, grants and stream are deleted and nothing more is sent to it.
   */
  unpair(id: string): void {
    this.store.tx(() => {
      const p = this.requireDevice(id);
      const st = this.stream(id);
      // Queued behind whatever is still waiting for this device, so it arrives in order.
      this.enqueue(p, st, 'unpaired', {});
      this.store.deletePrincipal(id);
      this.node.audit('user', 'owner.device.unpair', [], 'ok', { principal: id });
    });
  }

  // ---- deletions a device was told about, and whether it confirmed them (spec 8.5) ----------------------

  private deletionTag(device: string, memoryId: string, seq: number, acked: number): Uint8Array {
    return this.store.mac(`link_tombstones:${device}:${memoryId}:${seq}:${acked}`);
  }

  /** Records that a device was told, in the message with this seq, to delete a memory it had been sent. */
  private recordDeletion(device: string, memoryId: string, seq: number): void {
    this.db.prepare('INSERT INTO link_tombstones (device, memory_id, seq, acked, at_ms, tag) VALUES (?, ?, ?, 0, ?, ?) ON CONFLICT (device, memory_id) DO UPDATE SET seq = excluded.seq, acked = 0, at_ms = excluded.at_ms, tag = excluded.tag')
      .run(device, memoryId, seq, this.node.now(), this.deletionTag(device, memoryId, seq, 0));
  }

  /** The rows that match, each with whether it is a confirmed deletion. A row edited outside the node counts as unconfirmed. */
  private deletionRows(where: string, params: (string | number)[]): { device: string; memory_id: string; seq: number; confirmed: boolean }[] {
    const rows = this.db.prepare(`SELECT device, memory_id, seq, acked, tag FROM link_tombstones WHERE ${where}`).all(...params) as { device: string; memory_id: string; seq: number; acked: number; tag: Uint8Array }[];
    return rows.map((r) => ({
      device: r.device,
      memory_id: r.memory_id,
      seq: r.seq,
      confirmed: r.acked === 1 && Buffer.compare(Buffer.from(r.tag), Buffer.from(this.deletionTag(r.device, r.memory_id, r.seq, 1))) === 0,
    }));
  }

  /** The device acknowledged everything up to this seq: the deletions it was told about by then are confirmed. */
  private confirmDeletions(device: string, upTo: number): void {
    const update = this.db.prepare('UPDATE link_tombstones SET acked = 1, tag = ? WHERE device = ? AND memory_id = ?');
    for (const r of this.deletionRows('device = ? AND acked = 0 AND seq <= ?', [device, upTo])) update.run(this.deletionTag(device, r.memory_id, r.seq, 1), device, r.memory_id);
  }

  /**
   * For memories that were forgotten or withdrawn: how many devices were told
   * to delete them, and how many confirmed (spec 8.5). A device that still
   * holds a copy and has not been sent the message yet counts as told, not confirmed.
   */
  deletionProgress(memoryIds: string[]): { told: number; confirmed: number } {
    if (memoryIds.length === 0) return { told: 0, confirmed: 0 };
    const marks = memoryIds.map(() => '?').join(',');
    const rows = this.deletionRows(`memory_id IN (${marks})`, memoryIds);
    const holding = (this.db.prepare(`SELECT DISTINCT device FROM link_sent WHERE memory_id IN (${marks})`).all(...memoryIds) as { device: string }[]).map((r) => r.device);
    const told = new Set([...rows.map((r) => r.device), ...holding]);
    const unconfirmed = new Set([...rows.filter((r) => !r.confirmed).map((r) => r.device), ...holding]);
    return { told: told.size, confirmed: told.size - unconfirmed.size };
  }

  // ---- streams (spec 8.5) -------------------------------------------------------------------------

  private freshStream(): StreamState {
    return { down_seq: 0, down_acked: 0, up_last: 0, needs_snapshot: true, sent_count: 0, resends: 0, grants_sent: '', read_filters: [] };
  }

  private stream(device: string): StreamState {
    const row = this.db.prepare('SELECT sealed FROM link_streams WHERE device = ?').get(device) as { sealed: Uint8Array } | undefined;
    return row ? this.store.openValue<StreamState>(`link_streams:${device}`, row.sealed) : this.freshStream();
  }

  private saveStream(device: string, st: StreamState): void {
    this.db.prepare('INSERT INTO link_streams (device, sealed) VALUES (?, ?) ON CONFLICT (device) DO UPDATE SET sealed = excluded.sealed')
      .run(device, this.store.sealValue(`link_streams:${device}`, st));
  }

  /** The positions of every stream, for backups (spec 10.3). */
  streamPositions(): { principal: string; uplink_last: number; downlink_last: number; downlink_acked: number }[] {
    return this.owner.listDevices().map((p) => {
      const st = this.stream(p.id);
      return { principal: p.id, uplink_last: st.up_last, downlink_last: st.down_seq, downlink_acked: st.down_acked };
    });
  }

  /** Signs, seals and queues one downlink message, and returns its seq. The caller saves the stream. */
  private enqueue(p: Principal, st: StreamState, type: DownlinkType, body: Record<string, unknown>): number {
    st.down_seq += 1;
    const message = buildMessage({ type, from: 'node', to: p.id, seq: st.down_seq, body }, this.signingKey().privateKey, this.node.now());
    this.push(p.device!.inbox, p.id, JSON.stringify(message), p.device!.enc_pk);
    return st.down_seq;
  }

  // ---- downlink: what each device should hold, against what it was sent (spec 8.6) -----------------

  /**
   * Brings every device up to date. For each device this compares what it may
   * read now with what it was last sent, and queues the difference: a snapshot
   * when one is due, otherwise a grant update, new or changed memories, and
   * deletions. It is a comparison of states, not a replay of events, so a
   * missed or repeated run cannot leave a device with something it should not have.
   * Returns the number of messages queued.
   */
  sync(): number {
    if (!this.config()) return 0;
    const now = this.node.now();
    const accepted = this.store.listByStatus('accepted').map((r) => r.memory).filter((m) => !isExpired(m, now));
    let queued = 0;
    this.syncFailures = 0;
    for (const p of this.owner.listDevices()) {
      // One transaction per device: either everything queued for it is recorded as sent, or nothing is.
      // A device whose state cannot be brought up to date must not hold back the others.
      try {
        queued += this.store.tx(() => this.syncDevice(this.requireDevice(p.id), accepted));
      } catch (err) {
        if (!(err instanceof LinkError)) throw err;
        this.syncFailures++;
      }
    }
    return queued;
  }

  /** How many devices the last sync() could not bring up to date. */
  syncFailures = 0;

  private syncDevice(p: Principal, accepted: Memory[]): number {
    const st = this.stream(p.id);
    const unchanged = JSON.stringify(st);
    const before = st.down_seq;
    const now = this.node.now();
    const sentCount = (): number => (this.db.prepare('SELECT COUNT(*) AS n FROM link_sent WHERE device = ?').get(p.id) as { n: number }).n;
    const finish = (): number => {
      st.sent_count = sentCount();
      // The wait for an acknowledgement starts when something is sent, not when the next pass happens to look.
      if (st.down_seq > st.down_acked) st.unacked_since_ms ??= now;
      if (JSON.stringify(st) !== unchanged) this.saveStream(p.id, st);
      return st.down_seq - before;
    };
    const backlog = this.backlog(p.id);

    // A device that has not acknowledged what it was sent may never have received it: the relay can lose
    // or withhold a message, and when nothing follows it the device sees no gap. After a while the whole
    // state is sent again. Not while envelopes are still waiting here: then the relay has not even had them.
    if (st.down_acked < st.down_seq) {
      st.unacked_since_ms ??= now;
      const wait = LINK_LIMITS.resendAfterMs[Math.min(st.resends ?? 0, LINK_LIMITS.resendAfterMs.length - 1)];
      if (backlog === 0 && now - st.unacked_since_ms >= wait) {
        st.needs_snapshot = true;
        st.resends = (st.resends ?? 0) + 1;
        st.unacked_since_ms = now;
      }
    } else {
      st.unacked_since_ms = undefined;
      st.resends = 0;
    }
    // The record of what was sent is kept in plain rows. If their number is not what the sealed stream
    // state says, the file was edited outside the node; a snapshot puts the device right whatever was changed.
    if (st.sent_count !== sentCount()) {
      if (st.sent_count !== undefined) this.node.audit('node', 'link.sent_mismatch', [], 'snapshot', { principal: p.id });
      st.needs_snapshot = true;
    }
    // Too much is already waiting for this device (its inbox is gone or full). Nothing more is queued;
    // when the backlog has gone, it gets the whole state at once.
    if (backlog >= LINK_LIMITS.queuedPerDevice) {
      st.needs_snapshot = true;
      return finish();
    }

    const access: Access = this.node.accessFor(p);
    const granted = grantedAccess(access.grants);
    const grantsKey = canonicalize(granted);
    const filters = readFilters(access.grants);

    // What the device should hold now: memories it may read through a read grant, in the agent view.
    const should = new Map<string, { view: ReturnType<PaiNode['view']>; stamp: string }>();
    for (const m of accepted) {
      if (!access.mayReadByGrant(m)) continue;
      const view = this.node.view(m);
      let stamp: string;
      try {
        const canonical = canonicalize(view);
        // The write checks keep a memory far below this. A record that came in another way, for
        // example from another implementation's backup, is not sent if it could not fit an envelope.
        if (Buffer.byteLength(canonical) > LINK_LIMITS.memoryBytes) continue;
        // Keyed, and bound to the device and the memory: the column says nothing about the content to
        // someone who can read the file, and a row cannot be copied from elsewhere.
        stamp = b64u(this.store.mac(`link_sent:${p.id}:${m.id}:${canonical}`).subarray(0, 16));
      } catch {
        // A memory that cannot be put in canonical form cannot be signed, so it cannot be sent. The
        // write checks refuse such text; this guards records written before they did.
        continue;
      }
      should.set(m.id, { view, stamp });
    }
    const sent = new Map((this.db.prepare('SELECT memory_id, stamp FROM link_sent WHERE device = ?').all(p.id) as { memory_id: string; stamp: string }[]).map((r) => [r.memory_id, r.stamp]));
    const setSent = this.db.prepare('INSERT INTO link_sent (device, memory_id, stamp) VALUES (?, ?, ?) ON CONFLICT (device, memory_id) DO UPDATE SET stamp = excluded.stamp');
    const unsetSent = this.db.prepare('DELETE FROM link_sent WHERE device = ? AND memory_id = ?');
    const noLongerDeleted = this.db.prepare('DELETE FROM link_tombstones WHERE device = ? AND memory_id = ?');
    const markSent = (id: string, stamp: string): void => {
      setSent.run(p.id, id, stamp);
      // It holds this memory again, rightly: an earlier instruction to delete it is no longer outstanding.
      noLongerDeleted.run(p.id, id);
    };

    if (st.needs_snapshot) {
      const grantsBytes = Buffer.byteLength(JSON.stringify(granted));
      const parts = chunksThatFit([...should.values()].map((s) => s.view), grantsBytes);
      if (parts.length === 0) parts.push([]);
      let last = 0;
      parts.forEach((memories, i) => {
        last = this.enqueue(p, st, 'snapshot', { part: i + 1, parts: parts.length, grants: granted, memories });
      });
      // A snapshot replaces the cache (spec 10.3). Whatever the device held and should no longer hold,
      // and every deletion it had not confirmed, is done once it acknowledges the snapshot.
      for (const id of sent.keys()) if (!should.has(id)) this.recordDeletion(p.id, id, last);
      for (const r of this.deletionRows('device = ? AND acked = 0', [p.id])) this.recordDeletion(p.id, r.memory_id, last);
      this.db.prepare('DELETE FROM link_sent WHERE device = ?').run(p.id);
      for (const [id, s] of should) markSent(id, s.stamp);
      st.needs_snapshot = false;
      st.grants_sent = grantsKey;
      st.read_filters = filters;
      return finish();
    }

    if (grantsKey !== st.grants_sent) {
      // The filters the device may no longer read under. It deletes what it cached in them (spec 2.4, rule 4).
      const purge = st.read_filters.filter((f) => !filters.includes(f));
      const seq = this.enqueue(p, st, 'grant_update', { grants: granted, purge });
      if (purge.length > 0) {
        // Mirror the deletion here, as one the device still has to confirm. Anything still readable
        // under another grant is then sent again below.
        for (const id of [...sent.keys()]) {
          const stored = this.store.getStored(id);
          const category = stored?.kind === 'memory' ? stored.memory.category : stored?.tombstone.category;
          if (category !== undefined && purge.some((f) => filterMatches(f, category))) {
            unsetSent.run(p.id, id);
            sent.delete(id);
            this.recordDeletion(p.id, id, seq);
          }
        }
      }
      st.grants_sent = grantsKey;
      st.read_filters = filters;
    }

    const changed = [...should].filter(([id, s]) => sent.get(id) !== s.stamp);
    for (const group of chunksThatFit(changed.map(([, s]) => s.view), 0)) this.enqueue(p, st, 'upsert', { memories: group });
    for (const [id, s] of changed) markSent(id, s.stamp);

    // Everything the device was sent and should no longer hold: forgotten, expired, replaced by a newer version, or out of reach.
    const gone = [...sent.keys()].filter((id) => !should.has(id));
    for (let i = 0; i < gone.length; i += LINK_LIMITS.tombstoneIdsPerMessage) {
      const ids = gone.slice(i, i + LINK_LIMITS.tombstoneIdsPerMessage);
      const seq = this.enqueue(p, st, 'tombstone', { ids });
      for (const id of ids) {
        unsetSent.run(p.id, id);
        this.recordDeletion(p.id, id, seq);
      }
    }
    return finish();
  }

  // ---- uplink: what arrives in the node inbox (spec 8.4, 8.5) -------------------------------------------

  /**
   * Handles one envelope from the node inbox. Returns what became of it, for
   * the audit log and for tests. Whatever the outcome, the envelope has been
   * dealt with and can be acknowledged to the relay: a message that is dropped
   * here would be dropped again.
   */
  receive(envelope: Uint8Array): string {
    const enc = this.encryptionKey();
    let value: unknown;
    try {
      value = JSON.parse(openEnvelope(envelope, enc.publicKey, enc.privateKey));
    } catch (err) {
      return err instanceof EnvelopeError ? 'undecryptable' : 'malformed';
    }
    if (!matches('inbox', value)) return 'malformed';
    const message = value as StreamMessage;
    // Pairing objects belong in a pairing inbox, key updates are not supported yet, and the node never receives downlink types.
    if (typeof message.from !== 'string' || !UPLINK_TYPES.includes(message.type)) return 'unexpected_type';
    if (message.v !== WIRE_VERSION) return 'unsupported_version';
    return this.store.tx(() => {
      const p = this.store.getPrincipal(message.from);
      if (!p || !p.device) return 'unknown_sender';
      if (!verifyMessage(message, fromB64u(p.device.sign_pk))) return 'bad_signature';
      const now = this.node.now();
      // A device that sends more than this hurts only itself: the extra messages are dropped, and it
      // sends proposals and forget requests again when no answer comes (spec 8.5).
      if (this.store.hitRate(`link:${p.id}`, now, MINUTE, LINK_LIMITS.uplinkPerMinute) > 0) return 'over_budget';
      const st = this.stream(p.id);
      st.last_seen_ms = now;
      let outcome: string;
      const place = placeInStream(message.seq, st.up_last);
      if (place === 'duplicate') {
        this.resendResult(p, st, message, now);
        outcome = 'duplicate';
      } else if (place === 'ahead') {
        outcome = this.buffer(p, st, message, now) ? 'buffered' : 'dropped_ahead';
      } else {
        this.process(p, st, message, now);
        st.up_last = message.seq;
        this.drain(p, st, now);
        outcome = 'processed';
      }
      this.saveStream(p.id, st);
      return outcome;
    });
  }

  private buffer(p: Principal, st: StreamState, message: StreamMessage, now: number): boolean {
    const held = (this.db.prepare('SELECT COUNT(*) AS n FROM link_buffer WHERE device = ?').get(p.id) as { n: number }).n;
    if (held >= LINK_LIMITS.bufferedMessages) return false;
    this.db.prepare('INSERT INTO link_buffer (device, seq, received_ms, sealed) VALUES (?, ?, ?, ?) ON CONFLICT (device, seq) DO NOTHING')
      .run(p.id, message.seq, now, this.store.sealValue(`link_buffer:${p.id}:${message.seq}`, message));
    st.up_gap_since_ms ??= now;
    return true;
  }

  /** Processes buffered messages that now follow in order (spec 8.5). */
  private drain(p: Principal, st: StreamState, now: number): void {
    this.db.prepare('DELETE FROM link_buffer WHERE device = ? AND seq <= ?').run(p.id, st.up_last);
    for (;;) {
      const row = this.db.prepare('SELECT sealed FROM link_buffer WHERE device = ? AND seq = ?').get(p.id, st.up_last + 1) as { sealed: Uint8Array } | undefined;
      if (!row) break;
      const message = this.store.openValue<StreamMessage>(`link_buffer:${p.id}:${st.up_last + 1}`, row.sealed);
      this.process(p, st, message, now);
      st.up_last = message.seq;
      this.db.prepare('DELETE FROM link_buffer WHERE device = ? AND seq = ?').run(p.id, message.seq);
    }
    const left = (this.db.prepare('SELECT COUNT(*) AS n FROM link_buffer WHERE device = ?').get(p.id) as { n: number }).n;
    st.up_gap_since_ms = left > 0 ? (st.up_gap_since_ms ?? now) : undefined;
  }

  /** "If the node sees an uplink gap lasting more than 24 hours, it skips past the gap" (spec 8.5). */
  skipStaleGaps(): number {
    return this.store.tx(() => {
      const now = this.node.now();
      let skipped = 0;
      for (const p of this.owner.listDevices()) {
        const st = this.stream(p.id);
        if (st.up_gap_since_ms === undefined || now - st.up_gap_since_ms <= LINK_LIMITS.uplinkGapMs) continue;
        const first = this.db.prepare('SELECT MIN(seq) AS seq FROM link_buffer WHERE device = ?').get(p.id) as { seq: number | null };
        if (first.seq === null) {
          st.up_gap_since_ms = undefined;
        } else {
          st.up_last = first.seq - 1;
          this.drain(p, st, now);
          skipped++;
        }
        this.saveStream(p.id, st);
      }
      return skipped;
    });
  }

  private callAs(p: Principal, tool: 'memory_propose' | 'memory_forget', args: unknown): Record<string, unknown> {
    try {
      const result = this.node.callTool(p, tool, args);
      // Devices have no way to be asked (spec 8.4); the node is never told it may ask, so this cannot happen.
      if (result instanceof AskOwner) throw new Error('A device call asked the owner');
      return result;
    } catch (err) {
      if (err instanceof ToolError) return { error: err.body };
      throw err;
    }
  }

  private process(p: Principal, st: StreamState, message: StreamMessage, now: number): void {
    const body = message.body as Record<string, any>;
    switch (message.type) {
      case 'propose': {
        // Each proposal goes through the same pipeline as memory_propose, with the device as its source (spec 2.3).
        // Beyond the node's own rate, proposals are refused here, without a log entry for each one.
        const results = (body.proposals as unknown[]).map((proposal) => (
          this.store.hitRate(`link-proposals:${p.id}`, now, MINUTE, LINK_LIMITS.proposalsPerMinute) > 0
            ? { error: { code: 'rate_limited', message: 'Too many proposals. Try again later.', retry_after: 60 } }
            : this.callAs(p, 'memory_propose', proposal)
        ));
        this.answer(p, st, message.id, results, now);
        // The proposals themselves are in the log as tool calls; this entry records the message (spec 6.7).
        this.node.audit(p.id, 'inbox.propose', [], 'ok', { proposals: results.length });
        break;
      }
      case 'forget':
        this.answer(p, st, message.id, [this.callAs(p, 'memory_forget', body)], now);
        this.node.audit(p.id, 'inbox.forget', [], 'ok');
        break;
      case 'ack': {
        // A device cannot acknowledge what was never sent to it.
        const upTo = Math.min(body.up_to as number, st.down_seq);
        if (upTo > st.down_acked) {
          st.down_acked = upTo;
          this.confirmDeletions(p.id, upTo);
        }
        this.node.audit(p.id, 'inbox.ack', [], 'ok', { up_to: upTo });
        break;
      }
      case 'resync': {
        const allowed = st.last_resync_ms === undefined || now - st.last_resync_ms >= LINK_LIMITS.resyncEveryMs;
        if (allowed) {
          st.needs_snapshot = true;
          st.last_resync_ms = now;
        }
        this.node.audit(p.id, 'inbox.resync', [], allowed ? 'ok' : 'too_soon');
        break;
      }
      default:
        break;
    }
  }

  /** Queues the `result` for a propose or forget message, and keeps it in case the device asks again. */
  private answer(p: Principal, st: StreamState, ref: string, results: Record<string, unknown>[], now: number): void {
    this.db.prepare('INSERT INTO link_results (device, ref, at_ms, sealed) VALUES (?, ?, ?, ?) ON CONFLICT (device, ref) DO UPDATE SET at_ms = excluded.at_ms, sealed = excluded.sealed')
      .run(p.id, ref, now, this.store.sealValue(`link_results:${p.id}:${ref}`, results));
    // With too much already waiting for this device, the answer is only kept. It gets it when it asks again.
    if (this.backlog(p.id) < LINK_LIMITS.queuedPerDevice) this.enqueue(p, st, 'result', { ref, results });
  }

  /**
   * A device that got no result sends its message again with the same id and
   * seq (spec 8.5). It gets the same answer. If the node never processed that
   * message, because it skipped past a gap or had to drop it, the answer says
   * so, and the device can send the request as a new message instead of
   * repeating this one for ever.
   */
  private resendResult(p: Principal, st: StreamState, message: StreamMessage, now: number): void {
    if (message.type !== 'propose' && message.type !== 'forget') return;
    const row = this.db.prepare('SELECT at_ms, sealed FROM link_results WHERE device = ? AND ref = ?').get(p.id, message.id) as { at_ms: number; sealed: Uint8Array } | undefined;
    if (!row) {
      const count = message.type === 'propose' ? ((message.body as { proposals: unknown[] }).proposals).length : 1;
      const notProcessed = { error: { code: 'internal', message: 'This message was not processed. Send the request again as a new message.' } };
      this.answer(p, st, message.id, Array.from({ length: count }, () => notProcessed), now);
      return;
    }
    if (now - row.at_ms < LINK_LIMITS.resendResultEveryMs) return;
    const results = this.store.openValue<Record<string, unknown>[]>(`link_results:${p.id}:${message.id}`, row.sealed);
    this.db.prepare('UPDATE link_results SET at_ms = ? WHERE device = ? AND ref = ?').run(now, p.id, message.id);
    if (this.backlog(p.id) < LINK_LIMITS.queuedPerDevice) this.enqueue(p, st, 'result', { ref: message.id, results });
  }

  // ---- housekeeping -----------------------------------------------------------------------------------------

  /** Drops what is too old to matter: stored results, and envelopes the relay never took. */
  prune(): void {
    this.store.tx(() => {
      const now = this.node.now();
      this.db.prepare('DELETE FROM link_results WHERE at_ms < ?').run(now - LINK_LIMITS.resultRetentionMs);
      this.db.prepare('DELETE FROM link_tombstones WHERE acked = 1 AND at_ms < ?').run(now - 90 * DAY);
      const stale = this.db.prepare('SELECT DISTINCT device FROM link_outbox WHERE created_ms < ? AND device IS NOT NULL').all(now - LINK_LIMITS.outboxRetentionMs) as { device: string }[];
      this.db.prepare('DELETE FROM link_outbox WHERE created_ms < ?').run(now - LINK_LIMITS.outboxRetentionMs);
      // A device that lost messages this way gets the whole state again.
      for (const { device } of stale) {
        if (!this.store.getPrincipal(device)) continue;
        const st = this.stream(device);
        st.needs_snapshot = true;
        this.saveStream(device, st);
      }
    });
  }

  /** Whether a pairing inbox id is one of ours and still open. For the worker. */
  static isInboxId(text: string): boolean {
    return INBOX_ID_RE.test(text);
  }
}
