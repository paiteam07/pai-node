// Encrypted backups (spec 7.2, 10.3).
//
// A backup file is one line of JSON (the header) followed by a libsodium
// secretstream (XChaCha20-Poly1305) under the backup key of the node
// certificate the backup was written under. The header names that certificate
// by its `seq`, and carries the identity key's signature over it (`seq_sig`),
// so that a reader can tell, before decrypting anything, that the identity
// really issued that `seq`:
//
//   <header JSON>\n
//   <24-byte secretstream header>
//   repeated: <4-byte big-endian length> <ciphertext chunk>     (the last chunk carries TAG_FINAL)
//
// The plaintext is the UTF-8 JSON of the archive (schemas/backup-archive.schema.json),
// cut into 64 KiB pieces. Every chunk is authenticated together with the header
// line (without its newline) as additional data, so the header cannot be altered
// or swapped. What only this implementation needs goes in the archive's
// `ext["pai-node"]`; another node ignores it.
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { LinkConfig } from './certificate.ts';
import { sodium, utf8 } from './crypto.ts';
import { type Identity, verifySeqSig } from './identity.ts';
import type { AuditEntry, DeviceInfo, ForgetRequest, Grant, Memory, MemoryInternal, Principal, Tombstone } from './model.ts';
import { PROTOCOL_VERSION } from './protocol.ts';
import { RESULT_KEEP_MS, type Store } from './store.ts';
import { validateWith } from './validate.ts';

export const BACKUP_SUFFIX = '.paibak';
const CHUNK_BYTES = 64 * 1024;
const MAX_CHUNK_CIPHERTEXT = CHUNK_BYTES + sodium.crypto_secretstream_xchacha20poly1305_ABYTES;
const STREAM_HEADER_BYTES = sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;

/** Settings that describe this machine, not the user's node. They are not carried into a backup. */
const LOCAL_SETTINGS = new Set(['backup_dir', 'last_backup_ms', 'last_sweep_ms']);
const HEADER_MAX_BYTES = 4096;
const DAY = 24 * 60 * 60 * 1000;

export class BackupError extends Error {}

/**
 * A backup from before the header carried `seq` and `seq_sig`. That format
 * was changed before any release (protocol commit 4a2acec), and it cannot be
 * told which certificate such a file belongs to, so it is never restored.
 */
export class OldBackupFormatError extends BackupError {
  constructor() {
    super('This backup was written in an older format, whose header does not say which node certificate it belongs to (no "seq"). That format was replaced before the first release, and this node does not restore it.');
  }
}

export interface BackupHeader {
  format: 'pai-backup';
  v: string;
  /** The identity fingerprint, so a node can check the recovery key before it decrypts anything. */
  fp: string;
  /** The `seq` of the node certificate the backup was written under. It names the backup key (spec 7.2). */
  seq: number;
  /** The identity key's signature over that `seq` (spec 10.3). */
  seq_sig: string;
  created_at: string;
}

/** The key of this implementation's own data in the archive's `ext`. */
export const EXT_KEY = 'pai-node';

/** A principal as a backup stores it. Devices and maker clouds also carry their keys and inbox. */
export interface ArchivePrincipal {
  id: string;
  kind: 'agent' | 'device' | 'cloud';
  name: string;
  created_at: string;
  always_ask?: boolean;
  confirm_in_conversation?: boolean;
  /** Devices and maker clouds only. */
  device_category?: string;
  maker?: string;
  model?: string;
  sign_pk?: string;
  enc_pk?: string;
  inbox?: string;
  /** Every `key_update` the node accepted from this device, oldest first (spec 7.6). */
  key_updates?: Record<string, unknown>[];
  /** Set while a device that was sent `unpaired` has not acknowledged it (spec 7.6). */
  unpaired_at?: string;
}

/** One device's stream positions, and the results it was sent in the past 30 days (spec 8.5, 10.3). */
export interface ArchiveStream {
  principal: string;
  uplink_last: number;
  downlink_last: number;
  downlink_acked: number;
  answered?: { ref: string; answered_at: string; results: Record<string, unknown>[] }[];
}

/** What this implementation needs to restore itself exactly. Another node may drop it. */
export interface NodeExt {
  state_version: 2;
  /** Per memory id: its lineage, and for a waiting item what the owner sees about it (reasons, target, open question). */
  memories: Record<string, { lineage: string; internal?: MemoryInternal }>;
  forget_requests: ForgetRequest[];
  forget_events: { principal: string; at_ms: number }[];
  /**
   * When each device was last heard from. A restore shows it to the owner
   * (spec 10.3, "Checking devices"); the standard fields have no place for it.
   */
  device_last_seen?: Record<string, string>;
  /**
   * Per device and uplink message id: until when the answer is kept, where that is later than 31 days
   * after the answer (spec 8.5: 31 days after the later of the answer and the message's `sent_at`).
   */
  answered_keep_until?: Record<string, Record<string, string>>;
  /**
   * The latest time the node had seen when the backup was written: its clock, or an earlier reading
   * of it if the clock was set back since. A restored node goes on from it, so that a message whose
   * answer was dropped after 31 days is not applied again on a machine whose clock is behind (spec 8.5).
   */
  clock_seen?: string;
  /**
   * Per device: the newest `sent_at` of a propose or forget from it that the node applied. The
   * streams start again after a restore, and a forget sent before that moment still has to wait
   * for the owner (spec 8.5, "Answers").
   */
  uplink_applied?: Record<string, string>;
}

/** What the secretstream holds (spec 10.3, schemas/backup-archive.schema.json). */
export interface BackupArchive {
  format: 'pai-backup-archive';
  v: string;
  created_at: string;
  user_id: string;
  /** Every memory in the owner view, in the order first written: all statuses, with tombstones. */
  memories: (Memory | Tombstone)[];
  /** Client keys and their hashes are never included. */
  principals: ArchivePrincipal[];
  grants: Grant[];
  /** The positions of every device stream (spec 8.5). */
  streams: ArchiveStream[];
  /** The current node certificate. Every node has one from setup (spec 7.2). Its `seq` equals the header's. */
  node_cert: Record<string, unknown>;
  audit: Omit<AuditEntry, 'seq'>[];
  settings: Record<string, unknown>;
  ext?: Record<string, Record<string, unknown>>;
}

export function buildArchive(store: Store, identity: Identity, createdAt: string): BackupArchive {
  const cert = store.getSecret<LinkConfig>('link_config')?.cert;
  if (!cert) throw new BackupError('This node has no certificate yet, so it cannot write a backup.');
  const stored = store.listAllStored();
  const principals = store.listPrincipals();
  const devices = new Set(principals.filter((p) => p.device).map((p) => p.id));
  const streams = store.linkStreams<{ up_last: number; down_seq: number; down_acked: number; last_seen_ms?: number }>().filter((s) => devices.has(s.device));
  const lastSeen = Object.fromEntries(streams.filter((s) => s.state.last_seen_ms !== undefined).map((s) => [s.device, new Date(s.state.last_seen_ms!).toISOString()]));
  // What the node stores today for answered uplink messages: the results it keeps for a device that asks again.
  const answered = new Map<string, NonNullable<ArchiveStream['answered']>>();
  // Some are kept for longer than 31 days from the answer, because the message's own `sent_at` was later
  // than the answer (a device clock that runs ahead). The standard fields have no place for that date.
  const keepUntil: Record<string, Record<string, string>> = {};
  for (const r of store.linkAnswered(Date.parse(createdAt))) {
    // The schema allows 1 to 20 results per message; anything else could not be restored.
    if (!devices.has(r.device) || !Array.isArray(r.results) || r.results.length < 1 || r.results.length > 20) continue;
    if (!answered.has(r.device)) answered.set(r.device, []);
    answered.get(r.device)!.push({ ref: r.ref, answered_at: new Date(r.at_ms).toISOString(), results: r.results });
    if (r.keep_until_ms > r.at_ms + RESULT_KEEP_MS) (keepUntil[r.device] ??= {})[r.ref] = new Date(r.keep_until_ms).toISOString();
  }
  const isoOrNone = (ms: number): string | undefined => {
    const date = new Date(ms);
    return ms > 0 && !Number.isNaN(date.getTime()) ? date.toISOString() : undefined;
  };
  const clockSeen = isoOrNone(store.clockSeen());
  const applied = Object.fromEntries(Object.entries(store.linkAppliedAll())
    .filter(([device]) => devices.has(device))
    .map(([device, ms]) => [device, isoOrNone(ms)] as const)
    .filter((entry): entry is readonly [string, string] => entry[1] !== undefined));
  const ext: NodeExt = {
    state_version: 2,
    memories: Object.fromEntries(stored.map((s) => {
      const id = s.kind === 'memory' ? s.memory.id : s.tombstone.id;
      const internal = s.kind === 'memory' && Object.keys(s.internal).length > 0 ? s.internal : undefined;
      return [id, { lineage: s.lineage, ...(internal && { internal }) }];
    })),
    forget_requests: store.listForgetRequests(),
    forget_events: store.listForgetEvents(),
    ...(Object.keys(lastSeen).length > 0 && { device_last_seen: lastSeen }),
    ...(Object.keys(keepUntil).length > 0 && { answered_keep_until: keepUntil }),
    ...(clockSeen !== undefined && { clock_seen: clockSeen }),
    ...(Object.keys(applied).length > 0 && { uplink_applied: applied }),
  };
  return {
    format: 'pai-backup-archive',
    v: PROTOCOL_VERSION,
    created_at: createdAt,
    user_id: identity.user_id,
    memories: stored.map((s) => (s.kind === 'memory' ? s.memory : s.tombstone)),
    principals: principals.map((p) => ({
      id: p.id, kind: p.kind, name: p.name, created_at: p.created_at, always_ask: p.always_ask,
      ...(p.confirm_in_conversation === false && { confirm_in_conversation: false }),
      // Public keys and the inbox id only: a device's private keys never leave the device (spec 7.1).
      ...(p.device && { device_category: p.device.category, maker: p.device.maker, model: p.device.model, sign_pk: p.device.sign_pk, enc_pk: p.device.enc_pk, inbox: p.device.inbox }),
      // This node accepts no key_update itself yet. It only hands on those a restored backup held, so the signed chain is not broken.
      ...(p.device?.key_updates && p.device.key_updates.length > 0 && { key_updates: p.device.key_updates }),
      // A device that was sent `unpaired` and has not acknowledged it yet (spec 7.6). A restored node sends it `unpaired` again.
      ...(p.device && p.unpaired && { unpaired_at: p.unpaired.at }),
    })),
    grants: store.listGrants(),
    streams: streams.map((s) => ({
      principal: s.device, uplink_last: s.state.up_last, downlink_last: s.state.down_seq, downlink_acked: s.state.down_acked,
      ...(answered.has(s.device) && { answered: answered.get(s.device)! }),
    })),
    // The certificate is public. The node's own private keys are never in a backup (spec 10.3).
    node_cert: cert as unknown as Record<string, unknown>,
    audit: store.allAudit().map(({ seq: _seq, ...entry }) => entry),
    settings: Object.fromEntries(Object.entries(store.listSettings()).filter(([k]) => !LOCAL_SETTINGS.has(k))),
    ext: { [EXT_KEY]: ext as unknown as Record<string, unknown> },
  };
}

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

export function encodeBackup(header: BackupHeader, archive: BackupArchive, backupKey: Uint8Array): Uint8Array {
  const plain = utf8.encode(JSON.stringify(archive));
  const { state, header: streamHeader } = sodium.crypto_secretstream_xchacha20poly1305_init_push(backupKey);
  const headerLine = utf8.encode(JSON.stringify(header));
  const parts: Uint8Array[] = [headerLine, utf8.encode('\n'), streamHeader];
  for (let offset = 0; ; offset += CHUNK_BYTES) {
    const last = offset + CHUNK_BYTES >= plain.length;
    const tag = last ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
    const ct = sodium.crypto_secretstream_xchacha20poly1305_push(state, plain.subarray(offset, offset + CHUNK_BYTES), headerLine, tag);
    parts.push(u32(ct.length), ct);
    if (last) break;
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Reads and checks the one-line header. Needs no key. Says nothing yet about who wrote it: see `headerIsSigned`. */
export function readBackupHeader(bytes: Uint8Array): { header: BackupHeader; bodyOffset: number } {
  const newline = bytes.subarray(0, HEADER_MAX_BYTES).indexOf(10);
  if (newline < 0) throw new BackupError('Not a PAI backup: the header line is missing.');
  let header: unknown;
  try {
    header = JSON.parse(utf8.decode(bytes.subarray(0, newline)));
  } catch {
    throw new BackupError('Not a PAI backup: the header is not JSON.');
  }
  if (legacyHeader(header)) throw new OldBackupFormatError();
  const problem = validateWith('export.schema.json#/$defs/backupHeader', header);
  if (problem) throw new BackupError(`Not a PAI backup: ${problem}`);
  return { header: header as BackupHeader, bodyOffset: newline + 1 };
}

/** The header of a backup written before `seq` and `seq_sig` existed, if that is what this is. */
function legacyHeader(header: unknown): { fp: string; created_at: string } | undefined {
  const h = header as Record<string, unknown> | null;
  if (h === null || typeof h !== 'object' || h.format !== 'pai-backup' || 'seq' in h || 'seq_sig' in h) return undefined;
  if (typeof h.fp !== 'string' || typeof h.created_at !== 'string' || Number.isNaN(Date.parse(h.created_at))) return undefined;
  return { fp: h.fp, created_at: h.created_at };
}

/**
 * Whether the identity key signed the header's `seq` (spec 10.3). A header
 * that fails is ignored everywhere: it cannot stop a node, raise the next
 * certificate's `seq`, or be offered for a restore.
 *
 * What this does NOT show is that the file is a backup: `seq_sig` is public
 * and covers neither the date nor the contents, so a real header can be
 * copied onto anything. Such a file changes nothing a node decides by `seq`,
 * and a restore finds out when it fails to decrypt (it then counts as a
 * newer backup that cannot be read). The date is only proven by decrypting.
 */
export function headerIsSigned(header: BackupHeader, identity: Identity): boolean {
  return header.fp === identity.fingerprint && verifySeqSig(identity.identity_pk, header.seq, header.seq_sig);
}

export function decodeBackup(bytes: Uint8Array, backupKey: Uint8Array): { header: BackupHeader; archive: BackupArchive } {
  const { header, bodyOffset } = readBackupHeader(bytes);
  const headerLine = bytes.subarray(0, bodyOffset - 1);
  const plain = decryptStream(bytes, bodyOffset, backupKey, headerLine);
  let archive: BackupArchive;
  try {
    archive = JSON.parse(utf8.decode(plain)) as BackupArchive;
  } catch {
    throw new BackupError('The backup decrypts, but its archive is not JSON.');
  }
  checkArchive(archive);
  if (archive.created_at !== header.created_at || archive.user_id !== `usr_${header.fp}`) throw new BackupError('The backup header does not belong to its contents.');
  // The header's seq picked the key. It must be the seq of the certificate inside (spec 10.3).
  if (archive.node_cert.seq !== header.seq) throw new BackupError('The backup header names another node certificate than the one inside the backup.');
  return { header, archive };
}

function decryptStream(bytes: Uint8Array, bodyOffset: number, backupKey: Uint8Array, additionalData: Uint8Array): Uint8Array {
  const damaged = new BackupError('The backup cannot be decrypted: it is damaged, incomplete, or was written under another key.');
  if (bytes.length < bodyOffset + STREAM_HEADER_BYTES) throw damaged;
  const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(bytes.subarray(bodyOffset, bodyOffset + STREAM_HEADER_BYTES), backupKey);
  const chunks: Uint8Array[] = [];
  let at = bodyOffset + STREAM_HEADER_BYTES;
  let finished = false;
  while (at < bytes.length) {
    if (finished || at + 4 > bytes.length) throw damaged;
    const length = ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;
    at += 4;
    if (length > MAX_CHUNK_CIPHERTEXT || at + length > bytes.length) throw damaged;
    let pulled: { message: Uint8Array; tag: number } | false;
    try {
      pulled = sodium.crypto_secretstream_xchacha20poly1305_pull(state, bytes.subarray(at, at + length), additionalData) as { message: Uint8Array; tag: number } | false;
    } catch {
      throw damaged;
    }
    if (!pulled) throw damaged;
    chunks.push(pulled.message);
    finished = pulled.tag === sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL;
    at += length;
  }
  // Without the final tag the file was cut short, however valid each chunk is.
  if (!finished) throw damaged;
  const plain = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let offset = 0;
  for (const c of chunks) { plain.set(c, offset); offset += c.length; }
  return plain;
}

/** Checks an archive against the protocol's archive schema before anything is written from it. */
export function checkArchive(archive: BackupArchive): void {
  if (archive?.format !== 'pai-backup-archive' || archive.v !== PROTOCOL_VERSION) throw new BackupError('The backup holds an archive this node does not understand.');
  const problem = validateWith('backup-archive.schema.json', archive);
  if (problem) throw new BackupError(`The backup archive does not match the archive schema: ${problem}`);
}

export interface RestoreSummary {
  memories: number;
  tombstones: number;
  agents: number;
  grants: number;
  audit: number;
  /** Devices and maker clouds in the backup. They stay paired: the new node sends each its certificate (spec 7.3). */
  devices: number;
}

/** Writes an archive into an empty store. Agents come back without client keys (spec 7.3). */
export function restoreArchive(store: Store, archive: BackupArchive): RestoreSummary {
  // Another implementation's archive has no state of ours, and one from a newer version of this
  // node may have a shape this version cannot read: both restore from the standard fields alone.
  const own = archive.ext?.[EXT_KEY] as Partial<NodeExt> | undefined;
  const state = own?.state_version === 2 ? (own as NodeExt) : undefined;
  const supersedes = new Map<string, string | undefined>(archive.memories.map((m) => [m.id, 'supersedes' in m ? m.supersedes : undefined]));
  // Without this node's own state, a memory's lineage is the root of its supersedes chain.
  const lineageOf = (id: string): string => {
    let root = id;
    for (let hops = 0, next = supersedes.get(root); next !== undefined && supersedes.has(next) && hops < 10_000; hops++, next = supersedes.get(root)) root = next;
    return root;
  };
  return store.tx(() => {
    const summary: RestoreSummary = { memories: 0, tombstones: 0, agents: 0, grants: 0, audit: 0, devices: 0 };
    const agents = new Set<string>();
    for (const p of archive.principals) {
      const principal: Principal = { id: p.id, kind: p.kind, name: p.name, created_at: p.created_at, always_ask: p.always_ask === true, has_key: false, ...(p.confirm_in_conversation === false && { confirm_in_conversation: false }) };
      if (p.kind !== 'agent') {
        // The archive schema requires these for devices and maker clouds.
        principal.device = {
          category: p.device_category as DeviceInfo['category'], maker: String(p.maker ?? 'Unknown'), model: String(p.model ?? 'Unknown'), sign_pk: String(p.sign_pk), enc_pk: String(p.enc_pk), inbox: String(p.inbox),
          ...(p.key_updates && p.key_updates.length > 0 && { key_updates: p.key_updates }),
        };
        summary.devices++;
      } else {
        summary.agents++;
      }
      store.putPrincipal(principal, null);
      agents.add(p.id);
      // The device's streams start again on this node, but what it sent before is still as old as it was.
      const applied = p.kind !== 'agent' && !p.unpaired_at ? Date.parse(String(state?.uplink_applied?.[p.id] ?? '')) : Number.NaN;
      if (!Number.isNaN(applied)) store.setLinkApplied(p.id, applied);
    }
    // The node that wrote the backup had seen these times; this one goes on from the latest of them,
    // whatever this machine's clock says. (Every audit entry below counts too.)
    for (const seen of [Date.parse(archive.created_at), Date.parse(String(state?.clock_seen ?? ''))]) store.noteClock(seen);
    for (const g of archive.grants) {
      if (!agents.has(g.principal)) continue;
      store.putGrant(g);
      summary.grants++;
    }
    for (const m of archive.memories) {
      const lineage = state?.memories?.[m.id]?.lineage ?? lineageOf(m.id);
      if (m.status === 'forgotten') {
        store.insertTombstone(m, lineage);
        summary.tombstones++;
      } else {
        store.putMemory({ memory: m, internal: state?.memories?.[m.id]?.internal ?? {}, lineage });
        summary.memories++;
      }
    }
    for (const r of state?.forget_requests ?? []) store.putForgetRequest(r);
    for (const e of state?.forget_events ?? []) store.recordForgetEvent(e.principal, e.at_ms);
    for (const { at, ...entry } of archive.audit) {
      store.appendAudit(entry, Date.parse(at));
      summary.audit++;
    }
    for (const [key, value] of Object.entries(archive.settings ?? {})) {
      if (!LOCAL_SETTINGS.has(key)) store.setSetting(key, value);
    }
    return summary;
  });
}

// ---- files -------------------------------------------------------------------

export function backupFileName(createdAt: string): string {
  return `pai-backup-${createdAt.replace(/[:.]/g, '-')}${BACKUP_SUFFIX}`;
}

/** Writes the file under a temporary name first, so a crash never leaves a half-written backup in place. */
export function writeBackupFile(dir: string, createdAt: string, bytes: Uint8Array): string {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, backupFileName(createdAt));
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, bytes, { mode: 0o600 });
  renameSync(tmp, path);
  return path;
}

export interface BackupFile {
  path: string;
  header: BackupHeader;
  bytes: number;
}

/** A file in the old format, known only by what its header says. */
export interface OldBackupFile {
  path: string;
  fp: string;
  created_at: string;
}

function readHeaderLine(path: string): Uint8Array {
  // Only the first bytes: a folder is scanned at every start and before every backup.
  const fd = openSync(path, 'r');
  try {
    const buffer = new Uint8Array(HEADER_MAX_BYTES);
    return buffer.subarray(0, readSync(fd, buffer, 0, HEADER_MAX_BYTES, 0));
  } finally {
    closeSync(fd);
  }
}

/** Backups come in the order of their certificates, and within one certificate in the order they were written (spec 10.3). */
export function compareBackups(a: BackupFile, b: BackupFile): number {
  return a.header.seq - b.header.seq || Date.parse(a.header.created_at) - Date.parse(b.header.created_at) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

/**
 * Everything in a folder that calls itself a PAI backup, by what its header
 * says: backups in the current format, oldest first, and files in the old
 * format. Nothing here is verified. Other files are ignored.
 */
export function scanBackupFolder(dir: string): { backups: BackupFile[]; old: OldBackupFile[] } {
  const backups: BackupFile[] = [];
  const old: OldBackupFile[] = [];
  if (!existsSync(dir)) return { backups, old };
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(BACKUP_SUFFIX)) continue;
    const path = join(dir, name);
    try {
      const head = readHeaderLine(path);
      const newline = head.indexOf(10);
      const parsed: unknown = newline < 0 ? undefined : JSON.parse(utf8.decode(head.subarray(0, newline)));
      const legacy = legacyHeader(parsed);
      if (legacy) old.push({ path, ...legacy });
      else backups.push({ path, header: readBackupHeader(head).header, bytes: statSync(path).size });
    } catch { /* not a backup, or unreadable */ }
  }
  return { backups: backups.sort(compareBackups), old };
}

/** The PAI backups in a folder, oldest first. Their headers are not verified. Files that are not backups are ignored. */
export function listBackupFiles(dir: string): BackupFile[] {
  return scanBackupFolder(dir).backups;
}

/** This identity's backups in a folder whose `seq_sig` verifies, oldest first. All others are ignored (spec 10.3). */
export function signedBackups(dir: string, identity: Identity): BackupFile[] {
  return listBackupFiles(dir).filter((f) => headerIsSigned(f.header, identity));
}

/**
 * "Only one node writes" (spec 10.3): the newest backup in the folder that
 * the identity signed for a higher `seq` than this node's own certificate,
 * if there is one. Another node has then replaced this one. A header someone
 * merely wrote into the folder cannot pass for one, because only the identity
 * key can make its `seq_sig`.
 */
export function backupOfNewerCertificate(dir: string, identity: Identity, ownSeq: number): BackupFile | undefined {
  return signedBackups(dir, identity).filter((f) => f.header.seq > ownSeq).pop();
}

/**
 * Deletes this identity's backups older than `keepDays`, always keeping the
 * newest one by its header (the node cannot decrypt backups of earlier
 * certificates, so the header's date is all it has). With a backup written every day, anything forgotten is gone
 * from every backup within `keepDays` (spec 3.5, 10.3).
 *
 * Only files this identity vouches for are deleted: those whose `seq_sig`
 * verifies, under this node's certificate or an earlier one, and files in
 * the old format that carry this identity's fingerprint (they hold content
 * too, and no node can read them any more). A file with a forged header,
 * another identity's backups, and anything under a newer certificate are
 * never touched.
 */
export function rotateBackups(dir: string, identity: Identity, ownSeq: number, nowMs: number, keepDays: number): string[] {
  const { backups, old } = scanBackupFolder(dir);
  const own = backups.filter((f) => headerIsSigned(f.header, identity) && f.header.seq <= ownSeq);
  const cutoff = nowMs - keepDays * DAY;
  const deleted: string[] = [];
  const remove = (path: string): void => {
    try {
      unlinkSync(path);
      deleted.push(path);
    } catch { /* gone already, or not ours to delete: the next backup tries again */ }
  };
  for (const f of own.slice(0, -1)) {
    if (Date.parse(f.header.created_at) < cutoff) remove(f.path);
  }
  // An old-format file is the newest only if there is nothing else; then it is all the owner has, and it stays.
  if (own.length > 0) {
    for (const f of old) {
      if (f.fp === identity.fingerprint && Date.parse(f.created_at) < cutoff) remove(f.path);
    }
  }
  return deleted;
}
