// Encrypted backups (spec 7.2, 10.3).
//
// A backup file is one line of JSON (the header) followed by a libsodium
// secretstream (XChaCha20-Poly1305) under the backup key, which is derived
// from the recovery key:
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
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sodium, utf8 } from './crypto.ts';
import type { Identity } from './identity.ts';
import type { AuditEntry, DeviceInfo, ForgetRequest, Grant, Memory, MemoryInternal, Principal, Tombstone } from './model.ts';
import { PROTOCOL_VERSION } from './protocol.ts';
import type { Store } from './store.ts';
import { validateWith } from './validate.ts';

export const BACKUP_SUFFIX = '.paibak';
const CHUNK_BYTES = 64 * 1024;
const MAX_CHUNK_CIPHERTEXT = CHUNK_BYTES + sodium.crypto_secretstream_xchacha20poly1305_ABYTES;
const STREAM_HEADER_BYTES = sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;

/** Settings that describe this machine, not the user's node. They are not carried into a backup. */
const LOCAL_SETTINGS = new Set(['backup_dir', 'last_backup_ms', 'last_sweep_ms']);

export class BackupError extends Error {}

export interface BackupHeader {
  format: 'pai-backup';
  v: string;
  /** The identity fingerprint, so a node can check the recovery key before it decrypts anything. */
  fp: string;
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
  [deviceField: string]: unknown;
}

/** What this implementation needs to restore itself exactly. Another node may drop it. */
export interface NodeExt {
  state_version: 2;
  /** Per memory id: its lineage, and for a waiting item what the owner sees about it (reasons, target, open question). */
  memories: Record<string, { lineage: string; internal?: MemoryInternal }>;
  forget_requests: ForgetRequest[];
  forget_events: { principal: string; at_ms: number }[];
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
  streams: { principal: string; uplink_last: number; downlink_last: number; downlink_acked: number }[];
  /** The current node certificate, or null if the node has not issued one. */
  node_cert: Record<string, unknown> | null;
  audit: Omit<AuditEntry, 'seq'>[];
  settings: Record<string, unknown>;
  ext?: Record<string, Record<string, unknown>>;
}

export function buildArchive(store: Store, identity: Identity, createdAt: string): BackupArchive {
  const stored = store.listAllStored();
  const ext: NodeExt = {
    state_version: 2,
    memories: Object.fromEntries(stored.map((s) => {
      const id = s.kind === 'memory' ? s.memory.id : s.tombstone.id;
      const internal = s.kind === 'memory' && Object.keys(s.internal).length > 0 ? s.internal : undefined;
      return [id, { lineage: s.lineage, ...(internal && { internal }) }];
    })),
    forget_requests: store.listForgetRequests(),
    forget_events: store.listForgetEvents(),
  };
  const devices = new Set(store.listPrincipals().filter((p) => p.device).map((p) => p.id));
  return {
    format: 'pai-backup-archive',
    v: PROTOCOL_VERSION,
    created_at: createdAt,
    user_id: identity.user_id,
    memories: stored.map((s) => (s.kind === 'memory' ? s.memory : s.tombstone)),
    principals: store.listPrincipals().map((p) => ({
      id: p.id, kind: p.kind, name: p.name, created_at: p.created_at, always_ask: p.always_ask,
      ...(p.confirm_in_conversation === false && { confirm_in_conversation: false }),
      // Public keys and the inbox id only: a device's private keys never leave the device (spec 7.1).
      ...(p.device && { device_category: p.device.category, maker: p.device.maker, model: p.device.model, sign_pk: p.device.sign_pk, enc_pk: p.device.enc_pk, inbox: p.device.inbox }),
    })),
    grants: store.listGrants(),
    streams: store.linkStreams<{ up_last: number; down_seq: number; down_acked: number }>()
      .filter((s) => devices.has(s.device))
      .map((s) => ({ principal: s.device, uplink_last: s.state.up_last, downlink_last: s.state.down_seq, downlink_acked: s.state.down_acked })),
    // The certificate is public. The node's own private keys are never in a backup (spec 10.3).
    node_cert: store.getSecret<{ cert: Record<string, unknown> }>('link_config')?.cert ?? null,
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

/** Reads and checks the one-line header. Needs no key. */
export function readBackupHeader(bytes: Uint8Array): { header: BackupHeader; bodyOffset: number } {
  const newline = bytes.subarray(0, 4096).indexOf(10);
  if (newline < 0) throw new BackupError('Not a PAI backup: the header line is missing.');
  let header: unknown;
  try {
    header = JSON.parse(utf8.decode(bytes.subarray(0, newline)));
  } catch {
    throw new BackupError('Not a PAI backup: the header is not JSON.');
  }
  const problem = validateWith('export.schema.json#/$defs/backupHeader', header);
  if (problem) throw new BackupError(`Not a PAI backup: ${problem}`);
  return { header: header as BackupHeader, bodyOffset: newline + 1 };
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
        principal.device = { category: p.device_category as DeviceInfo['category'], maker: String(p.maker ?? 'Unknown'), model: String(p.model ?? 'Unknown'), sign_pk: String(p.sign_pk), enc_pk: String(p.enc_pk), inbox: String(p.inbox) };
        summary.devices++;
      } else {
        summary.agents++;
      }
      store.putPrincipal(principal, null);
      agents.add(p.id);
    }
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

/** The PAI backups in a folder, oldest first. Files that are not backups are ignored. */
export function listBackupFiles(dir: string): BackupFile[] {
  if (!existsSync(dir)) return [];
  const found: BackupFile[] = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(BACKUP_SUFFIX)) continue;
    const path = join(dir, name);
    try {
      const bytes = readFileSync(path);
      found.push({ path, header: readBackupHeader(bytes).header, bytes: bytes.length });
    } catch { /* not a backup, or unreadable */ }
  }
  return found.sort((a, b) => Date.parse(a.header.created_at) - Date.parse(b.header.created_at));
}

/**
 * Deletes this identity's backups older than `keepDays`, always keeping the
 * newest one. With a backup written every day, anything forgotten is gone
 * from every backup within `keepDays` (spec 3.5, 10.3). Other identities'
 * backups in the same folder are never touched.
 */
export function rotateBackups(dir: string, fingerprint: string, nowMs: number, keepDays: number): string[] {
  const own = listBackupFiles(dir).filter((f) => f.header.fp === fingerprint);
  const cutoff = nowMs - keepDays * 24 * 60 * 60 * 1000;
  const deleted: string[] = [];
  for (const f of own.slice(0, -1)) {
    if (Date.parse(f.header.created_at) < cutoff) {
      unlinkSync(f.path);
      deleted.push(f.path);
    }
  }
  return deleted;
}
