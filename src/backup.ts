// Encrypted backups (spec 7.2, 10.3).
//
// A backup file is one line of JSON (the header) followed by a libsodium
// secretstream (XChaCha20-Poly1305) under the backup key, which is derived
// from the recovery key. The spec fixes the header and the cipher but not the
// framing of the stream or the layout of the archive inside it; this file
// defines both for this node (see SPEC-QUESTIONS.md, section F):
//
//   <header JSON>\n
//   <24-byte secretstream header>
//   repeated: <4-byte big-endian length> <ciphertext chunk>     (the last chunk carries TAG_FINAL)
//
// The plaintext is the UTF-8 JSON of a BackupArchive, cut into 64 KiB chunks.
// Every chunk is authenticated together with the header line (without its
// newline) as additional data, so the header cannot be altered or swapped.
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sodium, utf8 } from './crypto.ts';
import type { Identity } from './identity.ts';
import type { AuditEntry, ForgetRequest, Grant, Memory, MemoryInternal, Principal, Tombstone } from './model.ts';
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

/** What the secretstream holds (spec 10.3). */
export interface BackupArchive {
  format: 'pai-backup-archive';
  v: string;
  created_at: string;
  user_id: string;
  /** Every memory in the owner view, in the order first written: all statuses, with tombstones. */
  memories: (Memory | Tombstone)[];
  /** Principals as in grant.schema.json. Client keys and their hashes are not included. */
  principals: { id: string; kind: 'agent'; name: string; created_at: string }[];
  grants: Grant[];
  /** The state of every device stream. Empty: this node has no inbox yet. */
  streams: unknown[];
  /** The current node certificate. Null: this node issues none yet. */
  node_cert: unknown | null;
  audit: Omit<AuditEntry, 'seq'>[];
  settings: Record<string, unknown>;
  /** What this implementation needs to restore itself exactly. Another node may ignore it. */
  node_state?: {
    implementation: 'pai-node';
    state_version: 1;
    memories: Record<string, { lineage: string; internal?: MemoryInternal }>;
    principals: Record<string, { always_ask: boolean; confirm_in_conversation?: boolean }>;
    forget_requests: ForgetRequest[];
    forget_events: { principal: string; at_ms: number }[];
  };
}

export function buildArchive(store: Store, identity: Identity, createdAt: string): BackupArchive {
  const stored = store.listAllStored();
  const principals = store.listPrincipals();
  return {
    format: 'pai-backup-archive',
    v: PROTOCOL_VERSION,
    created_at: createdAt,
    user_id: identity.user_id,
    memories: stored.map((s) => (s.kind === 'memory' ? s.memory : s.tombstone)),
    principals: principals.map((p) => ({ id: p.id, kind: p.kind, name: p.name, created_at: p.created_at })),
    grants: store.listGrants(),
    streams: [],
    node_cert: null,
    audit: store.allAudit().map(({ seq: _seq, ...entry }) => entry),
    settings: Object.fromEntries(Object.entries(store.listSettings()).filter(([k]) => !LOCAL_SETTINGS.has(k))),
    node_state: {
      implementation: 'pai-node',
      state_version: 1,
      memories: Object.fromEntries(stored.map((s) => {
        const id = s.kind === 'memory' ? s.memory.id : s.tombstone.id;
        const internal = s.kind === 'memory' && Object.keys(s.internal).length > 0 ? s.internal : undefined;
        return [id, { lineage: s.lineage, ...(internal && { internal }) }];
      })),
      principals: Object.fromEntries(principals.map((p) => [p.id, { always_ask: p.always_ask, ...(p.confirm_in_conversation === false && { confirm_in_conversation: false }) }])),
      forget_requests: store.listForgetRequests(),
      forget_events: store.listForgetEvents(),
    },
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
  let plain: Uint8Array;
  try {
    plain = decryptStream(bytes, bodyOffset, backupKey, headerLine);
  } catch (err) {
    if (!(err instanceof BackupError)) throw err;
    // The first backups this node wrote did not bind the header line. A stream that was written
    // with the header bound can never open this way, so trying it weakens nothing; and the
    // archive's own created_at is compared with the header below either way.
    try {
      plain = decryptStream(bytes, bodyOffset, backupKey, null);
    } catch {
      throw err;
    }
  }
  let archive: BackupArchive;
  try {
    archive = JSON.parse(utf8.decode(plain)) as BackupArchive;
  } catch {
    throw new BackupError('The backup decrypts, but its archive is not JSON.');
  }
  checkArchive(archive);
  if (archive.created_at !== header.created_at) throw new BackupError('The backup header does not belong to its contents.');
  return { header, archive };
}

function decryptStream(bytes: Uint8Array, bodyOffset: number, backupKey: Uint8Array, additionalData: Uint8Array | null): Uint8Array {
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

/** Checks an archive against the protocol's own schemas before anything is written from it. */
export function checkArchive(archive: BackupArchive): void {
  if (archive?.format !== 'pai-backup-archive' || archive.v !== PROTOCOL_VERSION) throw new BackupError('The backup holds an archive this node does not understand.');
  for (const field of ['memories', 'principals', 'grants', 'audit'] as const) {
    if (!Array.isArray(archive[field])) throw new BackupError(`The backup archive has no "${field}" list.`);
  }
  for (const m of archive.memories) {
    const problem = validateWith('memory.schema.json', m);
    if (problem) throw new BackupError(`The backup holds a memory that does not match the memory schema: ${problem}`);
  }
  for (const g of archive.grants) {
    const problem = validateWith('grant.schema.json', g);
    if (problem) throw new BackupError(`The backup holds a grant that does not match the grant schema: ${problem}`);
  }
  for (const p of archive.principals) {
    const problem = validateWith('grant.schema.json#/$defs/principal', p);
    if (problem) throw new BackupError(`The backup holds a principal that does not match the principal schema: ${problem}`);
  }
}

export interface RestoreSummary {
  memories: number;
  tombstones: number;
  agents: number;
  grants: number;
  audit: number;
  /** Devices and maker clouds in the backup. This node cannot hold them yet, so they and their grants are left out. */
  skipped_principals: number;
}

/** Writes an archive into an empty store. Agents come back without client keys (spec 7.3). */
export function restoreArchive(store: Store, archive: BackupArchive): RestoreSummary {
  const state = archive.node_state?.implementation === 'pai-node' ? archive.node_state : undefined;
  const supersedes = new Map<string, string | undefined>(archive.memories.map((m) => [m.id, 'supersedes' in m ? m.supersedes : undefined]));
  // Without this node's own state, a memory's lineage is the root of its supersedes chain.
  const lineageOf = (id: string): string => {
    let root = id;
    for (let hops = 0, next = supersedes.get(root); next !== undefined && supersedes.has(next) && hops < 10_000; hops++, next = supersedes.get(root)) root = next;
    return root;
  };
  return store.tx(() => {
    const summary: RestoreSummary = { memories: 0, tombstones: 0, agents: 0, grants: 0, audit: 0, skipped_principals: 0 };
    const agents = new Set<string>();
    for (const p of archive.principals) {
      if (p.kind !== 'agent') { summary.skipped_principals++; continue; }
      const principal: Principal = { id: p.id, kind: 'agent', name: p.name, created_at: p.created_at, always_ask: state?.principals[p.id]?.always_ask ?? false, has_key: false, ...(state?.principals[p.id]?.confirm_in_conversation === false && { confirm_in_conversation: false }) };
      store.putPrincipal(principal, null);
      agents.add(p.id);
      summary.agents++;
    }
    for (const g of archive.grants) {
      if (!agents.has(g.principal)) continue;
      store.putGrant(g);
      summary.grants++;
    }
    for (const m of archive.memories) {
      const lineage = state?.memories[m.id]?.lineage ?? lineageOf(m.id);
      if (m.status === 'forgotten') {
        store.insertTombstone(m, lineage);
        summary.tombstones++;
      } else {
        store.putMemory({ memory: m, internal: state?.memories[m.id]?.internal ?? {}, lineage });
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
