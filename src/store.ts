// The embedded store: SQLite, with every record sealed at rest (spec 2.2).
//
// Only what the node needs to index stays in plaintext columns: opaque ids,
// status, timestamps and a keyed blind index of the slot. Categories, keys,
// content, values, grants, principal names and audit details are inside
// XChaCha20-Poly1305 sealed blobs, each bound to its table and row id.
import { chmodSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { b64u, blake2b, type DerivedKeys, open, seal } from './crypto.ts';
import type { AuditEntry, ForgetRequest, Grant, MemoryInternal, MemoryRecord, Principal, Status, Tombstone, Memory } from './model.ts';
import { slotName, timestamp } from './model.ts';

// 2: the lineage of a memory and the key hash of a principal are sealed with the record, so every
// plaintext index column can be checked against it. Stores at 1 are re-sealed once, on open.
const SCHEMA_VERSION = 2;

/** How long an answer to a device is kept after the later of the answer and the message's `sent_at` (spec 8.5). */
export const RESULT_KEEP_MS = 31 * 24 * 60 * 60 * 1000;

const DDL = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS principals (
  id TEXT PRIMARY KEY,
  key_hash BLOB UNIQUE,
  sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  principal TEXT NOT NULL,
  sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_principal ON grants (principal);
CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  lineage TEXT NOT NULL,
  source_id TEXT,
  slot_idx BLOB,
  updated_at_ms INTEGER NOT NULL,
  sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS memories_status ON memories (status);
CREATE INDEX IF NOT EXISTS memories_lineage ON memories (lineage);
-- At most one accepted memory holds a slot.
CREATE UNIQUE INDEX IF NOT EXISTS memories_slot ON memories (slot_idx) WHERE slot_idx IS NOT NULL;
CREATE TABLE IF NOT EXISTS forget_requests (
  id TEXT PRIMARY KEY,
  memory_id TEXT NOT NULL,
  principal TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS forget_events (principal TEXT NOT NULL, at_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS forget_events_principal ON forget_events (principal, at_ms);
CREATE TABLE IF NOT EXISTS rate (principal TEXT PRIMARY KEY, window_start_ms INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms INTEGER NOT NULL,
  principal TEXT NOT NULL,
  sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_at ON audit (at_ms);
-- The link to devices (spec 7.4, 8). Envelopes in the outbox are already sealed to their recipient.
CREATE TABLE IF NOT EXISTS link_invites (id TEXT PRIMARY KEY, exp_ms INTEGER NOT NULL, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS link_streams (device TEXT PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS link_sent (device TEXT NOT NULL, memory_id TEXT NOT NULL, stamp TEXT NOT NULL, PRIMARY KEY (device, memory_id));
CREATE INDEX IF NOT EXISTS link_sent_memory ON link_sent (memory_id);
-- tag is a MAC over the row under a store key, so a row cannot be forged or marked as confirmed by editing the file.
CREATE TABLE IF NOT EXISTS link_tombstones (device TEXT NOT NULL, memory_id TEXT NOT NULL, seq INTEGER NOT NULL, acked INTEGER NOT NULL DEFAULT 0, at_ms INTEGER NOT NULL, tag BLOB NOT NULL, PRIMARY KEY (device, memory_id));
CREATE INDEX IF NOT EXISTS link_tombstones_memory ON link_tombstones (memory_id);
CREATE TABLE IF NOT EXISTS link_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, inbox TEXT NOT NULL, device TEXT, created_ms INTEGER NOT NULL, envelope BLOB NOT NULL);
-- The answers the node gave each device, by the id of the uplink message they answer (spec 8.5, "Answers").
-- at_ms: when it was answered. keep_until_ms: 31 days after the later of that and the message's sent_at.
-- last_sent_ms: when the result was last queued as a downlink message (0: never under the current node keys).
CREATE TABLE IF NOT EXISTS link_results (device TEXT NOT NULL, ref TEXT NOT NULL, at_ms INTEGER NOT NULL, sealed BLOB NOT NULL, keep_until_ms INTEGER NOT NULL DEFAULT 0, last_sent_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device, ref));
CREATE TABLE IF NOT EXISTS link_buffer (device TEXT NOT NULL, seq INTEGER NOT NULL, received_ms INTEGER NOT NULL, sealed BLOB NOT NULL, PRIMARY KEY (device, seq));
`;

interface MemoryRow {
  id: string;
  status: Status;
  lineage: string;
  slot_idx: Uint8Array | null;
  sealed: Uint8Array;
}

const MEMORY_COLUMNS = 'id, status, lineage, slot_idx, sealed';

function sameBytes(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (a === null || b === null) return a === b;
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

// The lineage is sealed with the record, and the status is part of the memory, so the plaintext
// index columns can be checked against what was sealed.
type SealedMemory = { memory: Memory; internal: MemoryInternal; lineage?: string } | { tombstone: Tombstone; lineage?: string };

export type StoredMemory = ({ kind: 'memory' } & MemoryRecord) | { kind: 'tombstone'; tombstone: Tombstone; lineage: string };

export class WrongKeyError extends Error {
  constructor() {
    super('The database key does not open this store');
  }
}

/**
 * A plaintext index column disagrees with the sealed record it belongs to.
 * Someone edited the database file without the key (for example to move a
 * grant to another agent or to mark a quarantined item accepted).
 */
export class TamperedError extends Error {
  constructor(what: string) {
    super(`The store was modified outside the node: ${what}`);
  }
}

export class Store {
  readonly db: DatabaseSync;
  private readonly keys: DerivedKeys;

  constructor(path: string, keys: DerivedKeys) {
    this.keys = keys;
    this.db = new DatabaseSync(path);
    // Readable only by the owner. SQLite gives the WAL and SHM files the same mode as the database.
    if (path !== ':memory:') chmodSync(path, 0o600);
    // Several agents may each run their own server process over the same file.
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;');
    this.db.exec(DDL);
    this.addResultColumns();
    const check = this.db.prepare('SELECT value FROM meta WHERE key = ?').get('key_check') as { value: Uint8Array } | undefined;
    if (!check) {
      this.db.prepare('INSERT INTO meta (key, value) VALUES (?, ?)').run('key_check', seal(keys.record, 'meta:key_check', { schema: SCHEMA_VERSION }));
    } else {
      let schema: number;
      try {
        schema = open<{ schema: number }>(keys.record, 'meta:key_check', check.value).schema;
      } catch {
        this.db.close();
        throw new WrongKeyError();
      }
      if (schema < SCHEMA_VERSION) this.upgrade();
    }
    this.strict = true;
  }

  /**
   * A store made before the node kept answers by message id has a link_results table without the
   * two columns that rule needs. They are added in place: an old row is kept for 31 days from its
   * answer, and counts as sent when it was answered.
   */
  private addResultColumns(): void {
    const columns = (this.db.prepare('PRAGMA table_info(link_results)').all() as { name: string }[]).map((c) => c.name);
    if (columns.includes('keep_until_ms') && columns.includes('last_sent_ms')) return;
    this.tx(() => {
      const now = (this.db.prepare('PRAGMA table_info(link_results)').all() as { name: string }[]).map((c) => c.name);
      if (!now.includes('keep_until_ms')) {
        this.db.exec('ALTER TABLE link_results ADD COLUMN keep_until_ms INTEGER NOT NULL DEFAULT 0');
        this.db.prepare('UPDATE link_results SET keep_until_ms = at_ms + ?').run(RESULT_KEEP_MS);
      }
      if (!now.includes('last_sent_ms')) {
        this.db.exec('ALTER TABLE link_results ADD COLUMN last_sent_ms INTEGER NOT NULL DEFAULT 0');
        this.db.exec('UPDATE link_results SET last_sent_ms = at_ms');
      }
    });
  }

  /** While false (only during an upgrade), records sealed the old way are accepted. */
  private strict = false;

  /**
   * Re-seals the records of an older store so that the index columns are
   * covered. This once, the columns are taken as they are; from then on they
   * are checked on every read.
   */
  private upgrade(): void {
    this.tx(() => {
      this.db.exec('DROP INDEX IF EXISTS memories_slot; CREATE UNIQUE INDEX memories_slot ON memories (slot_idx) WHERE slot_idx IS NOT NULL;');
      for (const row of this.db.prepare('SELECT id, key_hash, sealed FROM principals').all() as { id: string; key_hash: Uint8Array | null; sealed: Uint8Array }[]) {
        this.putPrincipal(this.principalFromRow(row));
      }
      for (const row of this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories ORDER BY rowid`).all() as unknown as MemoryRow[]) {
        const stored = this.fromRow(row);
        if (stored.kind === 'memory') this.putMemory(stored);
        else this.putTombstone(stored.tombstone, stored.lineage);
      }
      this.db.prepare('UPDATE meta SET value = ? WHERE key = ?').run(seal(this.keys.record, 'meta:key_check', { schema: SCHEMA_VERSION }), 'key_check');
    });
  }

  close(): void {
    this.db.close();
  }

  /**
   * Counts the writes made through this object that can change what a paired
   * device should hold: principals, grants and memories. The link worker
   * compares it to know when to bring devices up to date. Writes by other
   * processes show up in SQLite's own data_version instead.
   */
  generation = 0;

  private txDepth = 0;

  /**
   * Runs fn inside one write transaction. Nested calls join the outer
   * transaction. BEGIN IMMEDIATE takes the write lock up front, so two server
   * processes cannot interleave a read-then-write on the same slot.
   */
  tx<T>(fn: () => T): T {
    if (this.txDepth > 0) return fn();
    this.db.exec('BEGIN IMMEDIATE');
    this.txDepth = 1;
    let erased = false;
    try {
      const out = fn();
      this.db.exec('COMMIT');
      erased = this.erasedInTx;
      return out;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    } finally {
      this.txDepth = 0;
      this.backupMarked = false;
      this.erasedInTx = false;
      // Memory content was erased in this transaction: a memory was forgotten, or a waiting proposal was
      // deleted. Its sealed record was overwritten in the database file (secure_delete), but the
      // write-ahead log still holds the pages as they were before. Empty it now, so that the erased
      // fields are physically gone (spec 3.3; 3.5, step 2).
      if (erased) this.emptyLogAfterErasing();
    }
  }

  private erasedInTx = false;

  private emptyLogAfterErasing(): void {
    try {
      // Another process reading the store can keep the log from being emptied. Then the fact is kept,
      // and every process that keeps the node open tries again (`finishErasing`).
      if (!this.flush()) this.setSecret('erase_pending', true);
    } catch { /* the store is busy or closing: the next forget, or the next start, empties the log */ }
  }

  /** Empties the write-ahead log if an earlier attempt after a forget or a deletion could not. Returns false while it still cannot. */
  finishErasing(): boolean {
    if (!this.getSecret<boolean>('erase_pending')) return true;
    if (!this.flush()) return false;
    this.deleteSecret('erase_pending');
    return true;
  }

  // ---- the time the node has seen ---------------------------------------------

  /**
   * The latest time this node has seen, in any process: a high-water mark of its clock that never
   * goes down. A clock can be set back (by the user, a time server, a dead battery); two guarantees
   * must hold all the same. An answer to a device is kept for 31 days and its message applied only
   * within 30 (spec 8.5: "whatever either clock says"), and a later backup must sort after an earlier
   * one (spec 10.3). Both are decided by the larger of the clock and this mark.
   *
   * A backup carries the mark (`ext`), so a node restored on a machine whose clock is behind keeps it.
   */
  clockSeen(): number {
    const seen = this.getSecret<number>('clock_seen');
    return typeof seen === 'number' && Number.isFinite(seen) ? seen : 0;
  }

  /**
   * Records that the node's clock showed `nowMs`, and returns the latest time seen so far: `nowMs`,
   * or the mark if the clock is behind it. Called in the transactions that write anyway (every
   * audited action, every message from a device, every pruning pass, every backup), so the mark is
   * stored together with what was decided by it.
   */
  noteClock(nowMs: number): number {
    return this.tx(() => {
      const seen = this.clockSeen();
      if (!(nowMs > seen)) return seen;
      this.setSecret('clock_seen', nowMs);
      return nowMs;
    });
  }

  // ---- changes a restore must not lose (spec 10.3) ---------------------------

  private backupMarked = false;

  /**
   * Records that something changed which a backup must hold within 10 minutes
   * (spec 10.3): a forgotten memory, a grant, a principal, a new certificate.
   * It is a counter in the store, written in the same transaction as the
   * change, so whichever process runs next sees it and writes the backup. A
   * timer inside the process that made the change would die with it.
   */
  markBackupDue(): void {
    // Once per transaction is enough: the counter only has to differ from the one the last backup recorded.
    if (this.txDepth > 0 && this.backupMarked) return;
    this.tx(() => {
      this.setSecret('backup_changes', this.backupChanges() + 1);
      this.backupMarked = true;
    });
    if (this.txDepth === 0) this.backupMarked = false;
  }

  /** How many times markBackupDue has counted a change. A backup is due while this differs from `backupSaved()`. */
  backupChanges(): number {
    return this.getSecret<number>('backup_changes') ?? 0;
  }

  /** The value of `backupChanges()` that the newest backup in the owner's folder holds. */
  backupSaved(): number {
    return this.getSecret<number>('backup_saved') ?? 0;
  }

  setBackupSaved(changes: number): void {
    this.setSecret('backup_saved', changes);
  }

  /** Seals a value under the store key, bound to `aad`. For records kept in tables this class does not model itself. */
  sealValue(aad: string, value: unknown): Uint8Array {
    return seal(this.keys.record, aad, value);
  }

  openValue<T>(aad: string, blob: Uint8Array): T {
    return open<T>(this.keys.record, aad, blob);
  }

  /** The sealed stream state of every paired device, for backups. The link owns its shape. */
  linkStreams<T>(): { device: string; state: T }[] {
    const rows = this.db.prepare('SELECT device, sealed FROM link_streams ORDER BY device').all() as { device: string; sealed: Uint8Array }[];
    return rows.map((r) => ({ device: r.device, state: open<T>(this.keys.record, `link_streams:${r.device}`, r.sealed) }));
  }

  /**
   * The results the node sent each device, by the id of the uplink message they
   * answer, for backups (spec 10.3, `answered`). The link owns the table.
   */
  linkAnswered(nowMs: number): { device: string; ref: string; at_ms: number; keep_until_ms: number; results: Record<string, unknown>[] }[] {
    // Every answer the node still keeps: a restored node must be able to give each of them again, or it
    // could apply a resent message a second time.
    const rows = this.db.prepare('SELECT device, ref, at_ms, keep_until_ms, sealed FROM link_results WHERE keep_until_ms > ? ORDER BY device, at_ms, ref').all(nowMs) as { device: string; ref: string; at_ms: number; keep_until_ms: number; sealed: Uint8Array }[];
    return rows.map((r) => ({ device: r.device, ref: r.ref, at_ms: r.at_ms, keep_until_ms: r.keep_until_ms, results: open<Record<string, unknown>[]>(this.keys.record, `link_results:${r.device}:${r.ref}`, r.sealed) }));
  }

  /**
   * Per device: the newest `sent_at` of a propose or forget from it that the node has applied
   * (0: none). It is kept apart from the stream state because it must outlive the streams: they
   * start again when the node's keys are replaced or a backup is restored, and a forget that was
   * sent before a message the node has already applied is late whatever its new seq (spec 8.5).
   */
  linkApplied(device: string): number {
    const at = this.getSecret<number>(`link_applied:${device}`);
    return typeof at === 'number' && Number.isFinite(at) ? at : 0;
  }

  setLinkApplied(device: string, sentAtMs: number): void {
    this.setSecret(`link_applied:${device}`, sentAtMs);
  }

  clearLinkApplied(device: string): void {
    this.deleteSecret(`link_applied:${device}`);
  }

  /** Every device's mark, for backups. */
  linkAppliedAll(): Record<string, number> {
    const prefix = 'secret:link_applied:';
    const rows = this.db.prepare('SELECT key FROM meta WHERE substr(key, 1, ?) = ? ORDER BY key').all(prefix.length, prefix) as { key: string }[];
    return Object.fromEntries(rows.map((r) => r.key.slice(prefix.length)).map((device) => [device, this.linkApplied(device)]));
  }

  /** How many paired devices were sent any of these memories and have not yet been told to delete them. */
  devicesHolding(memoryIds: string[]): number {
    if (memoryIds.length === 0) return 0;
    const marks = memoryIds.map(() => '?').join(',');
    return (this.db.prepare(`SELECT COUNT(DISTINCT device) AS n FROM link_sent WHERE memory_id IN (${marks})`).get(...memoryIds) as { n: number }).n;
  }

  /** A MAC under a node key (keyed BLAKE2b-256). The key never leaves the store. */
  mac(data: string): Uint8Array {
    return blake2b(data, this.keys.state);
  }

  // ---- settings -----------------------------------------------------------

  getSetting<T>(key: string): T | undefined {
    const row = this.db.prepare('SELECT value FROM meta WHERE key = ?').get(`setting:${key}`) as { value: Uint8Array } | undefined;
    return row ? open<T>(this.keys.record, `meta:setting:${key}`, row.value) : undefined;
  }

  setSetting(key: string, value: unknown): void {
    this.db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value')
      .run(`setting:${key}`, seal(this.keys.record, `meta:setting:${key}`, value));
  }

  /** Every setting, for backups. Secrets are kept under a different prefix and are never listed here. */
  listSettings(): Record<string, unknown> {
    const rows = this.db.prepare("SELECT key, value FROM meta WHERE key LIKE 'setting:%' ORDER BY key").all() as { key: string; value: Uint8Array }[];
    return Object.fromEntries(rows.map((r) => [r.key.slice('setting:'.length), open(this.keys.record, `meta:${r.key}`, r.value)]));
  }

  /**
   * What the node keeps for itself and never puts in a backup: its own keys,
   * the backup key of its current certificate, and state that describes this
   * machine. Sealed like everything else. Nothing derived from the recovery
   * key is kept here except that one backup key (spec 7.2).
   */
  getSecret<T>(name: string): T | undefined {
    const row = this.db.prepare('SELECT value FROM meta WHERE key = ?').get(`secret:${name}`) as { value: Uint8Array } | undefined;
    return row ? open<T>(this.keys.record, `meta:secret:${name}`, row.value) : undefined;
  }

  setSecret(name: string, value: unknown): void {
    this.db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value')
      .run(`secret:${name}`, seal(this.keys.record, `meta:secret:${name}`, value));
  }

  deleteSecret(name: string): void {
    this.db.prepare('DELETE FROM meta WHERE key = ?').run(`secret:${name}`);
  }

  /**
   * Moves everything out of the write-ahead log and empties it. Called after
   * a secret was erased, so that the old sealed copy is not left in the log.
   * (secure_delete already overwrites the freed space in the database file.)
   * Returns false if another process had the database busy; the log is then
   * emptied the next time any process checkpoints.
   */
  flush(): boolean {
    try {
      const row = this.db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy: number } | undefined;
      return row?.busy === 0;
    } catch {
      return false;
    }
  }

  // ---- principals ---------------------------------------------------------

  private principalFromRow(row: { id: string; key_hash: Uint8Array | null; sealed: Uint8Array }): Principal {
    const { key_hash: sealedHash, ...p } = open<Omit<Principal, 'id' | 'has_key'> & { key_hash?: string | null }>(this.keys.record, `principals:${row.id}`, row.sealed);
    // The client key hash is sealed with the principal, so a hash cannot be planted on another agent's row.
    const hashMatches = sealedHash === undefined ? !this.strict : sealedHash === null ? row.key_hash === null : row.key_hash !== null && b64u(row.key_hash) === sealedHash;
    if (!hashMatches) {
      throw new TamperedError('a client key hash does not belong to its agent');
    }
    return { ...p, id: row.id, has_key: row.key_hash !== null };
  }

  /** Writes a principal. `keyHash` sets or (with null) removes the client key hash; leave it out to keep the current one. */
  putPrincipal(p: Principal, keyHash?: Uint8Array | null): void {
    this.tx(() => this.writePrincipal(p, keyHash));
  }

  private writePrincipal(p: Principal, keyHash?: Uint8Array | null): void {
    this.generation++;
    // A principal that is added or changed must reach a backup soon (spec 10.3).
    this.markBackupDue();
    const { id, has_key: _hasKey, ...rest } = p;
    const hash = keyHash !== undefined ? keyHash : ((this.db.prepare('SELECT key_hash FROM principals WHERE id = ?').get(id) as { key_hash: Uint8Array | null } | undefined)?.key_hash ?? null);
    const sealed = seal(this.keys.record, `principals:${id}`, { ...rest, key_hash: hash === null ? null : b64u(hash) });
    if (keyHash === undefined) {
      this.db.prepare('UPDATE principals SET sealed = ? WHERE id = ?').run(sealed, id);
    } else {
      this.db.prepare('INSERT INTO principals (id, key_hash, sealed) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET key_hash = excluded.key_hash, sealed = excluded.sealed')
        .run(id, keyHash, sealed);
    }
  }

  getPrincipal(id: string): Principal | undefined {
    const row = this.db.prepare('SELECT id, key_hash, sealed FROM principals WHERE id = ?').get(id) as any;
    return row ? this.principalFromRow(row) : undefined;
  }

  /** Finds the principal for a client key hash. The lookup is by exact hash, so it leaks no timing about the key. */
  getPrincipalByKeyHash(keyHash: Uint8Array): Principal | undefined {
    const row = this.db.prepare('SELECT id, key_hash, sealed FROM principals WHERE key_hash = ?').get(keyHash) as any;
    return row ? this.principalFromRow(row) : undefined;
  }

  listPrincipals(): Principal[] {
    return (this.db.prepare('SELECT id, key_hash, sealed FROM principals ORDER BY rowid').all() as any[]).map((r) => this.principalFromRow(r));
  }

  deletePrincipal(id: string): void {
    this.generation++;
    this.tx(() => {
      this.db.prepare('DELETE FROM grants WHERE principal = ?').run(id);
      this.db.prepare('DELETE FROM principals WHERE id = ?').run(id);
      // Everything the link kept for a device goes with it. Envelopes already in the outbox stay: they are how it is told.
      for (const table of ['link_streams', 'link_sent', 'link_tombstones', 'link_results', 'link_buffer']) {
        this.db.prepare(`DELETE FROM ${table} WHERE device = ?`).run(id);
      }
      this.clearLinkApplied(id);
      // A removed or unpaired principal must not come back with a restore (spec 10.3).
      this.markBackupDue();
    });
  }

  // ---- grants -------------------------------------------------------------

  putGrant(g: Grant): void {
    this.generation++;
    this.tx(() => {
      this.db.prepare('INSERT INTO grants (id, principal, sealed) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET sealed = excluded.sealed')
        .run(g.id, g.principal, seal(this.keys.record, `grants:${g.id}`, g));
      // A grant that is created or changed must reach a backup soon (spec 10.3).
      this.markBackupDue();
    });
  }

  private grantFromRow(row: { id: string; principal: string; sealed: Uint8Array }): Grant {
    const grant = open<Grant>(this.keys.record, `grants:${row.id}`, row.sealed);
    // The principal is sealed inside the grant, so a grant cannot be moved to another agent.
    if (grant.id !== row.id || grant.principal !== row.principal) throw new TamperedError('a grant does not belong to its row');
    return grant;
  }

  getGrant(id: string): Grant | undefined {
    const row = this.db.prepare('SELECT id, principal, sealed FROM grants WHERE id = ?').get(id) as { id: string; principal: string; sealed: Uint8Array } | undefined;
    return row ? this.grantFromRow(row) : undefined;
  }

  listGrants(principal?: string): Grant[] {
    const rows = (principal
      ? this.db.prepare('SELECT id, principal, sealed FROM grants WHERE principal = ? ORDER BY rowid').all(principal)
      : this.db.prepare('SELECT id, principal, sealed FROM grants ORDER BY rowid').all()) as { id: string; principal: string; sealed: Uint8Array }[];
    return rows.map((r) => this.grantFromRow(r));
  }

  /** Deletes every grant of one principal, at once (spec 7.6: an unpaired device). */
  deleteGrantsOf(principal: string): number {
    this.generation++;
    return this.tx(() => {
      const deleted = Number(this.db.prepare('DELETE FROM grants WHERE principal = ?').run(principal).changes);
      if (deleted > 0) this.markBackupDue();
      return deleted;
    });
  }

  deleteGrant(id: string): boolean {
    this.generation++;
    return this.tx(() => {
      const deleted = this.db.prepare('DELETE FROM grants WHERE id = ?').run(id).changes > 0;
      // A revoked grant must not come back with a restore (spec 10.3).
      if (deleted) this.markBackupDue();
      return deleted;
    });
  }

  // ---- memories -----------------------------------------------------------

  private slotIndex(category: string, key: string): Uint8Array {
    return blake2b(`slot:${slotName(category, key)}`, this.keys.index);
  }

  private fromRow(row: MemoryRow): StoredMemory {
    const sealed = open<SealedMemory>(this.keys.record, `memories:${row.id}`, row.sealed);
    const status = 'tombstone' in sealed ? 'forgotten' : sealed.memory.status;
    // The status, lineage and slot columns only index what is sealed; a row whose columns say otherwise was edited.
    const lineageMatches = sealed.lineage === undefined ? !this.strict : sealed.lineage === row.lineage;
    const slot = !('tombstone' in sealed) && sealed.memory.status === 'accepted' && sealed.memory.key !== undefined ? this.slotIndex(sealed.memory.category, sealed.memory.key) : null;
    if (status !== row.status || !lineageMatches || (this.strict && !sameBytes(row.slot_idx, slot))) throw new TamperedError('a memory row does not match its sealed record');
    if ('tombstone' in sealed) return { kind: 'tombstone', tombstone: sealed.tombstone, lineage: row.lineage };
    return { kind: 'memory', memory: sealed.memory, internal: sealed.internal, lineage: row.lineage };
  }

  putMemory(rec: MemoryRecord): void {
    this.generation++;
    const m = rec.memory;
    // Only the slot's current accepted memory carries the slot index.
    const slotIdx = m.status === 'accepted' && m.key !== undefined ? this.slotIndex(m.category, m.key) : null;
    this.db.prepare(
      `INSERT INTO memories (id, status, lineage, source_id, slot_idx, updated_at_ms, sealed) VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET status = excluded.status, lineage = excluded.lineage, source_id = excluded.source_id,
         slot_idx = excluded.slot_idx, updated_at_ms = excluded.updated_at_ms, sealed = excluded.sealed`,
    ).run(m.id, m.status, rec.lineage, m.source.id, slotIdx, Date.parse(m.updated_at), seal(this.keys.record, `memories:${m.id}`, { memory: m, internal: rec.internal, lineage: rec.lineage }));
  }

  /** Replaces a memory with its tombstone: every caller-supplied field is erased (spec 3.5). */
  putTombstone(t: Tombstone, lineage: string): void {
    this.generation++;
    this.tx(() => {
      this.db.prepare('UPDATE memories SET status = ?, source_id = NULL, slot_idx = NULL, updated_at_ms = ?, sealed = ?, lineage = ? WHERE id = ?')
        .run('forgotten', Date.parse(t.updated_at), seal(this.keys.record, `memories:${t.id}`, { tombstone: t, lineage }), lineage, t.id);
      // Everything computed from the erased fields goes too (spec 3.5, step 2). This store keeps no search
      // index, embedding or summary: search reads the sealed records. What it does keep is the slot index
      // (cleared above) and, per device, a keyed fingerprint of the memory as it was sent. The row stays
      // until the device has been told to delete; the fingerprint is erased now.
      this.db.prepare("UPDATE link_sent SET stamp = '' WHERE memory_id = ?").run(t.id);
      this.erasedInTx = true;
      // A forgotten memory must be gone from the newest backup soon (spec 10.3).
      this.markBackupDue();
    });
  }

  /** Inserts a tombstone that has no live row here yet. Used when restoring a backup. */
  insertTombstone(t: Tombstone, lineage: string): void {
    this.generation++;
    this.db.prepare('INSERT INTO memories (id, status, lineage, source_id, slot_idx, updated_at_ms, sealed) VALUES (?, ?, ?, NULL, NULL, ?, ?)')
      .run(t.id, 'forgotten', lineage, Date.parse(t.updated_at), seal(this.keys.record, `memories:${t.id}`, { tombstone: t, lineage }));
  }

  /** Every stored row, live memories and tombstones, in the order they were first written. */
  listAllStored(): StoredMemory[] {
    const rows = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories ORDER BY rowid`).all() as unknown as MemoryRow[];
    return rows.map((r) => this.fromRow(r));
  }

  getStored(id: string): StoredMemory | undefined {
    const row = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories WHERE id = ?`).get(id) as MemoryRow | undefined;
    return row ? this.fromRow(row) : undefined;
  }

  /** A live (not forgotten) memory by id. */
  getMemory(id: string): MemoryRecord | undefined {
    const s = this.getStored(id);
    return s && s.kind === 'memory' ? s : undefined;
  }

  /** The current accepted memory in a slot, if any. */
  getSlot(category: string, key: string): MemoryRecord | undefined {
    const row = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories WHERE slot_idx = ? AND status = 'accepted'`).get(this.slotIndex(category, key)) as MemoryRow | undefined;
    const s = row ? this.fromRow(row) : undefined;
    return s && s.kind === 'memory' ? s : undefined;
  }

  listByStatus(...statuses: Exclude<Status, 'forgotten'>[]): MemoryRecord[] {
    const marks = statuses.map(() => '?').join(',');
    const rows = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories WHERE status IN (${marks}) ORDER BY rowid`).all(...statuses) as unknown as MemoryRow[];
    return rows.map((r) => this.fromRow(r)).filter((s): s is { kind: 'memory' } & MemoryRecord => s.kind === 'memory');
  }

  listLineage(lineage: string): StoredMemory[] {
    const rows = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories WHERE lineage = ? ORDER BY rowid`).all(lineage) as unknown as MemoryRow[];
    return rows.map((r) => this.fromRow(r));
  }

  listTombstones(): Tombstone[] {
    const rows = this.db.prepare(`SELECT ${MEMORY_COLUMNS} FROM memories WHERE status = 'forgotten' ORDER BY rowid`).all() as unknown as MemoryRow[];
    return rows.map((r) => this.fromRow(r)).filter((s) => s.kind === 'tombstone').map((s) => (s as { tombstone: Tombstone }).tombstone);
  }

  /**
   * Deletes a row outright. Only for proposals that never reached anyone (spec 3.3). The content is
   * erased like a forgotten memory's: once the transaction is through, the write-ahead log, which
   * still holds the sealed record, is emptied.
   */
  deleteMemory(id: string): void {
    this.generation++;
    this.tx(() => {
      if (this.db.prepare('DELETE FROM memories WHERE id = ?').run(id).changes > 0) this.erasedInTx = true;
    });
  }

  /** Ids of pending or quarantined proposals not touched since the cutoff. */
  staleProposalIds(cutoffMs: number): string[] {
    return (this.db.prepare("SELECT id FROM memories WHERE status IN ('pending', 'quarantined') AND updated_at_ms < ?").all(cutoffMs) as { id: string }[]).map((r) => r.id);
  }

  // ---- forget requests and the bulk limit ---------------------------------

  putForgetRequest(r: ForgetRequest): void {
    this.db.prepare('INSERT INTO forget_requests (id, memory_id, principal, created_at_ms, sealed) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET sealed = excluded.sealed')
      .run(r.id, r.memory_id, r.principal, Date.parse(r.created_at), seal(this.keys.record, `forget_requests:${r.id}`, r));
  }

  private forgetRequestFromRow(row: { id: string; memory_id: string; principal: string; sealed: Uint8Array }): ForgetRequest {
    const request = open<ForgetRequest>(this.keys.record, `forget_requests:${row.id}`, row.sealed);
    if (request.memory_id !== row.memory_id || request.principal !== row.principal) throw new TamperedError('a forget request does not match its row');
    return request;
  }

  getForgetRequest(id: string): ForgetRequest | undefined {
    const row = this.db.prepare('SELECT id, memory_id, principal, sealed FROM forget_requests WHERE id = ?').get(id) as any;
    return row ? this.forgetRequestFromRow(row) : undefined;
  }

  findForgetRequest(memoryId: string, principal: string): ForgetRequest | undefined {
    const row = this.db.prepare('SELECT id, memory_id, principal, sealed FROM forget_requests WHERE memory_id = ? AND principal = ?').get(memoryId, principal) as any;
    return row ? this.forgetRequestFromRow(row) : undefined;
  }

  listForgetRequests(): ForgetRequest[] {
    return (this.db.prepare('SELECT id, memory_id, principal, sealed FROM forget_requests ORDER BY rowid').all() as any[]).map((r) => this.forgetRequestFromRow(r));
  }

  deleteForgetRequest(id: string): void {
    this.db.prepare('DELETE FROM forget_requests WHERE id = ?').run(id);
  }

  deleteForgetRequestsFor(memoryId: string): void {
    this.db.prepare('DELETE FROM forget_requests WHERE memory_id = ?').run(memoryId);
  }

  staleForgetRequestIds(cutoffMs: number): string[] {
    return (this.db.prepare('SELECT id FROM forget_requests WHERE created_at_ms < ?').all(cutoffMs) as { id: string }[]).map((r) => r.id);
  }

  listForgetEvents(): { principal: string; at_ms: number }[] {
    return this.db.prepare('SELECT principal, at_ms FROM forget_events ORDER BY rowid').all() as { principal: string; at_ms: number }[];
  }

  recordForgetEvent(principal: string, atMs: number): void {
    this.db.prepare('INSERT INTO forget_events (principal, at_ms) VALUES (?, ?)').run(principal, atMs);
  }

  countForgetEvents(principal: string, sinceMs: number): number {
    return (this.db.prepare('SELECT COUNT(*) AS n FROM forget_events WHERE principal = ? AND at_ms > ?').get(principal, sinceMs) as { n: number }).n;
  }

  // ---- rate limit ---------------------------------------------------------

  /** Counts one call in the principal's current window. Returns 0 if allowed, else the seconds to wait. */
  hitRate(principal: string, nowMs: number, windowMs: number, limit: number): number {
    return this.tx(() => {
      const row = this.db.prepare('SELECT window_start_ms, count FROM rate WHERE principal = ?').get(principal) as { window_start_ms: number; count: number } | undefined;
      if (!row || nowMs - row.window_start_ms >= windowMs) {
        this.db.prepare('INSERT INTO rate (principal, window_start_ms, count) VALUES (?, ?, 1) ON CONFLICT (principal) DO UPDATE SET window_start_ms = excluded.window_start_ms, count = 1').run(principal, nowMs);
        return 0;
      }
      if (row.count >= limit) return Math.max(1, Math.ceil((row.window_start_ms + windowMs - nowMs) / 1000));
      this.db.prepare('UPDATE rate SET count = count + 1 WHERE principal = ?').run(principal);
      return 0;
    });
  }

  // ---- audit log ----------------------------------------------------------

  appendAudit(entry: Omit<AuditEntry, 'seq' | 'at'>, atMs: number): void {
    const { principal, ...rest } = entry;
    this.tx(() => {
      // AUTOINCREMENT never reuses a seq, so binding the blob to at_ms and principal is enough.
      this.db.prepare('INSERT INTO audit (at_ms, principal, sealed) VALUES (?, ?, ?)').run(atMs, principal, seal(this.keys.record, `audit:${atMs}:${principal}`, rest));
      // Nearly everything the node does is logged: this is where the time it has seen is kept up.
      this.noteClock(atMs);
    });
  }

  listAudit(opts: { limit?: number; principal?: string; sinceMs?: number } = {}): AuditEntry[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (opts.principal) { where.push('principal = ?'); params.push(opts.principal); }
    if (opts.sinceMs !== undefined) { where.push('at_ms >= ?'); params.push(opts.sinceMs); }
    const sql = `SELECT seq, at_ms, principal, sealed FROM audit ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY seq DESC LIMIT ?`;
    const rows = this.db.prepare(sql).all(...params, opts.limit ?? 100) as { seq: number; at_ms: number; principal: string; sealed: Uint8Array }[];
    return rows.map((r) => ({ seq: r.seq, at: timestamp(r.at_ms), principal: r.principal, ...open<Omit<AuditEntry, 'seq' | 'at' | 'principal'>>(this.keys.record, `audit:${r.at_ms}:${r.principal}`, r.sealed) }));
  }

  /** The whole audit log, oldest first. For backups. */
  allAudit(): AuditEntry[] {
    const rows = this.db.prepare('SELECT seq, at_ms, principal, sealed FROM audit ORDER BY seq').all() as { seq: number; at_ms: number; principal: string; sealed: Uint8Array }[];
    return rows.map((r) => ({ seq: r.seq, at: timestamp(r.at_ms), principal: r.principal, ...open<Omit<AuditEntry, 'seq' | 'at' | 'principal'>>(this.keys.record, `audit:${r.at_ms}:${r.principal}`, r.sealed) }));
  }

  pruneAudit(beforeMs: number): number {
    return Number(this.db.prepare('DELETE FROM audit WHERE at_ms < ?').run(beforeMs).changes);
  }
}
