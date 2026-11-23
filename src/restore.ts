// Planning a restore (spec 7.3 "Moving the home node", 10.3 "Restoring").
//
// A restore has two steps, and this file is the first one. From the backup
// folder, the recovery key and the owner's choices it works out a PLAN: which
// backup is restored, what newer backups make it forget, remove or narrow,
// which devices are reconnected, told `unpaired`, to be paired again, or
// flagged. Nothing is written. The owner reviews the plan; `restoreNode` in
// app.ts then applies exactly that plan (it is recomputed and compared by its
// token, so a folder that changed in between is noticed).
//
// Rules that keep a restore safe even when a backup was written by someone
// who stole the old node (spec 13.1, "Stolen home node"):
//
//   - a header counts only if the identity key signed its `seq`;
//   - what newer backups say is only ever used to remove or narrow, never to add;
//   - a device's newer keys are taken only along `key_update` objects the
//     device itself signed;
//   - what backups under the stolen certificate would remove is shown first,
//     and the owner may leave any of it out.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  type ArchivePrincipal, type BackupArchive, BackupError, type BackupFile, compareBackups, decodeBackup, EXT_KEY, headerIsSigned, type NodeExt, OldBackupFormatError,
  readBackupHeader, scanBackupFolder,
} from './backup.ts';
import { b64u, blake2b, sodium } from './crypto.ts';
import { type Identity, type RecoveryKeys, withRecoveryKey } from './identity.ts';
import { certificateOf } from './link/restore.ts';
import { canonical, type Grant, type Memory, timestamp, type Tombstone, tombstoneOf } from './model.ts';
import { rank } from './taxonomy.ts';
import { validateWith } from './validate.ts';
import { coveredBytes, publicKeyFrom, verifyBytes } from './wire/signed.ts';

/** What the owner decides. Everything is optional: without choices the newest backup is restored as it is. */
export interface RestoreChoices {
  /** The backup to restore, by path. Default: the newest, or after a theft the newest under an earlier certificate. */
  backup?: string;
  /** Backups to leave out altogether, by path: neither restored nor carried over. */
  exclude?: string[];
  /** The old node was stolen: every backup under its certificate may have been written by the thief. */
  stolen?: boolean;
  /** Ids of memories, grants or principals whose removal only backups under the stolen certificate record, and that the owner leaves out. */
  keep?: string[];
  /** Devices and maker clouds the owner does not want reconnected. Each gets the new certificate and `unpaired`. */
  removeDevices?: string[];
}

export interface PlanBackup {
  path: string;
  seq: number;
  created_at: string;
  bytes: number;
  /** chosen: the one restored. newer: carried over. older: not used. excluded: left out by the owner. */
  role: 'chosen' | 'newer' | 'older' | 'excluded';
  under_stolen_certificate: boolean;
  /** Whether it could be decrypted and checked. Null if it was not read. */
  readable: boolean | null;
}

/** One thing a newer backup records and the restore carries over. It only ever removes or narrows (spec 10.3). */
export interface CarryItem {
  kind: 'memory' | 'grant' | 'principal';
  id: string;
  /** memory: forget, delete. grant: remove, narrow. principal: remove, unpair, stricter. */
  action: 'forget' | 'delete' | 'remove' | 'narrow' | 'unpair' | 'stricter';
  /** What it is, for the owner: a memory's category and content, a grant's category, a principal's name. */
  label: string;
  detail?: string;
  /** The backups that record it. */
  from: string[];
  /** True if only backups under the stolen certificate record it. The owner may then leave it out. */
  optional: boolean;
  /** True if the owner left it out. */
  kept: boolean;
}

export interface PlanDevice {
  id: string;
  name: string;
  kind: 'device' | 'cloud';
  maker: string;
  model: string;
  /** When it was paired. */
  paired_at: string;
  /** When the node that wrote the backup last heard from it, if the backup says. */
  last_heard_at: string | null;
}

export interface RestorePlan {
  /** Identifies this exact plan. `restoreNode` applies a plan only if it still comes out the same. */
  token: string;
  folder: string;
  user_id: string;
  chosen: { path: string; seq: number; created_at: string };
  /** The newest backup that is not excluded: changes made after it are lost (spec 10.3, "What a restore can still lose"). */
  newest: { path: string; seq: number; created_at: string };
  /** Every backup of this identity whose header the identity signed, oldest first. */
  backups: PlanBackup[];
  /** Files that look like backups of this identity but are not used, and why. */
  ignored: { path: string; reason: 'bad_signature' | 'old_format' }[];
  /** Set when the owner said the old node was stolen. */
  stolen?: { seq: number; earlier_certificate: boolean };
  /** Newer backups that could not be decrypted or checked. What they record is NOT carried over; the owner must confirm. */
  unreadable: { path: string; seq: number; created_at: string; problem: string }[];
  carry_over: CarryItem[];
  devices: {
    /** Get the new certificate and a snapshot. */
    reconnect: PlanDevice[];
    /** Get the new certificate and `unpaired`, and no snapshot. */
    unpair: (PlanDevice & { reason: 'removed_by_owner' | 'unpaired_before' | 'removed_in_newer_backup' })[];
    /** Paired after the chosen backup was written. They are not restored: the owner pairs them again. */
    pair_again: Omit<PlanDevice, 'last_heard_at'>[];
    /** Their keys or inbox differ between backups without a key update the device signed. The keys of the chosen backup are used. */
    flagged: { id: string; name: string; reason: string }[];
  };
  /** What the restored node will hold. */
  counts: { memories: number; tombstones: number; agents: number; devices: number; grants: number; audit: number };
}

/** A plan together with what applying it needs. Only valid while the recovery key is open. */
export interface PreparedRestore {
  plan: RestorePlan;
  /** The chosen backup's archive after carry-over and the owner's choices. */
  archive: BackupArchive;
  /** The highest seq among all backups in the folder whose seq_sig verifies (spec 7.3, "Choosing seq"). */
  previousSeq: number;
  /** Devices that get the new certificate and `unpaired`. */
  unpair: string[];
}

interface Read {
  file: BackupFile;
  archive: BackupArchive;
  /** Written under the certificate the owner says was stolen. */
  stolen: boolean;
}

type AnyMemory = Memory | Tombstone;
type DeviceKeys = { sign_pk: string; enc_pk: string; inbox: string };

const same = (a: string, b: string): boolean => resolve(a) === resolve(b);

function devicePrincipal(p: ArchivePrincipal): boolean {
  return p.kind !== 'agent';
}

function keysOf(p: ArchivePrincipal): DeviceKeys {
  return { sign_pk: String(p.sign_pk), enc_pk: String(p.enc_pk), inbox: String(p.inbox) };
}

function sameKeys(a: DeviceKeys, b: DeviceKeys): boolean {
  return a.sign_pk === b.sign_pk && a.enc_pk === b.enc_pk && a.inbox === b.inbox;
}

/**
 * Whether signed `key_update` objects lead from one set of device keys to
 * another (spec 7.6, 10.3). Each update is signed by the signing key before
 * it (`sig_old`) and by the one it introduces (`sig_new`), over the object
 * without the two signatures. Updates from before `from` are skipped; once
 * the chain has started, every further update must continue it. Nobody but
 * the device can make these signatures.
 */
export function keyUpdatesLead(deviceId: string, from: DeviceKeys, updates: readonly unknown[], to: DeviceKeys): boolean {
  let current = from;
  let started = false;
  for (const raw of updates) {
    if (validateWith('identity.schema.json#/$defs/keyUpdate', raw) !== undefined) return false;
    const u = raw as { device_id: string; sign_pk: string; enc_pk: string; inbox?: string };
    if (u.device_id !== deviceId) return false;
    const oldPk = publicKeyFrom(current.sign_pk);
    const newPk = publicKeyFrom(u.sign_pk);
    const covered = coveredBytes(raw as Record<string, unknown>, ['sig_old', 'sig_new']);
    const follows = oldPk !== undefined && newPk !== undefined
      && verifyBytes(covered, (raw as { sig_old: unknown }).sig_old, oldPk) && verifyBytes(covered, (raw as { sig_new: unknown }).sig_new, newPk);
    if (!follows) {
      if (started) return false;
      continue;
    }
    started = true;
    current = { sign_pk: u.sign_pk, enc_pk: u.enc_pk, inbox: u.inbox ?? current.inbox };
  }
  return started && sameKeys(current, to);
}

function ownExt(archive: BackupArchive): NodeExt | undefined {
  const ext = archive.ext?.[EXT_KEY] as Partial<NodeExt> | undefined;
  return ext?.state_version === 2 && typeof ext.memories === 'object' && ext.memories !== null ? (ext as NodeExt) : undefined;
}

/**
 * Whether `newer` still holds, as a live memory, a later version of the same
 * memory as `m`. Then `m` is missing from `newer` because it was replaced and
 * dropped from the history, not because it was forgotten (spec 10.3): a
 * forgotten memory leaves no live version behind (spec 3.5).
 *
 * "The same memory" is decided two ways: by the lineage this implementation
 * records for each id, where both backups have it, and by following
 * `supersedes` from the later version back to `m`, through every backup read.
 */
function laterVersionHeld(m: Memory, chosen: BackupArchive, newer: BackupArchive, supersedes: Map<string, string>): boolean {
  const lineage = ownExt(chosen)?.memories[m.id]?.lineage;
  const newerExt = ownExt(newer);
  for (const other of newer.memories) {
    if (other.status === 'forgotten' || other.version <= m.version) continue;
    if (lineage !== undefined && newerExt?.memories[other.id]?.lineage === lineage) return true;
    let at: string | undefined = other.id;
    for (let hops = 0; at !== undefined && hops < 10_000; hops++) {
      at = supersedes.get(at);
      if (at === m.id) return true;
    }
  }
  return false;
}

/** The narrower of two versions of one grant, field by field (spec 10.3), or undefined if it counts as removed. */
function narrower(mine: Grant, theirs: Grant): Grant | undefined {
  // Ids are never reused, so another category filter or another principal is not the grant the owner gave here.
  if (mine.category !== theirs.category || mine.principal !== theirs.principal) return undefined;
  const actions = mine.actions.filter((a) => theirs.actions.includes(a));
  if (actions.length === 0) return undefined;
  const earlier = mine.expires_at === null ? theirs.expires_at : theirs.expires_at === null ? mine.expires_at
    : Date.parse(theirs.expires_at) < Date.parse(mine.expires_at) ? theirs.expires_at : mine.expires_at;
  return {
    ...mine,
    actions,
    max_sensitivity: rank(theirs.max_sensitivity) < rank(mine.max_sensitivity) ? theirs.max_sensitivity : mine.max_sensitivity,
    auto_accept_up_to: rank(theirs.auto_accept_up_to) < rank(mine.auto_accept_up_to) ? theirs.auto_accept_up_to : mine.auto_accept_up_to,
    expires_at: earlier,
  };
}

interface MemoryEffect { remove: boolean; from: string[] }
interface GrantEffect { grant: Grant | undefined; from: string[] }
interface PrincipalEffect { remove: boolean; unpaired_at?: string; always_ask: boolean; confirm_off: boolean; keys?: DeviceKeys; key_updates?: Record<string, unknown>[]; from: string[] }

function memoryEffect(m: Memory, chosen: BackupArchive, sources: Read[], supersedes: Map<string, string>): MemoryEffect {
  const from: string[] = [];
  for (const s of sources) {
    const there = s.archive.memories.find((x) => x.id === m.id);
    if (there ? there.status === 'forgotten' : !laterVersionHeld(m, chosen, s.archive, supersedes)) from.push(s.file.path);
  }
  return { remove: from.length > 0, from };
}

function grantEffect(g: Grant, sources: Read[]): GrantEffect {
  let grant: Grant | undefined = g;
  const from: string[] = [];
  for (const s of sources) {
    if (!grant) break;
    const there: Grant | undefined = s.archive.grants.find((x) => x.id === g.id);
    const next: Grant | undefined = there ? narrower(grant, there) : undefined;
    if (!next || canonical(next) !== canonical(grant)) from.push(s.file.path);
    grant = next;
  }
  return { grant, from };
}

function principalEffect(p: ArchivePrincipal, sources: Read[]): PrincipalEffect {
  const effect: PrincipalEffect = { remove: false, always_ask: p.always_ask === true, confirm_off: p.confirm_in_conversation === false, ...(p.unpaired_at !== undefined && { unpaired_at: p.unpaired_at }), from: [] };
  let keys = devicePrincipal(p) ? keysOf(p) : undefined;
  for (const s of sources) {
    const there = s.archive.principals.find((x) => x.id === p.id);
    if (!there || there.kind !== p.kind) {
      effect.remove = true;
      effect.from.push(s.file.path);
      break;
    }
    let changed = false;
    if (there.unpaired_at !== undefined && (effect.unpaired_at === undefined || Date.parse(there.unpaired_at) < Date.parse(effect.unpaired_at))) {
      effect.unpaired_at = there.unpaired_at;
      changed = true;
    }
    // Only the stricter of the owner's two settings carries over.
    if (there.always_ask === true && !effect.always_ask) { effect.always_ask = true; changed = true; }
    if (there.confirm_in_conversation === false && !effect.confirm_off) { effect.confirm_off = true; changed = true; }
    if (keys && !sameKeys(keys, keysOf(there)) && keyUpdatesLead(p.id, keys, there.key_updates ?? [], keysOf(there))) {
      keys = keysOf(there);
      effect.keys = keys;
      effect.key_updates = there.key_updates;
    }
    if (changed) effect.from.push(s.file.path);
  }
  return effect;
}

function describeMemory(m: AnyMemory): { label: string; detail?: string } {
  const slot = m.key !== undefined ? `#${m.key}` : '';
  return { label: `${m.category}${slot}`, ...('content' in m && { detail: m.content }) };
}

function planDevice(p: ArchivePrincipal, lastSeen: Record<string, string> | undefined): PlanDevice {
  return { id: p.id, name: p.name, kind: p.kind as 'device' | 'cloud', maker: String(p.maker ?? 'Unknown'), model: String(p.model ?? 'Unknown'), paired_at: p.created_at, last_heard_at: lastSeen?.[p.id] ?? null };
}

/** Decrypts one backup and checks everything a restore relies on. Throws BackupError with the reason. */
function readBackup(file: BackupFile, keys: RecoveryKeys): BackupArchive {
  const key = keys.backupKey(file.header.seq);
  try {
    const { header, archive } = decodeBackup(readFileSync(file.path), key);
    // The header that was listed is the one that is authenticated with the stream: it must not have changed since.
    if (canonical(header) !== canonical(file.header)) throw new BackupError('The backup changed while it was being read.');
    if (!certificateOf(archive, keys.identity.identity_pk)) throw new BackupError('The node certificate in this backup was not signed by your identity.');
    return archive;
  } finally {
    sodium.memzero(key);
  }
}

/** The folder a restore works in, and the file the owner pointed at, if it was a file. */
function locate(source: string): { folder: string; file?: string } {
  const path = resolve(source);
  if (!existsSync(path)) throw new BackupError(`No such file or folder: ${path}`);
  return statSync(path).isDirectory() ? { folder: path } : { folder: dirname(path), file: path };
}

/** The backups in a folder (or the one file), by what their headers say. Needs no key and verifies nothing. For picking a folder. */
export function scanForRestore(source: string): { folder: string; backups: { path: string; seq: number; created_at: string; user_id: string; bytes: number }[]; old_format: string[] } {
  const { folder, file } = locate(source);
  if (file) {
    // Read the one file strictly, so that the owner is told why it cannot be used.
    const bytes = readFileSync(file);
    const { header } = readBackupHeader(bytes);
    return { folder, backups: [{ path: file, seq: header.seq, created_at: header.created_at, user_id: `usr_${header.fp}`, bytes: bytes.length }], old_format: [] };
  }
  const { backups, old } = scanBackupFolder(folder);
  return {
    folder,
    backups: backups.map((b) => ({ path: b.path, seq: b.header.seq, created_at: b.header.created_at, user_id: `usr_${b.header.fp}`, bytes: b.bytes })).reverse(),
    old_format: old.map((o) => o.path),
  };
}

/**
 * Works out the plan and hands it, with what applying it needs, to `fn`,
 * while the recovery key is open. The key and everything derived from it are
 * erased when `fn` returns.
 */
export function prepareRestore<T>(source: string, recoveryKey: string, choices: RestoreChoices, fn: (prepared: PreparedRestore, keys: RecoveryKeys) => T): T {
  const { folder, file } = locate(source);
  // Pointing at one file is the same as picking it in its folder.
  if (file) readBackupHeader(readFileSync(file));
  return withRecoveryKey(recoveryKey, (keys) => fn(prepare(folder, file, keys, choices), keys));
}

/** The plan alone, for the owner to review (spec 10.3). */
export function planRestore(source: string, recoveryKey: string, choices: RestoreChoices = {}): RestorePlan {
  return prepareRestore(source, recoveryKey, choices, (prepared) => prepared.plan);
}

function prepare(folder: string, pointedAt: string | undefined, keys: RecoveryKeys, choices: RestoreChoices): PreparedRestore {
  const identity: Identity = keys.identity;
  const scanned = scanBackupFolder(folder);
  const mine = scanned.backups.filter((b) => b.header.fp === identity.fingerprint);
  // The fingerprint is checked before anything is decrypted, which also catches a mistyped recovery key (spec 7.3, step 2).
  if (mine.length === 0) {
    const oldOnly = scanned.old.some((o) => o.fp === identity.fingerprint);
    if (oldOnly) throw new OldBackupFormatError();
    throw new BackupError(scanned.backups.length > 0
      ? 'This recovery key does not belong to this backup. Check it for typos, or pick the backup of the right identity.'
      : `There is no PAI backup in ${folder}.`);
  }
  // A header whose seq_sig fails is ignored: it is neither offered, nor carried over, nor counted for the next seq.
  const signed = mine.filter((b) => headerIsSigned(b.header, identity)).sort(compareBackups);
  const ignored: RestorePlan['ignored'] = [
    ...mine.filter((b) => !headerIsSigned(b.header, identity)).map((b) => ({ path: b.path, reason: 'bad_signature' as const })),
    ...scanned.old.filter((o) => o.fp === identity.fingerprint).map((o) => ({ path: o.path, reason: 'old_format' as const })),
  ];
  if (signed.length === 0) throw new BackupError('No backup here carries a certificate number signed by your identity. Such files are ignored: anyone who can write to the folder could have made them.');
  const previousSeq = Math.max(...signed.map((b) => b.header.seq));

  const excludePaths = choices.exclude ?? [];
  for (const path of excludePaths) {
    if (!signed.some((b) => same(b.path, path))) throw new BackupError(`Cannot exclude ${path}: it is not one of your backups in this folder.`);
  }
  const excluded = (b: BackupFile): boolean => excludePaths.some((path) => same(path, b.path));
  const usable = signed.filter((b) => !excluded(b));
  if (usable.length === 0) throw new BackupError('Every backup is excluded. Leave at least one to restore.');

  // After a theft, the stolen node is the one that held the newest certificate (see SPEC-QUESTIONS in the report).
  const stolenSeq = choices.stolen ? previousSeq : undefined;
  const underStolen = (b: BackupFile): boolean => stolenSeq !== undefined && b.header.seq === stolenSeq;
  const earlier = usable.filter((b) => !underStolen(b));

  const wanted = choices.backup ?? pointedAt;
  let chosen: BackupFile;
  if (wanted !== undefined) {
    const found = signed.find((b) => same(b.path, wanted));
    if (!found) {
      if (ignored.some((i) => same(i.path, wanted) && i.reason === 'old_format')) throw new OldBackupFormatError();
      if (ignored.some((i) => same(i.path, wanted))) throw new BackupError('The certificate number in this backup\'s header was not signed by your identity. Such a file is ignored: anyone who can write to the folder could have made it.');
      throw new BackupError(scanned.backups.some((b) => same(b.path, wanted))
        ? 'This recovery key does not belong to this backup. Check it for typos, or pick the backup of the right identity.'
        : `${wanted} is not a PAI backup in ${folder}.`);
    }
    if (excluded(found)) throw new BackupError('The backup to restore is also excluded. Pick one or the other.');
    chosen = found;
  } else {
    // The newest is the default. After a theft: the newest under an earlier certificate, if there is one (spec 10.3).
    // A header can be copied from a real backup onto a file that holds nothing, with any date (seq_sig does not
    // cover the date). So the default is the newest candidate that can actually be read; the ones passed over
    // stay in the plan as newer backups that cannot be read, which the owner has to confirm.
    const candidates = stolenSeq !== undefined && earlier.length > 0 ? earlier : usable;
    let found: BackupFile | undefined;
    let firstProblem: unknown;
    for (let i = candidates.length - 1; i >= 0 && !found; i--) {
      try {
        readBackup(candidates[i], keys);
        found = candidates[i];
      } catch (err) {
        if (!(err instanceof BackupError)) throw err;
        firstProblem ??= err;
      }
    }
    if (!found) throw firstProblem;
    chosen = found;
  }

  const position = usable.indexOf(chosen);
  const newerFiles = usable.slice(position + 1);
  const olderFiles = usable.slice(0, position);
  const chosenRead: Read = { file: chosen, archive: readBackup(chosen, keys), stolen: underStolen(chosen) };

  const readable = new Map<string, boolean | null>(signed.map((b) => [b.path, null]));
  readable.set(chosen.path, true);
  const newer: Read[] = [];
  const unreadable: RestorePlan['unreadable'] = [];
  for (const f of newerFiles) {
    try {
      newer.push({ file: f, archive: readBackup(f, keys), stolen: underStolen(f) });
      readable.set(f.path, true);
    } catch (err) {
      if (!(err instanceof BackupError)) throw err;
      readable.set(f.path, false);
      unreadable.push({ path: f.path, seq: f.header.seq, created_at: f.header.created_at, problem: err.message });
    }
  }
  // After a theft the earlier backups are read too, only to compare device keys (below). One that cannot be read is no obstacle.
  const older: Read[] = [];
  if (stolenSeq !== undefined) {
    for (const f of olderFiles) {
      try {
        older.push({ file: f, archive: readBackup(f, keys), stolen: underStolen(f) });
        readable.set(f.path, true);
      } catch (err) {
        if (!(err instanceof BackupError)) throw err;
        readable.set(f.path, false);
      }
    }
  }

  // ---- carry-over (spec 10.3, "Forgetting survives a restore") ---------------------------------

  const trusted = newer.filter((r) => !r.stolen);
  const keep = new Set(choices.keep ?? []);
  const keptIds = new Set<string>();
  const carry: CarryItem[] = [];
  const supersedes = new Map<string, string>();
  for (const r of [chosenRead, ...newer, ...older]) {
    for (const m of r.archive.memories) if ('supersedes' in m && m.supersedes !== undefined) supersedes.set(m.id, m.supersedes);
  }
  /**
   * What newer backups record is applied in full, unless only backups under
   * the stolen certificate record it and the owner left it out: then only
   * what the other backups record is applied.
   */
  const decide = <E>(id: string, all: E, fromTrusted: E, equal: (a: E, b: E) => boolean): { effect: E; optional: boolean; kept: boolean } => {
    const optional = !equal(all, fromTrusted);
    const kept = optional && keep.has(id);
    if (kept) keptIds.add(id);
    return { effect: kept ? fromTrusted : all, optional, kept };
  };
  const now = timestamp(Date.now());
  const archive: BackupArchive = structuredClone(chosenRead.archive);

  // Principals first: a removed principal takes its grants with it.
  const unpair = new Map<string, 'removed_by_owner' | 'unpaired_before' | 'removed_in_newer_backup'>();
  const removedPrincipals = new Set<string>();
  /** Principals only the stolen node's backups dropped, and that the owner keeps. */
  const keptPrincipals = new Set<string>();
  const flagged: RestorePlan['devices']['flagged'] = [];
  archive.principals = archive.principals.flatMap((p): ArchivePrincipal[] => {
    const all = principalEffect(p, newer);
    const d = decide(p.id, all, principalEffect(p, trusted), (a, b) => canonical({ ...a, from: [] }) === canonical({ ...b, from: [] }));
    const e = d.effect;
    const name = `${p.name} (${p.kind})`;
    if (all.remove) carry.push({ kind: 'principal', id: p.id, action: 'remove', label: name, from: all.from, optional: d.optional, kept: d.kept });
    else if (all.unpaired_at !== undefined && p.unpaired_at === undefined) carry.push({ kind: 'principal', id: p.id, action: 'unpair', label: name, from: all.from, optional: d.optional, kept: d.kept });
    else if ((all.always_ask && p.always_ask !== true) || (all.confirm_off && p.confirm_in_conversation !== false)) {
      carry.push({ kind: 'principal', id: p.id, action: 'stricter', label: name, detail: [all.always_ask && p.always_ask !== true ? 'always ask' : '', all.confirm_off && p.confirm_in_conversation !== false ? 'no confirming in the conversation' : ''].filter(Boolean).join(', '), from: all.from, optional: d.optional, kept: d.kept });
    }
    if (devicePrincipal(p)) {
      // Keys that differ in another backup, with no chain of key updates the device signed: the chosen backup's keys stay.
      // Walked in order, as the keys were taken: each backup is compared with the keys reached so far.
      let reached = keysOf(p);
      for (const r of newer) {
        const there = r.archive.principals.find((x) => x.id === p.id);
        if (!there || !devicePrincipal(there) || sameKeys(reached, keysOf(there))) continue;
        if (keyUpdatesLead(p.id, reached, there.key_updates ?? [], keysOf(there))) {
          reached = keysOf(there);
          continue;
        }
        flagged.push({ id: p.id, name: p.name, reason: `Its keys or inbox differ in the newer backup of ${r.file.header.created_at}, with no key update signed by the device. Those keys are not taken; if it does not reconnect, pair it again.` });
        break;
      }
      for (const r of older) {
        const there = r.archive.principals.find((x) => x.id === p.id);
        if (there && devicePrincipal(there) && !sameKeys(keysOf(there), keysOf(p)) && !keyUpdatesLead(p.id, keysOf(there), p.key_updates ?? [], keysOf(p))) {
          flagged.push({ id: p.id, name: p.name, reason: `Its keys or inbox differ from the earlier backup of ${r.file.header.created_at}, with no key update signed by the device. Check that this is your device before you let it reconnect.` });
          break;
        }
      }
    }
    if (all.remove && !e.remove) keptPrincipals.add(p.id);
    if (e.remove) {
      removedPrincipals.add(p.id);
      // A device a newer backup no longer holds was unpaired there. It is told once more, in case it never heard.
      if (!devicePrincipal(p)) return [];
      unpair.set(p.id, 'removed_in_newer_backup');
      return [p];
    }
    const next: ArchivePrincipal = { ...p, always_ask: e.always_ask, ...(e.confirm_off && { confirm_in_conversation: false }), ...(e.unpaired_at !== undefined && { unpaired_at: e.unpaired_at }) };
    if (e.keys) Object.assign(next, e.keys, { key_updates: e.key_updates });
    if (devicePrincipal(next) && next.unpaired_at !== undefined) unpair.set(p.id, 'unpaired_before');
    return [next];
  });
  for (const id of choices.removeDevices ?? []) {
    const p = archive.principals.find((x) => x.id === id);
    if (!p || !devicePrincipal(p)) throw new BackupError(`Cannot remove "${id}": the backup holds no device or maker cloud with this id.`);
    if (!unpair.has(id)) unpair.set(id, 'removed_by_owner');
  }

  archive.grants = archive.grants.flatMap((g): Grant[] => {
    // Unpairing deletes a device's grants at once (spec 7.6).
    if (removedPrincipals.has(g.principal) || unpair.has(g.principal)) return [];
    // A backup that dropped a principal dropped its grants with it. Where the owner keeps the principal
    // against such a backup, that backup's silence about the grants is the same removal, and is left out with it.
    const sources = keptPrincipals.has(g.principal) ? newer.filter((r) => !r.stolen || r.archive.principals.some((p) => p.id === g.principal)) : newer;
    const all = grantEffect(g, sources);
    if (all.from.length === 0) return [g];
    const d = decide(g.id, all, grantEffect(g, trusted), (a, b) => canonical(a.grant ?? null) === canonical(b.grant ?? null));
    const holder = archive.principals.find((p) => p.id === g.principal)?.name ?? g.principal;
    const label = `${g.category} for ${holder}`;
    if (!all.grant) carry.push({ kind: 'grant', id: g.id, action: 'remove', label, from: all.from, optional: d.optional, kept: d.kept });
    else {
      const changes = [
        all.grant.actions.length !== g.actions.length ? `actions: ${all.grant.actions.join(', ')}` : '',
        all.grant.max_sensitivity !== g.max_sensitivity ? `reads up to ${all.grant.max_sensitivity}` : '',
        all.grant.auto_accept_up_to !== g.auto_accept_up_to ? `auto-accepts up to ${all.grant.auto_accept_up_to}` : '',
        all.grant.expires_at !== g.expires_at ? `ends ${all.grant.expires_at}` : '',
      ].filter(Boolean).join('; ');
      carry.push({ kind: 'grant', id: g.id, action: 'narrow', label, detail: changes, from: all.from, optional: d.optional, kept: d.kept });
    }
    return d.effect.grant ? [d.effect.grant] : [];
  });

  const deletedMemories = new Set<string>();
  const forgottenMemories = new Set<string>();
  archive.memories = archive.memories.flatMap((m): AnyMemory[] => {
    if (m.status === 'forgotten') return [m];
    const all = memoryEffect(m, chosenRead.archive, newer, supersedes);
    if (!all.remove) return [m];
    const d = decide(m.id, all, memoryEffect(m, chosenRead.archive, trusted, supersedes), (a, b) => a.remove === b.remove);
    // Accepted or superseded: forgotten, leaving a tombstone. Pending or quarantined: deleted (spec 10.3).
    const waiting = m.status === 'pending' || m.status === 'quarantined';
    carry.push({ kind: 'memory', id: m.id, action: waiting ? 'delete' : 'forget', ...describeMemory(m), from: all.from, optional: d.optional, kept: d.kept });
    if (!d.effect.remove) return [m];
    if (waiting) {
      deletedMemories.add(m.id);
      return [];
    }
    forgottenMemories.add(m.id);
    return [tombstoneOf(m, now)];
  });

  for (const id of keep) {
    if (!keptIds.has(id)) throw new BackupError(`"${id}" cannot be left out: it is not something that only backups under the stolen certificate would remove or narrow.`);
  }

  // This implementation's own state follows what was removed.
  const ext = ownExt(archive);
  if (ext) {
    for (const id of deletedMemories) delete ext.memories[id];
    for (const id of forgottenMemories) if (ext.memories[id]) delete ext.memories[id].internal;
    const goneMemory = (id: string): boolean => deletedMemories.has(id) || forgottenMemories.has(id);
    ext.forget_requests = (ext.forget_requests ?? []).filter((r) => !goneMemory(r.memory_id) && !removedPrincipals.has(r.principal) && !unpair.has(r.principal));
  }

  // ---- devices (spec 10.3, "Checking devices") ---------------------------------------------------

  const lastSeen = ownExt(chosenRead.archive)?.device_last_seen;
  const devices = archive.principals.filter(devicePrincipal);
  const pairAgain: RestorePlan['devices']['pair_again'] = [];
  const newestNewer = newer.at(-1);
  if (newestNewer) {
    for (const p of newestNewer.archive.principals) {
      if (devicePrincipal(p) && p.unpaired_at === undefined && !chosenRead.archive.principals.some((x) => x.id === p.id)) {
        const { last_heard_at: _last, ...device } = planDevice(p, undefined);
        pairAgain.push(device);
      }
    }
  }

  const describe = (b: BackupFile): { path: string; seq: number; created_at: string } => ({ path: b.path, seq: b.header.seq, created_at: b.header.created_at });
  const withoutToken: Omit<RestorePlan, 'token'> = {
    folder,
    user_id: identity.user_id,
    chosen: describe(chosen),
    newest: describe(usable.at(-1)!),
    backups: signed.map((b) => ({
      ...describe(b), bytes: b.bytes,
      role: excluded(b) ? 'excluded' as const : b === chosen ? 'chosen' as const : newerFiles.includes(b) ? 'newer' as const : 'older' as const,
      under_stolen_certificate: underStolen(b), readable: readable.get(b.path) ?? null,
    })),
    ignored,
    ...(stolenSeq !== undefined && { stolen: { seq: stolenSeq, earlier_certificate: earlier.length > 0 } }),
    unreadable,
    carry_over: carry,
    devices: {
      reconnect: devices.filter((p) => !unpair.has(p.id)).map((p) => planDevice(p, lastSeen)),
      unpair: devices.filter((p) => unpair.has(p.id)).map((p) => ({ ...planDevice(p, lastSeen), reason: unpair.get(p.id)! })),
      pair_again: pairAgain,
      flagged,
    },
    counts: {
      memories: archive.memories.filter((m) => m.status !== 'forgotten').length,
      tombstones: archive.memories.filter((m) => m.status === 'forgotten').length,
      agents: archive.principals.filter((p) => !devicePrincipal(p)).length,
      devices: devices.filter((p) => !unpair.has(p.id)).length,
      grants: archive.grants.length,
      audit: archive.audit.length,
    },
  };
  // The token covers everything the owner was shown, and the sizes of the files it came from. The files are
  // read again when the plan is applied, and what is applied is the plan they give then: the token only
  // makes sure that this is still the plan the owner saw.
  const token = b64u(blake2b(canonical({ plan: withoutToken, sizes: signed.map((b) => [b.path, b.bytes]) })));
  return { plan: { token, ...withoutToken }, archive, previousSeq, unpair: [...unpair.keys()] };
}
