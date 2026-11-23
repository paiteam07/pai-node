// Operations the spec gives only to the owner, in the node's own interface:
// adding agents and grants (6.2, 7.5), the pending and quarantine queues (9.6),
// forgetting, history (3.6), export and import (chapter 10), and the audit log (6.7).
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { type BackupFile, backupFileName, type BackupHeader, backupOfNewerCertificate, buildArchive, checkArchive, encodeBackup, rotateBackups, signedBackups, writeBackupFile } from './backup.ts';
import { type BackupCredential, credentialForExisting, issueCertificate, type LinkConfig, setupRelay } from './certificate.ts';
import { b64u, blake2b, fromB64u, passphraseKey, PWHASH_MEMLIMIT, PWHASH_OPSLIMIT, randomBytes, sodium, utf8 } from './crypto.ts';
import { formatRecoveryKey, type Identity, type LegacyIdentitySecrets, openLegacySecrets, openRecoveryKey, withRecoveryKey } from './identity.ts';
import { ToolError } from './errors.ts';
import { AGENT_ID_RE, MEMORY_ID_RE, newId } from './ids.ts';
import { DEVICE_ID_RE } from './wire/types.ts';
import {
  type Action, type AuditEntry, type ForgetRequest, type Grant, isExpired, type Memory, type MemoryRecord, type Principal,
  slotName, timestamp, type Tombstone,
} from './model.ts';
import { LIMITS, type PaiNode, type ProposalInput, type ProposeResult } from './node.ts';
import { PROTOCOL_VERSION } from './protocol.ts';
import {
  type AutoAccept, categoryFloor, filterMatches, isKnownFilter, isRestrictedCategory, isValidCategory, maxSensitivity, parseFilter, rank,
  SENSITIVITIES, type Sensitivity, topSegment,
} from './taxonomy.ts';
import { checkArguments, registeredSlots, validateWith } from './validate.ts';

export class OwnerError extends Error {}

export interface GrantInput {
  category: string;
  actions: Action[];
  max_sensitivity?: Sensitivity;
  auto_accept_up_to?: AutoAccept;
  expires_at?: string | null;
}

/** Informative presets (spec 6.6). */
export const PRESETS: Record<string, GrantInput[]> = {
  general: ['profile.*', 'preference.*', 'schedule.*', 'goal.*', 'interest.*'].map((category) => ({ category, actions: ['read', 'propose'] })),
  work: ['profile.*', 'preference.*', 'schedule.*', 'goal.*', 'interest.*', 'work.*'].map((category) => ({ category, actions: ['read', 'propose'] })),
};

/** What every grant screen must state (spec 2.8, 6.4). */
export const GRANT_NOTICE = 'Whatever an agent reads from your memory enters that AI provider\'s context and is governed by that provider.';
/** What the export screen must state (spec 10.1). */
export const EXPORT_WARNING = 'This export is NOT encrypted. Anyone who can read the file can read your memory.';
/** What the node must tell the owner when it shows the recovery key (spec 7.2). */
export const RECOVERY_NOTICE = [
  'This is your recovery key. It is shown only this once.',
  'Write it down and keep it somewhere safe, away from this computer. Do not store it in a file here or send it to anyone.',
  'Anyone who has it can read your backups and take over your PAI identity. Without it, a backup cannot be restored.',
  'This computer does not keep it. You will be asked for it when you restore a backup, change the relay, or replace this node\'s keys.',
].join('\n');
/** What a node that has been replaced tells its owner (spec 2.2, 10.3). */
export const MOVED_NOTICE = 'Your PAI has moved to another machine: the backup folder holds a backup written under a newer node certificate than this one\'s. This node has stopped. It serves no assistants and no devices, and writes no more backups. Use the PAI on the other machine. If you did not move it, restore your newest backup there with your recovery key.';

/** Persisted once a node finds it has been replaced. It never goes back to serving. */
export interface Replaced {
  /** The `seq` of the newer certificate. */
  seq: number;
  own_seq: number;
  /** The backup that showed it. */
  file: string;
  noticed_at: string;
}
/** What the manual-bridge screen must state (spec 2.7, 10.4). */
export const BRIDGE_WARNING = 'A copy pasted into another assistant is outside PAI\'s control: grants, revocation and forgetting do not reach it.';

export interface ExportFile {
  format: 'pai-export';
  v: string;
  exported_at: string;
  memories: Memory[];
  history?: Memory[];
}

export interface SealedExportFile {
  format: 'pai-export-sealed';
  v: string;
  kdf: { alg: 'argon2id13'; salt: string; opslimit: number; memlimit: number };
  nonce: string;
  ct: string;
}

export interface ImportItemResult {
  original_id: string;
  category: string;
  result?: ProposeResult;
  error?: string;
}

const OWNER = 'user';
/** The additional data of a sealed export (spec 10.1). */
const SEALED_EXPORT_AD = 'pai-export-sealed/0.1';
const DAY = 24 * 60 * 60 * 1000;
/**
 * Argon2id cost of a sealed export (spec 10.1). A writer uses at least `minOpslimit` and
 * `minMemlimit` (64 MiB); this node's own values are above both. A reader may refuse more than
 * `maxOpslimit` or `maxMemlimit` (1 GiB), and this one does.
 */
export const SEALED_EXPORT_LIMITS = { minOpslimit: 2, minMemlimit: 67_108_864, maxOpslimit: 10, maxMemlimit: 1_073_741_824 } as const;

/**
 * The display name of an import's source (spec 10.2): "Import: " and the original source's name.
 * If the original is itself an import, its name already starts that way: the innermost original name
 * is kept, so prefixes never stack. A name longer than 64 characters is cut to 63 and "…".
 */
export function importSourceName(original: { kind: string; name: string }): string {
  let inner = original.name;
  if (original.kind === 'import') while (inner.startsWith('Import: ')) inner = inner.slice('Import: '.length);
  const chars = [...`Import: ${inner}`];
  return chars.length > 64 ? `${chars.slice(0, 63).join('')}…` : chars.join('');
}

export class Owner {
  readonly node: PaiNode;

  constructor(node: PaiNode) {
    this.node = node;
  }

  private get store() {
    return this.node.store;
  }

  private nowIso(): string {
    return timestamp(this.node.now());
  }

  // ---- agents and client keys (spec 7.5) ------------------------------------

  private newClientKey(): { key: string; hash: Uint8Array } {
    const key = `paik_${b64u(randomBytes(32))}`;
    return { key, hash: blake2b(utf8.encode(key)) };
  }

  /** Adds a local agent. The client key is returned once; the node keeps only its hash. */
  addAgent(name: string, grants: GrantInput[]): { principal: Principal; clientKey: string; grants: Grant[] } {
    const trimmed = name.trim();
    if (trimmed.length < 1 || trimmed.length > 64) throw new OwnerError('An agent name must be 1 to 64 characters.');
    const inputs = grants.map((g) => this.checkGrantInput(g));
    const { key, hash } = this.newClientKey();
    const principal: Principal = { id: newId('agt', this.node.now()), kind: 'agent', name: trimmed, created_at: this.nowIso(), always_ask: false, has_key: true };
    const created = this.store.tx(() => {
      this.store.putPrincipal(principal, hash);
      return inputs.map((g) => this.writeGrant(principal.id, g));
    });
    this.node.audit(OWNER, 'owner.agent.add', [], 'ok', { principal: principal.id, grants: created.length });
    return { principal, clientKey: key, grants: created };
  }

  private requireAgent(id: string): Principal {
    const p = AGENT_ID_RE.test(id) ? this.store.getPrincipal(id) : this.store.listPrincipals().find((x) => x.kind === 'agent' && x.name === id);
    if (!p || p.kind !== 'agent') throw new OwnerError(`No agent "${id}".`);
    return p;
  }

  /** An agent by id or name, or a paired device or maker cloud by id. Grants can belong to either. */
  private requirePrincipal(id: string): Principal {
    if (!DEVICE_ID_RE.test(id)) return this.requireAgent(id);
    const p = this.store.getPrincipal(id);
    // A device that has been unpaired holds no grants and gets none (spec 7.6): its record only waits for its acknowledgement.
    if (!p || p.unpaired) throw new OwnerError(`No device "${id}".`);
    return p;
  }

  listAgents(): Principal[] {
    return this.store.listPrincipals().filter((p) => p.kind === 'agent');
  }

  /** Paired devices and maker clouds (spec 6.1). One that was unpaired is not among them, even while its acknowledgement is awaited. */
  listDevices(): Principal[] {
    return this.store.listPrincipals().filter((p) => p.kind !== 'agent' && !p.unpaired);
  }

  /** Devices that were sent `unpaired` and have not acknowledged it yet (spec 7.6). */
  listUnpairedDevices(): Principal[] {
    return this.store.listPrincipals().filter((p) => p.kind !== 'agent' && p.unpaired !== undefined);
  }

  getAgent(idOrName: string): Principal {
    return this.requireAgent(idOrName);
  }

  renameAgent(idOrName: string, name: string): Principal {
    const p = this.requireAgent(idOrName);
    const trimmed = name.trim();
    if (trimmed.length < 1 || trimmed.length > 64) throw new OwnerError('An agent name must be 1 to 64 characters.');
    p.name = trimmed;
    this.store.putPrincipal(p);
    this.node.audit(OWNER, 'owner.agent.rename', [], 'ok', { principal: p.id });
    return p;
  }

  /** "Always ask": every proposal from this agent waits for the owner (spec 9.5). */
  setAlwaysAsk(idOrName: string, on: boolean): Principal {
    const p = this.requireAgent(idOrName);
    p.always_ask = on;
    this.store.putPrincipal(p);
    this.node.audit(OWNER, 'owner.agent.always_ask', [], on ? 'on' : 'off', { principal: p.id });
    return p;
  }

  /**
   * Turns in-conversation confirmation on or off for one agent (spec 5.2.5).
   * When off, its pending proposals and forget requests only go to the queue.
   */
  setConfirmInConversation(idOrName: string, on: boolean): Principal {
    const p = this.requireAgent(idOrName);
    p.confirm_in_conversation = on;
    this.store.putPrincipal(p);
    this.node.audit(OWNER, 'owner.agent.confirm_in_conversation', [], on ? 'on' : 'off', { principal: p.id });
    return p;
  }

  /** Replaces the client key. The old key stops working on the next request. */
  rotateKey(idOrName: string): { principal: Principal; clientKey: string } {
    const p = this.requireAgent(idOrName);
    const { key, hash } = this.newClientKey();
    p.has_key = true;
    this.store.putPrincipal(p, hash);
    this.node.audit(OWNER, 'owner.agent.rotate_key', [], 'ok', { principal: p.id });
    return { principal: p, clientKey: key };
  }

  /** Revokes the client key without removing the agent's grants or history. */
  revokeKey(idOrName: string): Principal {
    const p = this.requireAgent(idOrName);
    p.has_key = false;
    this.store.putPrincipal(p, null);
    this.node.audit(OWNER, 'owner.agent.revoke_key', [], 'ok', { principal: p.id });
    return p;
  }

  /** Removes the agent, its key and its grants. Memories it proposed stay, with their source. */
  removeAgent(idOrName: string): Principal {
    const p = this.requireAgent(idOrName);
    this.store.tx(() => this.store.deletePrincipal(p.id));
    this.node.audit(OWNER, 'owner.agent.remove', [], 'ok', { principal: p.id });
    return p;
  }

  // ---- grants (spec 6.2) ----------------------------------------------------

  checkGrantInput(input: GrantInput): Required<GrantInput> {
    const g: Required<GrantInput> = {
      category: input.category,
      actions: [...new Set(input.actions)],
      max_sensitivity: input.max_sensitivity ?? 'medium',
      auto_accept_up_to: input.auto_accept_up_to ?? 'medium',
      expires_at: input.expires_at ?? null,
    };
    if (!isKnownFilter(g.category)) throw new OwnerError(`"${g.category}" is not a category filter. Use a category path, a path followed by ".*", or "*".`);
    if (g.actions.length === 0 || g.actions.some((a) => !['read', 'propose', 'forget'].includes(a))) throw new OwnerError('Actions must be one or more of read, propose and forget.');
    if (!SENSITIVITIES.includes(g.max_sensitivity)) throw new OwnerError('max_sensitivity must be low, medium, high or restricted.');
    if (!['none', ...SENSITIVITIES].includes(g.auto_accept_up_to)) throw new OwnerError('auto_accept_up_to must be none, low, medium, high or restricted.');
    if (rank(g.auto_accept_up_to) >= rank('high')) {
      // The auto-accept exception: one exact path of at least two segments, no wildcard (spec 4.4, 6.2).
      const f = parseFilter(g.category);
      if (f.kind !== 'exact' || !f.path.includes('.')) {
        throw new OwnerError('Auto-accepting high or restricted memories is allowed only for one exact subcategory, such as health.sleep.');
      }
    }
    if (g.expires_at !== null && Number.isNaN(Date.parse(g.expires_at))) throw new OwnerError('expires_at must be an RFC 3339 date-time.');
    return g;
  }

  writeGrant(principal: string, g: Required<GrantInput>): Grant {
    const grant: Grant = { id: newId('grt', this.node.now()), principal, ...g, created_at: this.nowIso() };
    const problem = validateWith('grant.schema.json', grant);
    if (problem) throw new OwnerError(`The grant does not match the grant schema: ${problem}`);
    this.store.putGrant(grant);
    return grant;
  }

  addGrant(idOrName: string, input: GrantInput): Grant {
    const p = this.requirePrincipal(idOrName);
    const grant = this.writeGrant(p.id, this.checkGrantInput(input));
    this.node.audit(OWNER, 'owner.grant.add', [], 'ok', { principal: p.id, grant: grant.id });
    return grant;
  }

  listGrants(idOrName?: string): Grant[] {
    return this.store.listGrants(idOrName ? this.requirePrincipal(idOrName).id : undefined);
  }

  /** Revokes a grant. It takes effect on the principal's next request (spec 6.5). */
  revokeGrant(id: string): Grant {
    const grant = this.store.getGrant(id);
    if (!grant) throw new OwnerError(`No grant "${id}".`);
    this.store.deleteGrant(id);
    this.node.audit(OWNER, 'owner.grant.revoke', [], 'ok', { principal: grant.principal, grant: id });
    return grant;
  }

  // ---- the queues (spec 9.6) --------------------------------------------------

  queue(): { pending: MemoryRecord[]; quarantined: MemoryRecord[]; forgets: { request: ForgetRequest; memory?: Memory }[] } {
    return {
      pending: this.store.listByStatus('pending'),
      quarantined: this.store.listByStatus('quarantined'),
      forgets: this.store.listForgetRequests().map((request) => ({ request, memory: this.store.getMemory(request.memory_id)?.memory })),
    };
  }

  private requireWaiting(id: string, status: 'pending' | 'quarantined'): MemoryRecord {
    const rec = MEMORY_ID_RE.test(id) ? this.store.getMemory(id) : undefined;
    if (!rec || rec.memory.status !== status) throw new OwnerError(`No ${status} item "${id}".`);
    return rec;
  }

  /** Approves a pending proposal. The owner may file it under another category, such as the suggested one. */
  approve(id: string, opts: { category?: string } = {}): Memory {
    // Read and write in one transaction: an agent's conversation may be answering the same item right now.
    const memory = this.store.tx(() => {
      const rec = this.requireWaiting(id, 'pending');
      if (opts.category !== undefined && opts.category !== rec.memory.category) this.refile(rec, opts.category);
      this.node.acceptRecord(rec, true);
      return rec.memory;
    });
    this.node.audit(OWNER, 'owner.approve', [id], 'accepted');
    return memory;
  }

  /**
   * The memory a waiting proposal would replace if it were accepted now: the
   * current holder of its slot, or the memory it names with `replaces`.
   * Looked up live, since the slot may have changed since the proposal came in.
   */
  wouldReplace(rec: MemoryRecord): Memory | undefined {
    return this.node.currentTarget(rec)?.memory;
  }

  private refile(rec: MemoryRecord, category: string): void {
    if (!isValidCategory(category)) throw new OwnerError(`"${category}" is not a valid category.`);
    const m = rec.memory;
    if (m.key !== undefined) {
      const slot = registeredSlots.get(slotName(category, m.key));
      if (slot && !slot.validate(m.value)) throw new OwnerError(`The value does not match the format of the slot ${slot.slot}.`);
    }
    m.category = category;
    m.sensitivity = maxSensitivity(m.sensitivity, categoryFloor(category));
    // The proposal no longer targets the memory it was compared with in its old category.
    delete rec.internal.target;
  }

  /** Rejects a pending proposal. It is deleted, with no tombstone (spec 3.3). */
  reject(id: string): void {
    this.store.tx(() => {
      this.requireWaiting(id, 'pending');
      this.store.deleteMemory(id);
    });
    this.node.audit(OWNER, 'owner.reject', [id], 'deleted');
  }

  /** Releases a quarantined item: it is accepted, with confirmed set (spec 9.6). */
  release(id: string): Memory {
    const memory = this.store.tx(() => {
      const rec = this.requireWaiting(id, 'quarantined');
      this.node.acceptRecord(rec, true);
      return rec.memory;
    });
    this.node.audit(OWNER, 'owner.release', [id], 'accepted');
    return memory;
  }

  discard(id: string): void {
    this.store.tx(() => {
      this.requireWaiting(id, 'quarantined');
      this.store.deleteMemory(id);
    });
    this.node.audit(OWNER, 'owner.discard', [id], 'deleted');
  }

  private requireForgetRequest(id: string): ForgetRequest {
    const req = this.store.getForgetRequest(id);
    if (!req) throw new OwnerError(`No forget request "${id}".`);
    return req;
  }

  approveForget(requestId: string): string[] {
    const { req, ids, withdrawn } = this.store.tx(() => {
      const req = this.requireForgetRequest(requestId);
      const rec = this.store.getMemory(req.memory_id);
      this.store.deleteForgetRequest(requestId);
      // A device's late request to withdraw its own waiting proposal (spec 8.5): nothing to forget, it is deleted.
      if (rec && (rec.memory.status === 'pending' || rec.memory.status === 'quarantined')) {
        this.store.deleteMemory(rec.memory.id);
        return { req, ids: [] as string[], withdrawn: rec.memory.id };
      }
      return { req, ids: rec ? this.node.forgetRecord(rec, OWNER, 'owner_confirmed', false) : [], withdrawn: undefined };
    });
    if (ids.length > 0) this.node.audit(OWNER, 'owner.forget.approve', ids, 'forgotten', { requested_by: req.principal });
    else if (withdrawn) this.node.audit(OWNER, 'owner.forget.approve', [withdrawn], 'deleted', { requested_by: req.principal });
    return ids;
  }

  rejectForget(requestId: string): void {
    const req = this.store.tx(() => {
      const req = this.requireForgetRequest(requestId);
      this.store.deleteForgetRequest(requestId);
      return req;
    });
    this.node.audit(OWNER, 'owner.forget.reject', [req.memory_id], 'kept', { requested_by: req.principal });
  }

  // ---- memories in the owner view (spec 3.6, 3.7) ----------------------------

  listMemories(opts: { status?: Memory['status'][]; category?: string } = {}): Memory[] {
    const statuses = opts.status ?? ['accepted'];
    return this.store.listByStatus(...statuses).map((r) => r.memory).filter((m) => !opts.category || filterMatches(opts.category, m.category));
  }

  private resolve(idOrSlot: string): MemoryRecord | undefined {
    if (MEMORY_ID_RE.test(idOrSlot)) return this.store.getMemory(idOrSlot);
    const hash = idOrSlot.indexOf('#');
    if (hash < 0) throw new OwnerError('Give a memory id (mem_…) or a slot (category#key).');
    return this.store.getSlot(idOrSlot.slice(0, hash), idOrSlot.slice(hash + 1));
  }

  getMemory(idOrSlot: string): MemoryRecord {
    const rec = this.resolve(idOrSlot);
    if (!rec) throw new OwnerError(`No memory "${idOrSlot}".`);
    return rec;
  }

  /** Every version in the memory's chain, oldest first. Superseded versions appear only here (spec 3.6). */
  history(idOrSlot: string): Memory[] {
    const rec = this.getMemory(idOrSlot);
    return this.store.listLineage(rec.lineage)
      .filter((s) => s.kind === 'memory')
      .map((s) => (s as MemoryRecord).memory)
      .sort((a, b) => a.version - b.version || Date.parse(a.created_at) - Date.parse(b.created_at));
  }

  tombstones(): Tombstone[] {
    return this.store.listTombstones();
  }

  /**
   * Memories that say they were derived from a memory that has since been
   * forgotten (spec 3.5). They are not forgotten with it: the owner is shown
   * them, and may forget them too. Waiting proposals are included, since
   * approving one would make it live. `from` lists the forgotten ids.
   */
  derivedFromForgotten(): { memory: Memory; from: string[] }[] {
    const forgotten = new Set(this.store.listTombstones().map((t) => t.id));
    if (forgotten.size === 0) return [];
    return this.store.listByStatus('accepted', 'pending', 'quarantined')
      .map((r) => ({ memory: r.memory, from: (r.memory.derived_from ?? []).filter((id) => forgotten.has(id)) }))
      .filter((d) => d.from.length > 0);
  }

  /**
   * The owner writes a memory directly. Nothing waits for approval, since
   * the owner is the one writing, but the risk rules still run: a risky
   * statement is quarantined unless the owner passes `force`.
   */
  addMemory(input: ProposalInput, opts: { force?: boolean } = {}): ProposeResult {
    // The same argument schema as memory_propose: a memory the schema would refuse must not get in
    // through the owner's door either (it could not be exported, backed up or sent to a device).
    checkArguments('memory_propose', input);
    let result = this.node.submit(input, { source: { kind: 'user', id: OWNER, name: 'User' }, trust: { kind: 'owner' } });
    if (result.status === 'quarantined' && opts.force) {
      this.release(result.id);
      result = { ...result, status: 'accepted', reasons: ['owner_confirmed'], message: "Saved to the user's memory." };
    }
    this.node.audit(OWNER, 'owner.memory.add', [result.id], `${result.status}:${result.reasons.join(',')}`);
    return result;
  }

  /** Marks an accepted memory as confirmed by the owner (spec 3.2). */
  confirm(id: string): Memory {
    const memory = this.store.tx(() => {
      const rec = this.getMemory(id);
      if (rec.memory.status !== 'accepted') throw new OwnerError('Only an accepted memory can be confirmed.');
      rec.memory.confirmed = true;
      rec.memory.updated_at = this.nowIso();
      this.store.putMemory(rec);
      return rec.memory;
    });
    this.node.audit(OWNER, 'owner.memory.confirm', [memory.id], 'ok');
    return memory;
  }

  /** Forgets a memory and its whole history. A waiting proposal is simply deleted. */
  forget(idOrSlot: string): { forgotten: string[]; deleted: boolean } {
    const done = this.store.tx(() => {
      const rec = this.getMemory(idOrSlot);
      if (rec.memory.status === 'pending' || rec.memory.status === 'quarantined') {
        this.store.deleteMemory(rec.memory.id);
        return { forgotten: [] as string[], deleted: true, ids: [rec.memory.id] };
      }
      const ids = this.node.forgetRecord(rec, OWNER, 'owner', false);
      return { forgotten: ids, deleted: false, ids };
    });
    this.node.audit(OWNER, 'owner.memory.forget', done.ids, done.deleted ? 'deleted' : 'forgotten');
    return { forgotten: done.forgotten, deleted: done.deleted };
  }

  // ---- export (spec 10.1) ------------------------------------------------------

  /** Every accepted memory in the owner view, and optionally the superseded versions. Nothing else. */
  exportData(opts: { history?: boolean } = {}): ExportFile {
    const file: ExportFile = { format: 'pai-export', v: PROTOCOL_VERSION, exported_at: this.nowIso(), memories: this.store.listByStatus('accepted').map((r) => r.memory) };
    if (opts.history) file.history = this.store.listByStatus('superseded').map((r) => r.memory);
    this.node.audit(OWNER, 'owner.export', [], 'ok', { memories: file.memories.length, history: file.history?.length ?? 0 });
    return file;
  }

  /** The readable Markdown copy, grouped by category. Not meant for import. */
  exportMarkdown(file: ExportFile): string {
    const lines = ['# PAI memory export', '', `Exported ${file.exported_at} · ${file.memories.length} memories · PAI Protocol ${file.v}`, '', `> ${EXPORT_WARNING}`, ''];
    const byCategory = new Map<string, Memory[]>();
    for (const m of file.memories) {
      if (!byCategory.has(m.category)) byCategory.set(m.category, []);
      byCategory.get(m.category)!.push(m);
    }
    for (const category of [...byCategory.keys()].sort()) {
      lines.push(`## ${category}`, '');
      for (const m of byCategory.get(category)!) {
        const facts = [m.key !== undefined ? `key ${m.key}` : undefined, `source ${m.source.name}`, m.sensitivity, m.confirmed ? 'confirmed' : undefined, m.valid_until ? `valid until ${m.valid_until}` : undefined].filter(Boolean);
        lines.push(`- ${m.content}`, `  - ${facts.join(' · ')}`);
      }
      lines.push('');
    }
    return lines.join('\n');
  }

  /**
   * Seals an export under a passphrase (spec 10.1): the key comes from
   * Argon2id (crypto_pwhash) over the NFC-normalized passphrase, and the export
   * JSON is encrypted with the XChaCha20-Poly1305 IETF AEAD, with the fixed
   * additional data "pai-export-sealed/0.1".
   */
  sealExport(file: ExportFile, passphrase: string): SealedExportFile {
    if (passphrase.length === 0) throw new OwnerError('The passphrase is empty.');
    const salt = randomBytes(sodium.crypto_pwhash_SALTBYTES);
    const nonce = randomBytes(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    // Never below the least a writer may use (spec 10.1), whatever the constants are changed to.
    if (PWHASH_OPSLIMIT < SEALED_EXPORT_LIMITS.minOpslimit || PWHASH_MEMLIMIT < SEALED_EXPORT_LIMITS.minMemlimit) throw new OwnerError('The key-derivation settings of this node are below what a sealed export requires.');
    const key = passphraseKey(passphrase.normalize('NFC'), salt, PWHASH_OPSLIMIT, PWHASH_MEMLIMIT);
    const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(utf8.encode(JSON.stringify(file)), SEALED_EXPORT_AD, null, nonce, key);
    sodium.memzero(key);
    return { format: 'pai-export-sealed', v: PROTOCOL_VERSION, kdf: { alg: 'argon2id13', salt: b64u(salt), opslimit: PWHASH_OPSLIMIT, memlimit: PWHASH_MEMLIMIT }, nonce: b64u(nonce), ct: b64u(ct) };
  }

  /** Reads a plaintext or sealed export and checks it against the export schema. */
  openExport(text: string, passphrase?: string): ExportFile {
    let parsed: any;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new OwnerError('The file is not JSON.');
    }
    if (parsed?.format === 'pai-export-sealed') {
      const problem = validateWith('export.schema.json#/$defs/sealedExport', parsed);
      if (problem) throw new OwnerError(`Not a valid sealed PAI export: ${problem}`);
      if (!passphrase) throw new OwnerError('This export is sealed. Give its passphrase.');
      const sealed = parsed as SealedExportFile;
      const [salt, nonce, ct] = [fromB64u(sealed.kdf.salt), fromB64u(sealed.nonce), fromB64u(sealed.ct)];
      // The file names its own Argon2id cost. A crafted file must not be able to exhaust this machine:
      // above the limits the spec lets a reader set, it is refused before any work is done (spec 10.1).
      if (sealed.kdf.opslimit > SEALED_EXPORT_LIMITS.maxOpslimit || sealed.kdf.memlimit > SEALED_EXPORT_LIMITS.maxMemlimit) {
        throw new OwnerError('This export asks for key-derivation settings this node cannot run.');
      }
      const derive = (phrase: string) => {
        try {
          return passphraseKey(phrase, salt, sealed.kdf.opslimit, sealed.kdf.memlimit);
        } catch {
          throw new OwnerError('This export asks for key-derivation settings this node cannot run.');
        }
      };
      const nfc = passphrase.normalize('NFC');
      const key = derive(nfc);
      let plain: Uint8Array | undefined;
      try {
        plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, SEALED_EXPORT_AD, nonce, key);
      } catch {
        // Exports sealed by this node before protocol commit 3c19fa9 used crypto_secretbox
        // (XSalsa20-Poly1305) and the passphrase as typed. They still open; none are written.
        const oldKey = nfc === passphrase ? key : derive(passphrase);
        try {
          plain = sodium.crypto_secretbox_open_easy(ct, nonce, oldKey);
        } catch { /* neither form opens */ }
        if (oldKey !== key) sodium.memzero(oldKey);
      } finally {
        sodium.memzero(key);
      }
      if (!plain) throw new OwnerError('The passphrase does not open this export.');
      try {
        parsed = JSON.parse(utf8.decode(plain));
      } catch {
        throw new OwnerError('The sealed export opens, but does not hold JSON.');
      }
    }
    const problem = validateWith('export.schema.json#/$defs/export', parsed);
    if (problem) throw new OwnerError(`Not a valid PAI export: ${problem}`);
    return parsed as ExportFile;
  }

  // ---- import from a PAI export (spec 10.2) ------------------------------------

  /**
   * Each memory becomes a proposal from a new import source and goes through
   * the validation pipeline. With `trusted`, an item that passes the risk
   * rules and has no conflict is accepted and keeps its `confirmed`,
   * `observed_at` and recorded sensitivity; without it, every item waits.
   * Superseded versions in `history` are not imported (see SPEC-QUESTIONS.md).
   */
  importData(file: ExportFile, opts: { trusted?: boolean } = {}): { batch: string; results: ImportItemResult[] } {
    const batch = newId('imp', this.node.now());
    const idMap = new Map<string, string>();
    const results: ImportItemResult[] = [];
    // Memories that others derive from go first, so derived_from can be re-pointed at the new ids.
    const ordered = [...file.memories].sort((a, b) => (a.derived_from?.length ? 1 : 0) - (b.derived_from?.length ? 1 : 0));
    for (const m of ordered) {
      const derived = (m.derived_from ?? []).map((id) => idMap.get(id)).filter((id): id is string => id !== undefined);
      const input: ProposalInput = {
        category: m.category,
        content: m.content,
        ...(m.key !== undefined && { key: m.key }),
        ...(m.value !== undefined && { value: m.value }),
        ...(m.lang !== undefined && { lang: m.lang }),
        ...(m.valid_until !== undefined && { valid_until: m.valid_until }),
        ...(m.confidence !== undefined && { confidence: m.confidence }),
        observed_at: m.observed_at,
        ...(derived.length > 0 && { derived_from: derived }),
      };
      try {
        const result = this.node.submit(input, {
          source: { kind: 'import', id: batch, name: importSourceName(m.source) },
          trust: { kind: 'import', trusted: opts.trusted === true, recorded: { confirmed: m.confirmed, sensitivity: m.sensitivity } },
        });
        if (result.status === 'accepted') idMap.set(m.id, result.id);
        results.push({ original_id: m.id, category: m.category, result });
      } catch (err) {
        results.push({ original_id: m.id, category: m.category, error: err instanceof ToolError ? err.message : 'internal: the item could not be imported' });
      }
    }
    const count = (s: string) => results.filter((r) => r.result?.status === s).length;
    this.node.audit(OWNER, 'owner.import', results.flatMap((r) => (r.result ? [r.result.id] : [])), 'ok', {
      batch, trusted: opts.trusted === true, items: results.length, accepted: count('accepted'), pending: count('pending'), quarantined: count('quarantined'), errors: results.filter((r) => r.error).length,
    });
    return { batch, results };
  }

  // ---- the manual bridge: export to an AI assistant (spec 10.4) -----------------

  /**
   * Plain text for pasting into another assistant: one opening line, then one
   * statement per line, grouped by category. Content only. Restricted
   * categories are included only when a filter names them.
   */
  bridgeExport(filters: string[]): { text: string; count: number } {
    for (const f of filters) if (!isKnownFilter(f)) throw new OwnerError(`"${f}" is not a category filter.`);
    const now = this.node.now();
    const picked = this.store.listByStatus('accepted').map((r) => r.memory)
      .filter((m) => !isExpired(m, now) && filters.some((f) => filterMatches(f, m.category)));
    const byCategory = new Map<string, string[]>();
    for (const m of picked) {
      if (!byCategory.has(m.category)) byCategory.set(m.category, []);
      byCategory.get(m.category)!.push(m.content);
    }
    const lines = [`Exported from the user's PAI memory on ${timestamp(now).slice(0, 10)}.`];
    for (const category of [...byCategory.keys()].sort()) {
      lines.push('', `${category}:`, ...byCategory.get(category)!);
    }
    this.node.audit(OWNER, 'owner.bridge.export', [], 'ok', { categories: filters, memories: picked.length });
    return { text: lines.join('\n') + '\n', count: picked.length };
  }

  // ---- identity and the recovery key (spec 7.1, 7.2) ------------------------------

  /** The user's identity on this node: public values only. Undefined if the node has not been set up. */
  identity(): Identity | undefined {
    const s = this.store.getSecret<Identity>('identity');
    return s ? { user_id: s.user_id, fingerprint: s.fingerprint, identity_pk: s.identity_pk } : undefined;
  }

  /** The node's current certificate. Every node has one from setup (spec 7.2). */
  certificate(): LinkConfig['cert'] | undefined {
    return this.store.getSecret<LinkConfig>('link_config')?.cert;
  }

  /**
   * Sets the node up (spec 7.2, "At setup"): a fresh recovery key, and at once
   * the first node certificate for the chosen relay, with the node's keys and
   * inbox, and the backup key of that certificate. The recovery key is
   * returned once and not kept, and neither is anything else derived from it.
   * The relay is `relay` if given, else PAI_DEFAULT_RELAY, else the default.
   */
  setupRecovery(opts: { relay?: string; env?: NodeJS.ProcessEnv } = {}): { recoveryKey: string; identity: Identity } {
    if (this.store.getSecret('identity')) throw new OwnerError('This node already has an identity and a recovery key. A recovery key is shown only once.');
    const relay = setupRelay(opts.relay, opts.env);
    const bytes = randomBytes(20);
    const keys = openRecoveryKey(bytes);
    try {
      this.store.tx(() => {
        const issued = issueCertificate(this.store, keys, { relay, nowMs: this.node.now(), newNodeKeys: true });
        this.node.audit(OWNER, 'owner.recovery.setup', [], 'ok', { user_id: keys.identity.user_id, cert_seq: issued.cert.seq });
      });
      return { recoveryKey: formatRecoveryKey(bytes), identity: { ...keys.identity } };
    } finally {
      sodium.memzero(bytes);
      keys.erase();
    }
  }

  /** Lets the owner check that the recovery key they wrote down is the right one. Nothing is stored. */
  verifyRecoveryKey(text: string): boolean {
    const mine = this.identity();
    if (!mine) throw new OwnerError('This node has no recovery key yet. Run "pai-node recovery setup".');
    // The node keeps only the identity public key, so that is what the typed key is checked against.
    return withRecoveryKey(text, (keys) => keys.identity.identity_pk === mine.identity_pk);
  }

  /**
   * For a home created before protocol commit 4a2acec, which kept the identity
   * seed and the backup root sealed in its store. On the first start with this
   * version the node uses them one last time, for what the owner would
   * otherwise have to enter the recovery key for, and erases them:
   *
   *   - a home that never chose a relay gets its first certificate now, as a
   *     new node gets one at setup;
   *   - a home that has a certificate keeps it, and gets the backup key and
   *     `seq_sig` of that certificate.
   *
   * Returns true if anything was migrated.
   */
  migrateStoredIdentity(env: NodeJS.ProcessEnv = process.env): boolean {
    const stored = this.store.getSecret<Partial<LegacyIdentitySecrets>>('identity');
    const legacy = stored !== undefined && (stored.identity_seed !== undefined || stored.backup_key !== undefined);
    if (!legacy) {
      // An earlier attempt erased the secret but could not empty the write-ahead log: try again.
      this.store.finishErasing();
      return false;
    }
    if (typeof stored.identity_seed !== 'string' || typeof stored.backup_key !== 'string') throw new OwnerError('The stored identity of this node is incomplete. Restore a backup with your recovery key.');
    const keys = openLegacySecrets(stored as LegacyIdentitySecrets);
    try {
      this.store.tx(() => {
        const existing = this.store.getSecret<LinkConfig>('link_config');
        const cert = existing
          ? (credentialForExisting(this.store, keys, existing.cert), existing.cert)
          : issueCertificate(this.store, keys, { relay: setupRelay(undefined, env), nowMs: this.node.now(), newNodeKeys: true }).cert;
        // From here on the store holds the public identity only.
        this.store.setSecret('identity', keys.identity);
        this.store.deleteSecret('link_cert_base');
        this.store.setSecret('erase_pending', true);
        this.store.markBackupDue();
        this.node.audit(OWNER, 'owner.identity.migrate', [], 'ok', { cert_seq: cert.seq, issued: !existing });
      });
    } finally {
      keys.erase();
    }
    if (this.store.flush()) this.store.deleteSecret('erase_pending');
    return true;
  }

  // ---- a node that has been replaced (spec 2.2, 10.3 "Only one node writes") ---------

  /** Set once this node found a backup under a newer certificate than its own. */
  replaced(): Replaced | undefined {
    return this.store.getSecret<Replaced>('replaced');
  }

  /**
   * Reads the headers in `dir` (default: the backup folder) that carry this
   * node's fingerprint and a valid `seq_sig`. If one names a higher `seq`
   * than this node's certificate, another node has replaced this one: the
   * fact is stored, and from then on the node serves nobody and writes no
   * backups. A folder that cannot be read right now changes nothing.
   */
  checkReplaced(dir: string | undefined = this.backupDir()): Replaced | undefined {
    const known = this.replaced();
    if (known) return known;
    const identity = this.identity();
    const cert = this.certificate();
    if (!dir || !identity || !cert) return undefined;
    let newer: BackupFile | undefined;
    try {
      newer = backupOfNewerCertificate(dir, identity, cert.seq);
    } catch {
      return undefined;
    }
    if (!newer) return undefined;
    return this.store.tx(() => {
      const again = this.replaced();
      if (again) return again;
      // Another process of this same node may have issued a new certificate, and written its first backup,
      // while the folder was being read. That backup is this node's own: compare with the certificate as it is now.
      const current = this.certificate();
      if (!current || newer.header.seq <= current.seq) return undefined;
      const replaced: Replaced = { seq: newer.header.seq, own_seq: cert.seq, file: newer.path, noticed_at: this.nowIso() };
      this.store.setSecret('replaced', replaced);
      this.node.audit('node', 'node.replaced', [], 'stopped', { seq: replaced.seq, own_seq: replaced.own_seq });
      return replaced;
    });
  }

  // ---- backups (spec 7.2, 10.3) -----------------------------------------------------

  backupDir(): string | undefined {
    return this.store.getSetting<string>('backup_dir');
  }

  /** The folder the owner picks for backups. It can be inside a synced folder: backups are encrypted. */
  setBackupDir(dir: string): string {
    const path = resolve(dir);
    this.store.setSetting('backup_dir', path);
    this.node.audit(OWNER, 'owner.backup.set_folder', [], 'ok');
    return path;
  }

  lastBackupAt(): string | undefined {
    const ms = this.store.getSetting<number>('last_backup_ms');
    return ms === undefined ? undefined : timestamp(ms);
  }

  /** This identity's backups in the folder, oldest first. Files whose header the identity did not sign are left out. */
  backups(): BackupFile[] {
    const dir = this.backupDir();
    const identity = this.identity();
    return dir && identity ? signedBackups(dir, identity) : [];
  }

  /** Whether a change is waiting that a backup must hold within 10 minutes (spec 10.3). */
  backupPending(): boolean {
    return this.store.backupChanges() !== this.store.backupSaved();
  }

  /**
   * Writes one encrypted backup to the owner's folder, then deletes this
   * identity's backups older than 30 days, so forgotten content does not
   * outlive that in any backup (spec 3.5).
   *
   * Before writing, the folder is checked for a backup under a newer
   * certificate (spec 10.3, "Only one node writes"). If there is one, this
   * node has been replaced: it stops, and nothing is written.
   */
  backupNow(opts: { dir?: string; keepDays?: number; becomesFolder?: boolean } = {}): { path: string; header: BackupHeader; memories: number; deleted: string[] } {
    const identity = this.identity();
    const credential = this.store.getSecret<BackupCredential>('backup_credential');
    const cert = this.certificate();
    if (!identity || !credential || !cert) throw new OwnerError('This node has no recovery key yet, so it cannot encrypt a backup. Run "pai-node recovery setup".');
    const dir = opts.dir ? resolve(opts.dir) : this.backupDir();
    if (!dir) throw new OwnerError('No backup folder is set. Run "pai-node backup set-folder DIR".');
    if (this.checkReplaced(dir) || (opts.dir && this.checkReplaced())) throw new OwnerError(MOVED_NOTICE);
    // The backup key belongs to exactly one certificate. Writing under any other would make a file no restore could open.
    if (credential.seq !== cert.seq) throw new OwnerError('The backup key of this node does not belong to its certificate. Enter your recovery key to issue a new one: pai-node node rotate-keys.');
    const now = this.node.now();
    // Backups under one certificate are ordered by their date (spec 10.3): a restore takes the newest,
    // and carries over what newer ones record. So a backup is never dated before one this node wrote
    // earlier, even if its clock was set back in between: the date is the latest time the node has
    // seen, and strictly after the newest backup it wrote under this certificate. What it wrote is
    // taken from the store, not from the folder's headers, whose dates anyone who can write there can set.
    const written = this.store.getSecret<{ seq: number; created_ms: number }>('backup_last');
    let createdMs = Math.max(this.store.noteClock(now), written?.seq === cert.seq ? written.created_ms + 1 : 0);
    // A backup's file is named after its date. One that is there already is never written over: it may
    // be the backup of an earlier certificate that this node was restored from, dated the same millisecond.
    for (let tries = 0; existsSync(join(dir, backupFileName(timestamp(createdMs)))); createdMs++) {
      if (++tries > 1000) throw new OwnerError('The backup folder already holds a file under every name this backup could take. Check the folder.');
    }
    const createdAt = timestamp(createdMs);
    const header: BackupHeader = { format: 'pai-backup', v: PROTOCOL_VERSION, fp: identity.fingerprint, seq: credential.seq, seq_sig: credential.seq_sig, created_at: createdAt };
    // One consistent snapshot, checked against the protocol's schemas before it is written:
    // a backup that could not be restored must fail now, not on the day it is needed.
    // The change counter is read in the same snapshot, so a change made while the file is being
    // written still counts as not backed up.
    const { archive, changes } = this.store.tx(() => ({ archive: buildArchive(this.store, identity, createdAt), changes: this.store.backupChanges() }));
    checkArchive(archive);
    const key = fromB64u(credential.key);
    let bytes: Uint8Array;
    try {
      bytes = encodeBackup(header, archive, key);
    } finally {
      sodium.memzero(key);
    }
    const path = writeBackupFile(dir, createdAt, bytes);
    this.store.setSecret('backup_last', { seq: cert.seq, created_ms: createdMs });
    // Ages are counted from this backup's date, the same scale the other files' dates are on.
    const deleted = rotateBackups(dir, identity, cert.seq, createdMs, Math.min(30, Math.max(1, opts.keepDays ?? 30)));
    // A backup written somewhere else (`backup now --out`) leaves the owner's folder as far behind as it was.
    // `becomesFolder`: the caller is about to make `dir` the backup folder, having tried it out with this backup.
    if (!opts.dir || opts.becomesFolder || resolve(opts.dir) === this.backupDir()) {
      this.store.tx(() => {
        this.store.setSetting('last_backup_ms', now);
        this.store.setBackupSaved(changes);
      });
    }
    this.node.audit(OWNER, 'owner.backup', [], 'ok', { memories: archive.memories.length, bytes: bytes.length, rotated_out: deleted.length });
    return { path, header, memories: archive.memories.length, deleted };
  }

  /**
   * Writes a backup to the owner's folder if one is due: a change is waiting
   * that a restore must not lose (spec 10.3), or none was written in the past
   * day. Every process that keeps the node open calls this once a minute, and
   * every command calls it before it ends, so the 10 minutes hold whichever
   * process made the change. If the folder cannot be written, the mark stays
   * and the next call tries again.
   */
  backupIfDue(): boolean {
    if (!this.identity() || !this.backupDir() || this.replaced()) return false;
    const last = this.store.getSetting<number>('last_backup_ms') ?? 0;
    // A last backup that lies ahead of the clock says the clock was set back: that does not put the daily backup off.
    const since = this.node.now() - last;
    if (!this.backupPending() && since >= 0 && since < DAY) return false;
    if (this.checkReplaced()) return false;
    this.backupNow();
    return true;
  }

  /**
   * What every process that keeps the node open does when it opens it and
   * once a minute after: check whether the node has been replaced, and if not,
   * the daily housekeeping and any backup that is due.
   */
  housekeeping(): void {
    // A forget whose erased pages could not be cleared from the write-ahead log at the time (spec 3.5).
    this.store.finishErasing();
    if (this.checkReplaced()) return;
    this.sweepIfDue();
    this.backupIfDue();
  }

  // ---- audit log and housekeeping ------------------------------------------------

  auditLog(opts: { limit?: number; principal?: string } = {}): AuditEntry[] {
    return this.store.listAudit(opts);
  }

  /**
   * Housekeeping the spec asks for: waiting items untouched for 30 days are
   * deleted (9.6); memories that expired more than `expiredAfterDays` ago are
   * deleted, which counts as forgetting (3.2); the audit log keeps
   * `auditDays` (at least 90, spec 6.7).
   */
  sweep(opts: { expiredAfterDays?: number; auditDays?: number } = {}): { proposals: number; forget_requests: number; expired: number; audit: number } {
    const now = this.node.now();
    const cutoff = now - LIMITS.queueRetentionMs;
    const expiredCutoff = now - (opts.expiredAfterDays ?? 30) * DAY;
    // In one transaction, so an item an agent or the owner is acting on is seen either before or after, never halfway.
    const done = this.store.tx(() => {
      const proposals = this.store.staleProposalIds(cutoff);
      for (const id of proposals) this.store.deleteMemory(id);
      const requests = this.store.staleForgetRequestIds(cutoff);
      for (const id of requests) this.store.deleteForgetRequest(id);
      let expired = 0;
      for (const rec of this.store.listByStatus('accepted')) {
        if (rec.memory.valid_until !== undefined && Date.parse(rec.memory.valid_until) <= expiredCutoff) {
          expired += this.node.forgetRecord(rec, 'node', 'expired').length;
        }
      }
      const audit = this.store.pruneAudit(now - Math.max(90, opts.auditDays ?? 400) * DAY);
      this.store.setSetting('last_sweep_ms', now);
      return { proposals: proposals.length, forget_requests: requests.length, expired, audit };
    });
    this.node.audit(OWNER, 'owner.sweep', [], 'ok', done);
    return done;
  }

  /** Runs the housekeeping if it has not run in the past day. The server calls this when it starts. */
  sweepIfDue(): boolean {
    const last = this.store.getSetting<number>('last_sweep_ms') ?? 0;
    if (this.node.now() - last < DAY) return false;
    this.sweep();
    return true;
  }
}

export { isRestrictedCategory, topSegment };
