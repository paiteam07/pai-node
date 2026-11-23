// The home node's rules: the six tools (spec chapter 5), access evaluation
// (chapter 6) and the write-validation pipeline (chapter 9). Transport-free:
// server.ts exposes this over MCP, owner.ts drives the owner-only operations.
import { Access } from './access.ts';
import { type Classification, classify } from './classifier.ts';
import { b64u, blake2b, constantTimeEqual, fromB64u, randomBytes, utf8 } from './crypto.ts';
import { ToolError } from './errors.ts';
import { MEMORY_ID_RE, newId } from './ids.ts';
import {
  type AgentView, agentView, type AuditEntry, canonical, type ForgetReason, isExpired, type Memory, type MemoryRecord,
  type Principal, type ProposeReason, slotName, type Source, timestamp, tombstoneOf,
} from './model.ts';
import { NOTICE, taxonomyFile, TOOL_NAMES, type ToolDefinition, toolDefinitions, type ToolName } from './protocol.ts';
import { MAX_VALUE_DEPTH, type RiskReason, riskReasons, valueDepth } from './risk.ts';
import type { Store } from './store.ts';
import { genericName } from './wire/types.ts';
import {
  categoryFloor, coreCategories, filterFloor, filterMatches, isRestrictedCategory, isValidCategory, KEY_RE, maxSensitivity, rank,
  type Sensitivity, topSegment,
} from './taxonomy.ts';
import { checkArguments, registeredSlots } from './validate.ts';

export const LIMITS = {
  contentChars: 500,
  summaryChars: 4000,
  /** `value` as compact UTF-8 JSON (spec 5.2.4). With the content limit, one memory always fits one inbox envelope. */
  valueBytes: 4096,
  observedAtSkewMs: 5 * 60 * 1000,
  bulkForgetCount: 10,
  bulkForgetWindowMs: 60 * 60 * 1000,
  queueRetentionMs: 30 * 24 * 60 * 60 * 1000,
  rateWindowMs: 60 * 1000,
  defaultRatePerMinute: 120,
  /** How long the owner has to answer an in-conversation confirmation (spec 5.2.5: within 10 minutes). */
  confirmationTtlMs: 10 * 60 * 1000,
};

export class UnknownToolError extends Error {
  constructor(name: string) {
    super(`Unknown tool: ${name}`);
  }
}

/**
 * Returned instead of a result when the node wants the owner to confirm in
 * the conversation (spec 5.2.5). The transport turns it into an MCP
 * input-required result holding one form-mode elicitation; the item is
 * already in the owner's queue, so nothing is lost if no answer comes.
 */
export class AskOwner {
  readonly message: string;
  /** Opaque to the client: MAC'd, bound to the principal and the arguments, short-lived. */
  readonly requestState: string;

  constructor(message: string, requestState: string) {
    this.message = message;
    this.requestState = requestState;
  }
}

/** The echoed request state failed verification, expired, or belongs to another call. */
export class RequestStateError extends Error {
  constructor() {
    super('Invalid or expired requestState');
  }
}

/** What the confirmation's request state carries. No memory content. */
export interface ConfirmationState {
  v: 1;
  kind: 'propose' | 'forget';
  /** The principal the question was asked for. */
  principal: string;
  /** BLAKE2b hash of the original arguments. */
  args: string;
  /** The waiting proposal, or the memory to forget. */
  id: string;
  /** The queued forget request. */
  request?: string;
  /** The id of the question this state answers. A cancelled or superseded question no longer counts. */
  question: string;
  /** Expiry, in milliseconds since the epoch. */
  exp: number;
}

/** The owner's answer to the elicitation, as the client returned it. */
export interface OwnerAnswer {
  action: 'accept' | 'decline' | 'cancel';
  confirm?: boolean;
}

export interface CallOptions {
  /** The request's client can show a form-mode elicitation. */
  canAsk?: boolean;
  /** This is the retry of a call the node answered with AskOwner. `answer` is absent if none came back. */
  resume?: { state: ConfirmationState; answer?: OwnerAnswer };
  /**
   * Only for memory_forget from a device: the message arrived after later messages of the same
   * device had been applied (spec 8.5, "Answers"). Forgetting now could remove something newer,
   * so it always waits for the owner.
   */
  late?: boolean;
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

/** Who is writing, and how far the node trusts the write (spec 9.5, 10.2). */
export type Trust =
  | { kind: 'grant'; access: Access }
  /** The owner writing in the node's own interface: nothing waits, but the risk rules still run. */
  | { kind: 'owner' }
  /** An import (spec 10.2). `recorded` carries what a trusted import keeps from the file. */
  | { kind: 'import'; trusted: boolean; recorded?: { confirmed: boolean; sensitivity: Sensitivity } };

export interface ProposeResult {
  id: string;
  status: 'accepted' | 'pending' | 'quarantined' | 'superseded' | 'rejected';
  reasons: ProposeReason[];
  message: string;
  sensitivity?: Sensitivity;
  supersedes?: string;
  conflicts_with?: string;
  suggested_category?: string;
}

export interface ForgetResult {
  id: string;
  status: 'forgotten' | 'pending' | 'kept';
  reasons: ForgetReason[];
  message: string;
  devices_notified?: number;
}

const HAN = /\p{Script=Han}/u;
const CONTROL = /\p{Cc}/u;
const QUARANTINE: ProposeReason[] = ['payment', 'instruction_like', 'prompt_injection', 'secret'];

/** Whether every string in a JSON value, member names included, is well-formed Unicode. */
function wellFormed(value: unknown): boolean {
  if (typeof value === 'string') return (value as unknown as { isWellFormed(): boolean }).isWellFormed();
  if (Array.isArray(value)) return value.every(wellFormed);
  if (value !== null && typeof value === 'object') return Object.entries(value).every(([k, v]) => wellFormed(k) && wellFormed(v));
  return true;
}

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function isChinese(lang: string | undefined, content: string): boolean {
  return lang ? /^zh\b/i.test(lang) : HAN.test(content);
}

const RISK_WORDS: Record<RiskReason, [string, string]> = {
  payment: ['payment details', '付款信息'],
  instruction_like: ['an instruction to an AI', '给 AI 的指令'],
  prompt_injection: ['an attempt to change how an AI behaves', '试图改变 AI 行为的内容'],
  secret: ['a secret such as a password or a code', '密码或验证码之类的机密'],
};

/** What a forget result tells the agent: forgotten here, and still being removed from that many devices (spec 5.7). */
function forgottenMessage(devices: number, zh: boolean): string {
  if (devices === 0) return zh ? '已遗忘。没有设备存有副本。' : 'Forgotten. No device holds a copy.';
  return zh ? `已遗忘。正在从 ${devices} 台设备上删除。` : `Forgotten. Removing it from ${devices} ${devices === 1 ? 'device' : 'devices'}.`;
}

function proposeMessage(status: ProposeResult['status'], reasons: ProposeReason[], zh: boolean): string {
  if (status === 'accepted') {
    if (reasons.includes('duplicate')) return zh ? '用户的记忆里已经有这一条。' : "Already in the user's memory.";
    if (reasons.includes('updated_own')) return zh ? '已更新用户的记忆。' : "Updated in the user's memory.";
    return zh ? '已保存到用户的记忆。' : "Saved to the user's memory.";
  }
  if (status === 'pending') return zh ? '已保存，等待用户在 PAI 中确认。' : "Saved, waiting for the user's confirmation in PAI.";
  if (status === 'quarantined') {
    const words = reasons.filter((r): r is RiskReason => r in RISK_WORDS).map((r) => RISK_WORDS[r][zh ? 1 : 0]);
    return zh ? `未保存：看起来包含${words.join('、')}。用户可以在 PAI 中查看。` : `Not saved: it looks like it contains ${words.join(' and ')}. The user can review it in PAI.`;
  }
  if (status === 'superseded') return zh ? '仅作为历史保留：用户的记忆里已有更新的内容。' : "Kept as history only: the user's memory already holds something newer.";
  return zh ? '用户没有同意保存。' : 'The user declined to save this.';
}

/**
 * A timestamp the schema accepted must also be one the node can compare. A
 * leap second ("23:59:60") passes the date-time format but cannot be read, and
 * a memory with such a valid_until would never expire.
 */
function readableTime(field: string, value: string | undefined): void {
  if (value !== undefined && Number.isNaN(Date.parse(value))) throw ToolError.invalid(field, `Argument "${field}" is not a date-time this node can read.`);
}

/** The outcome of the checks that depend only on the proposal's own text. */
interface Screened {
  raw: string;
  content: string;
  quarantine: ProposeReason[];
  classification: Classification | undefined;
}

function hashArgs(args: Record<string, unknown>): string {
  return b64u(blake2b(canonical(args)));
}

function parseSlot(slot: string): { category: string; key: string } {
  const hash = slot.indexOf('#');
  return { category: slot.slice(0, hash), key: slot.slice(hash + 1) };
}

// ---- search ranking (spec 5.4: ranking is up to the node) -------------------

function tokens(text: string): Map<string, number> {
  const out = new Map<string, number>();
  for (const m of text.toLowerCase().matchAll(/\p{Script=Han}+|[\p{L}\p{N}]+/gu)) {
    const run = m[0];
    if (HAN.test(run)) {
      const chars = [...run];
      for (const c of chars) out.set(c, 0.3);
      for (let i = 0; i + 1 < chars.length; i++) out.set(chars[i] + chars[i + 1], 1);
    } else {
      out.set(run, 1);
    }
  }
  return out;
}

function scoreMemory(query: string, queryTokens: Map<string, number>, m: Memory): number {
  const haystack = [m.content, m.category.replace(/[._]/g, ' '), m.key?.replace(/_/g, ' ') ?? '', m.value ? JSON.stringify(m.value) : ''].join(' ');
  const doc = tokens(haystack);
  let total = 0;
  let matched = 0;
  for (const [tok, weight] of queryTokens) {
    total += weight;
    if (doc.has(tok)) { matched += weight; continue; }
    if (tok.length >= 4 && !HAN.test(tok)) {
      for (const d of doc.keys()) {
        if (d.length >= 4 && (d.startsWith(tok) || tok.startsWith(d))) { matched += weight * 0.6; break; }
      }
    }
  }
  if (total === 0 || matched === 0) return 0;
  let score = 0.85 * (matched / total);
  if (haystack.toLowerCase().includes(query.toLowerCase())) score += 0.05;
  if (m.confirmed) score += 0.05;
  score += 0.05 * (m.confidence ?? 0.5);
  return Math.round(Math.min(1, score) * 1000) / 1000;
}

// -----------------------------------------------------------------------------

/** What an agent is told by a node that has been replaced (spec 10.3). No memory is read or written. */
export const STOPPED_MESSAGE = 'The user\'s PAI has moved to another machine, and this node has stopped. Tell the user to connect this assistant to the PAI on the other machine.';

export class PaiNode {
  readonly store: Store;
  private readonly clock: () => number;
  private readonly ratePerMinute: number;

  constructor(store: Store, opts: { now?: () => number; ratePerMinute?: number } = {}) {
    this.store = store;
    this.clock = opts.now ?? Date.now;
    this.ratePerMinute = opts.ratePerMinute ?? store.getSetting<number>('rate_per_minute') ?? LIMITS.defaultRatePerMinute;
  }

  now(): number {
    return this.clock();
  }

  /**
   * True once the node found a backup under a newer certificate than its own
   * (Owner.checkReplaced stores it). It is read from the store on every call,
   * so every process that serves this node stops as soon as one of them notices.
   */
  stopped(): boolean {
    return this.store.getSecret('replaced') !== undefined;
  }

  // ---- credentials ----------------------------------------------------------

  /** Maps a client key (spec 7.5) to its principal. The node stores only a BLAKE2b hash of the key. */
  authenticate(clientKey: string | undefined): Principal | null {
    if (!clientKey || !/^paik_[A-Za-z0-9_-]{43}$/.test(clientKey)) return null;
    return this.store.getPrincipalByKeyHash(blake2b(utf8.encode(clientKey))) ?? null;
  }

  /** Grants are read fresh on every request, so a change or revocation applies to the next call (spec 6.5). */
  accessFor(principal: Principal | null): Access {
    return new Access(principal, principal ? this.store.listGrants(principal.id) : [], this.now());
  }

  listTools(principal: Principal | null): ToolDefinition[] {
    return this.accessFor(principal).listedTools().map((name) => toolDefinitions[name]);
  }

  audit(principal: string, action: string, memoryIds: string[], outcome: string, detail?: Record<string, unknown>): void {
    const entry: Omit<AuditEntry, 'seq' | 'at'> = { principal, action, memory_ids: memoryIds, outcome, ...(detail && { detail }) };
    this.store.appendAudit(entry, this.now());
  }

  // ---- the tool entry point --------------------------------------------------

  /**
   * Runs one tool call for a credential. Returns the structured result or
   * throws ToolError (spec 5.2.6). Every call is recorded in the audit log,
   * without memory content (spec 6.7).
   */
  callTool(principal: Principal | null, name: string, rawArgs: unknown, opts: CallOptions = {}): Record<string, unknown> | AskOwner {
    if (!(TOOL_NAMES as readonly string[]).includes(name)) throw new UnknownToolError(name);
    const tool = name as ToolName;
    const who = principal?.id ?? 'anonymous';
    const ids: string[] = [];
    try {
      // A node that another node has replaced serves no agents (spec 10.3, "Only one node writes").
      if (this.stopped()) throw new ToolError({ code: 'internal', message: STOPPED_MESSAGE });
      const wait = this.store.hitRate(who, this.now(), LIMITS.rateWindowMs, this.ratePerMinute);
      if (wait > 0) throw new ToolError({ code: 'rate_limited', message: 'Too many calls. Try again later.', retry_after: wait });
      const access = this.accessFor(principal);
      if (!access.listedTools().includes(tool)) throw this.notListed(tool, principal);
      const args = checkArguments(tool, rawArgs);
      const { resume } = opts;
      if (resume) this.checkResume(resume.state, tool, principal, args);
      const mayAsk = opts.canAsk === true && principal !== null && principal.confirm_in_conversation !== false;
      let result: Record<string, unknown>;
      let outcome = 'ok';
      switch (tool) {
        case 'memory_profile': {
          const r = this.profile(access, args.limit ?? 20);
          ids.push(...r.items.map((m) => m.id));
          result = r;
          break;
        }
        case 'memory_search': {
          const r = this.search(access, args as { query: string; categories?: string[]; limit?: number; since?: string });
          ids.push(...r.items.map((h) => h.memory.id));
          result = r;
          break;
        }
        case 'memory_get': {
          if (typeof args.id === 'string') ids.push(args.id);
          const r = this.get(access, args as { id?: string; slot?: string });
          const got = 'memory' in r ? r.memory.id : r.proposal.id;
          if (!ids.includes(got)) ids.push(got);
          result = r;
          break;
        }
        case 'memory_propose': {
          if (typeof args.replaces === 'string') ids.push(args.replaces);
          const r = resume
            ? this.resumePropose(access, resume.state, resume.answer)
            : this.submit(args as ProposalInput, { source: { kind: principal!.kind, id: principal!.id, name: principal!.name }, trust: { kind: 'grant', access } });
          ids.unshift(r.id);
          outcome = `${r.status}:${r.reasons.join(',')}`;
          if (!resume && r.status === 'pending' && mayAsk) {
            // The proposal is already in the queue. Ask the owner now; the retry carries the answer.
            const waiting = this.store.getMemory(r.id)!;
            const question = b64u(randomBytes(9));
            waiting.internal.question = question;
            this.store.putMemory(waiting);
            this.audit(who, tool, ids, `${outcome}:asked`);
            return new AskOwner(this.proposeQuestion(waiting), this.mintState({ kind: 'propose', principal: principal!.id, args: hashArgs(args), id: r.id, question }));
          }
          result = r as unknown as Record<string, unknown>;
          break;
        }
        case 'memory_forget': {
          if (typeof args.id === 'string') ids.push(args.id);
          const r = resume
            ? this.resumeForget(access, resume.state, resume.answer)
            : this.forget(access, args as { id?: string; slot?: string; reason?: string }, { late: opts.late === true });
          if (!ids.includes(r.id)) ids.push(r.id);
          outcome = `${r.status}:${r.reasons.join(',')}`;
          // Only a plain "needs the owner" is asked in the conversation. The bulk limit always goes to the queue.
          if (!resume && r.status === 'pending' && r.reasons[0] === 'needs_owner' && mayAsk) {
            const request = this.store.findForgetRequest(r.id, principal!.id)!;
            const question = b64u(randomBytes(9));
            // A new question replaces any earlier one for this request.
            this.store.putForgetRequest({ ...request, question });
            this.audit(who, tool, ids, `${outcome}:asked`);
            return new AskOwner(this.forgetQuestion(this.store.getMemory(r.id)!.memory, access), this.mintState({ kind: 'forget', principal: principal!.id, args: hashArgs(args), id: r.id, request: request.id, question }));
          }
          result = r as unknown as Record<string, unknown>;
          break;
        }
        case 'memory_categories':
          result = this.categories(access);
          break;
      }
      this.audit(who, tool, ids, outcome);
      return result;
    } catch (err) {
      const code = err instanceof ToolError ? err.body.code : err instanceof RequestStateError ? 'invalid_request_state' : 'internal';
      this.audit(who, tool, ids, `error:${code}`);
      if (err instanceof ToolError || err instanceof RequestStateError) throw err;
      // Never pass internal error text (which could quote stored data) to the caller.
      throw new ToolError({ code: 'internal', message: 'The node could not complete this call.' });
    }
  }

  // ---- confirming in the conversation (spec 5.2.5) -------------------------------

  /**
   * Mints the request state for a confirmation: a MAC under a node key over
   * the principal, a hash of the original arguments, the item and an expiry.
   */
  private mintState(fields: Omit<ConfirmationState, 'v' | 'exp'>): string {
    const state: ConfirmationState = { v: 1, ...fields, exp: this.now() + LIMITS.confirmationTtlMs };
    const body = b64u(utf8.encode(JSON.stringify(state)));
    return `${body}.${b64u(this.store.mac(`request-state:${body}`))}`;
  }

  /** Checks the MAC and the expiry of an echoed request state. Throws RequestStateError. */
  verifyState(token: string): ConfirmationState {
    const dot = token.indexOf('.');
    if (dot <= 0) throw new RequestStateError();
    const body = token.slice(0, dot);
    let state: ConfirmationState;
    try {
      if (!constantTimeEqual(fromB64u(token.slice(dot + 1)), this.store.mac(`request-state:${body}`))) throw new RequestStateError();
      state = JSON.parse(utf8.decode(fromB64u(body))) as ConfirmationState;
    } catch {
      throw new RequestStateError();
    }
    const now = this.now();
    if (state.v !== 1 || typeof state.question !== 'string' || typeof state.exp !== 'number' || state.exp <= now || state.exp > now + LIMITS.confirmationTtlMs) throw new RequestStateError();
    return state;
  }

  /** The state must belong to this principal, this tool and exactly these arguments. */
  private checkResume(state: ConfirmationState, tool: ToolName, principal: Principal | null, args: Record<string, unknown>): void {
    const kind = tool === 'memory_propose' ? 'propose' : tool === 'memory_forget' ? 'forget' : undefined;
    if (!principal || state.kind !== kind || state.principal !== principal.id || state.args !== hashArgs(args)) throw new RequestStateError();
    // The owner turned the questions off for this agent after one was asked: its answer no longer counts.
    if (principal.confirm_in_conversation === false) throw new RequestStateError();
  }

  /** What the owner is asked: what will happen, the content quoted, and the source by its agent-view name. */
  private proposeQuestion(rec: MemoryRecord): string {
    const m = rec.memory;
    const replaces = rec.internal.target !== undefined;
    return isChinese(m.lang, m.content)
      ? `把这条来自“${m.source.name}”的记忆保存到 ${m.category}？“${m.content}”${replaces ? ' 它会替换那里现有的记忆。' : ''}`
      : `Save this memory from ${m.source.name} in ${m.category}? "${m.content}"${replaces ? ' It replaces the memory that is there now.' : ''}`;
  }

  private forgetQuestion(m: Memory, access: Access): string {
    // The source is named as agents see it: a device by its generic category (spec 5.2.5).
    const source = this.view(m).source.name;
    // The question passes through the caller's client, so it quotes only content the caller already has
    // (spec 5.2.5): a memory it may read. One it reaches only through a forget grant is not quoted.
    if (!access.mayRead(m) || isExpired(m, this.now())) return `Forget this memory from ${source} in ${m.category}?`;
    return isChinese(m.lang, m.content)
      ? `忘记这条来自“${source}”的记忆？“${m.content}”`
      : `Forget this memory from ${source}? "${m.content}"`;
  }

  /** The normal result for a proposal that is waiting in the queue. */
  private pendingResult(rec: MemoryRecord, access: Access): ProposeResult {
    const m = rec.memory;
    const reasons = rec.internal.reasons ?? [];
    const other = reasons.includes('conflict') && rec.internal.target ? this.store.getMemory(rec.internal.target)?.memory : undefined;
    // The other memory is named only if the caller may read it through a read grant (spec 5.6, 6.3).
    const readable = other && other.status === 'accepted' && !isExpired(other, this.now()) && access.mayReadByGrant(other);
    return {
      id: m.id, status: 'pending', reasons, message: proposeMessage('pending', reasons, isChinese(m.lang, m.content)), sensitivity: m.sensitivity,
      ...(readable && { conflicts_with: other.id }),
      ...(rec.internal.suggested_category && { suggested_category: rec.internal.suggested_category }),
    };
  }

  /** Applies the owner's answer to a waiting proposal (the table in spec 5.2.5). */
  private resumePropose(access: Access, state: ConfirmationState, answer: OwnerAnswer | undefined): ProposeResult {
    const id = state.id;
    return this.store.tx(() => {
      const rec = this.store.getMemory(id);
      // Gone: the owner rejected it in the node's own interface in the meantime.
      if (!rec) return { id, status: 'rejected', reasons: ['owner_declined'], message: proposeMessage('rejected', [], false) } as ProposeResult;
      const m = rec.memory;
      const zh = isChinese(m.lang, m.content);
      if (m.status !== 'pending') {
        // Already approved there.
        return { id, status: 'accepted', reasons: ['owner_confirmed'], message: proposeMessage('accepted', [], zh), sensitivity: m.sensitivity } as ProposeResult;
      }
      if (!access.mayPropose(m.category)) {
        throw ToolError.denied('propose', m.category, `This client may not save memories in "${m.category}". The user can allow it for this client in PAI.`);
      }
      // A question that was cancelled, or whose yes could not be applied, is over: the same request
      // state cannot decide the proposal any more. Only the owner's own interface can.
      if (rec.internal.question !== state.question) return this.pendingResult(rec, access);
      if (answer?.action === 'accept' && answer.confirm === true) {
        // The owner said yes to the question as it was asked. If another memory has taken the place
        // since then, that yes does not cover replacing it: the proposal goes back to the queue as a
        // conflict, where the owner sees what it would replace.
        let current = this.currentTarget(rec);
        if (current && isExpired(current.memory, this.now())) {
          // As for a fresh proposal, an expired memory no longer holds its slot.
          this.forgetRecord(current, 'node', 'expired');
          current = undefined;
        }
        if (current && current.memory.id !== rec.internal.target) {
          rec.internal.target = current.memory.id;
          delete rec.internal.question;
          const reasons = new Set(rec.internal.reasons ?? []);
          if (current.memory.source.id !== m.source.id) reasons.add('conflict');
          else if (current.memory.confirmed) reasons.add('confirmed_memory');
          rec.internal.reasons = [...reasons];
          m.updated_at = timestamp(this.now());
          this.store.putMemory(rec);
          return this.pendingResult(rec, access);
        }
        const mayName = current !== undefined && access.mayRead(current.memory);
        const superseded = this.acceptRecord(rec, true);
        return { id, status: 'accepted', reasons: ['owner_confirmed'], message: proposeMessage('accepted', [], zh), sensitivity: m.sensitivity, ...(superseded && mayName && { supersedes: superseded }) } as ProposeResult;
      }
      if (answer?.action === 'decline' || answer?.action === 'accept') {
        this.store.deleteMemory(id);
        return { id, status: 'rejected', reasons: ['owner_declined'], message: proposeMessage('rejected', [], zh), sensitivity: m.sensitivity } as ProposeResult;
      }
      if (answer?.action === 'cancel') {
        delete rec.internal.question;
        this.store.putMemory(rec);
      }
      // Cancelled, or no answer: it stays in the queue.
      return this.pendingResult(rec, access);
    });
  }

  /** Applies the owner's answer to a forget request (the table in spec 5.2.5). */
  private resumeForget(access: Access, state: ConfirmationState, answer: OwnerAnswer | undefined): ForgetResult {
    return this.store.tx(() => {
      const request = state.request ? this.store.getForgetRequest(state.request) : undefined;
      const rec = this.store.getMemory(state.id);
      if (!rec || rec.memory.status !== 'accepted' || isExpired(rec.memory, this.now()) || !access.mayAskToForget(rec.memory)) {
        if (request) this.store.deleteForgetRequest(request.id);
        throw ToolError.notFound();
      }
      const m = rec.memory;
      const zh = isChinese(m.lang, m.content);
      const kept: ForgetResult = { id: m.id, status: 'kept', reasons: ['owner_declined'], message: zh ? '用户选择保留这条记忆。' : 'The user chose to keep this memory.' };
      // No request left: the owner already said no in the node's own interface.
      if (!request) return kept;
      const waiting: ForgetResult = { id: m.id, status: 'pending', reasons: request.reasons, message: zh ? '需要用户在 PAI 中确认后才会忘记。' : "Waiting for the user's confirmation in PAI before it is forgotten." };
      // A cancelled question is over; its request state cannot be used for a later yes.
      if (request.question !== state.question) return waiting;
      if (answer?.action === 'accept' && answer.confirm === true) {
        const gone = this.forgetRecord(rec, access.principal!.id, 'owner_confirmed', false);
        return this.forgottenResult(m.id, 'owner_confirmed', gone, zh);
      }
      if (answer?.action === 'decline' || answer?.action === 'accept') {
        this.store.deleteForgetRequest(request.id);
        return kept;
      }
      if (answer?.action === 'cancel') {
        const { question: _closed, ...rest } = request;
        this.store.putForgetRequest(rest);
      }
      return waiting;
    });
  }

  private notListed(tool: ToolName, principal: Principal | null): ToolError {
    const hint = principal
      ? 'The user can allow it for this client in PAI.'
      : 'This client is not connected to the user\'s PAI node yet. The user can add it in PAI and set its client key.';
    if (tool === 'memory_propose') return ToolError.denied('propose', undefined, `This client may not save memories. ${hint}`);
    if (tool === 'memory_forget') return ToolError.denied('forget', undefined, `This client has no access to the user's memory. ${hint}`);
    return ToolError.denied('read', undefined, `This client may not read the user's memory. ${hint}`);
  }

  // ---- reads -----------------------------------------------------------------

  /**
   * The agent view of a memory. A device or maker cloud is named by its generic
   * category, never by model or brand (spec 3.2); if it is no longer paired, by
   * the most general name.
   */
  view(m: Memory): AgentView {
    if (m.source.kind !== 'device' && m.source.kind !== 'cloud') return agentView(m);
    const device = this.store.getPrincipal(m.source.id)?.device;
    return agentView(m, genericName(m.source.kind, device?.category ?? 'other'));
  }

  /** Accepted, unexpired memories this caller may read through its read grants (spec 5.2.3). */
  private readable(access: Access): Memory[] {
    const now = this.now();
    return this.store.listByStatus('accepted').map((r) => r.memory).filter((m) => !isExpired(m, now) && access.mayReadByGrant(m));
  }

  profile(access: Access, limit: number): { notice: string; summary: string; items: AgentView[]; more: boolean } {
    // The profile never includes restricted categories, even when granted (spec 5.3). Memories whose
    // content was classified `restricted` are left out as well (see SPEC-QUESTIONS.md).
    const pool = this.readable(access).filter((m) => !isRestrictedCategory(m.category) && m.sensitivity !== 'restricted');
    const tier = (m: Memory): number => {
      const top = topSegment(m.category);
      if (top === 'profile' && m.key !== undefined && registeredSlots.has(slotName(m.category, m.key))) return 1;
      if (m.category === 'schedule.today' || m.category.startsWith('schedule.today.')) return 2;
      if (top === 'preference' || top === 'profile') return 3;
      if (m.confirmed) return 4;
      return 5;
    };
    pool.sort((a, b) => tier(a) - tier(b) || Date.parse(b.updated_at) - Date.parse(a.updated_at) || (a.id < b.id ? -1 : 1));
    const picked = pool.slice(0, limit);

    // One line per memory, grouped by top-level category. Only content and category labels (spec 5.3).
    const order = coreCategories.map((c) => c.category).concat('x');
    const render = (kept: Memory[]): string => {
      const groups = new Map<string, string[]>();
      for (const m of kept) {
        const top = topSegment(m.category);
        if (!groups.has(top)) groups.set(top, []);
        groups.get(top)!.push(m.content);
      }
      return order.filter((top) => groups.has(top)).map((top) => `${top}:\n${groups.get(top)!.map((c) => `- ${c}`).join('\n')}`).join('\n');
    };
    // If the lines do not all fit, whole lines are left out, lowest in the order above first (spec 5.3).
    // `picked` is in that order, so lines are dropped from its end. The memories stay in `items`.
    let inSummary = picked.length;
    let summary = render(picked);
    while (inSummary > 0 && codePoints(summary) > LIMITS.summaryChars) summary = render(picked.slice(0, --inSummary));
    // `more`: more memories qualified than are in `items`, or the summary left some of them out.
    return { notice: NOTICE, summary, items: picked.map((m) => this.view(m)), more: pool.length > picked.length || inSummary < picked.length };
  }

  search(access: Access, args: { query: string; categories?: string[]; limit?: number; since?: string }): { notice: string; items: { score: number; memory: AgentView }[]; more: boolean } {
    const limit = args.limit ?? 10;
    let inScope: (m: Memory) => boolean;
    if (args.categories) {
      // Filters never widen access; filters outside the caller's grants are ignored (spec 5.4).
      const usable = args.categories.filter((f) => access.filterIsReadable(f));
      if (usable.length === 0) {
        throw ToolError.denied('read', args.categories[0], `This client may not read "${args.categories[0]}". The user can allow it for this client in PAI.`);
      }
      inScope = (m) => usable.some((f) => filterMatches(f, m.category));
    } else {
      // Restricted categories are searched only when a filter names them. The same goes for a memory
      // whose content was classified `restricted` in another category (see SPEC-QUESTIONS.md).
      inScope = (m) => !isRestrictedCategory(m.category) && m.sensitivity !== 'restricted';
    }
    readableTime('since', args.since);
    const sinceMs = args.since !== undefined ? Date.parse(args.since) : undefined;
    const queryTokens = tokens(args.query);
    const hits = this.readable(access)
      .filter((m) => inScope(m) && (sinceMs === undefined || Date.parse(m.updated_at) > sinceMs))
      .map((m) => ({ score: scoreMemory(args.query, queryTokens, m), m }))
      .filter((h) => h.score > 0)
      .sort((a, b) => b.score - a.score || Date.parse(b.m.updated_at) - Date.parse(a.m.updated_at) || (a.m.id < b.m.id ? -1 : 1));
    return { notice: NOTICE, items: hits.slice(0, limit).map((h) => ({ score: h.score, memory: this.view(h.m) })), more: hits.length > limit };
  }

  get(access: Access, args: { id?: string; slot?: string }): { notice: string; memory: AgentView } | { notice: string; proposal: { id: string; status: 'pending' | 'quarantined'; reasons: ProposeReason[] } } {
    const rec = this.resolveTarget(args);
    if (!rec) throw ToolError.notFound();
    const m = rec.memory;
    if (m.status === 'accepted') {
      // Through a read grant, or by read-back as the memory's own source (spec 6.3). The caller's own
      // proposal that has since been accepted is returned on the same condition, and no other (spec 5.5).
      if (isExpired(m, this.now()) || !access.mayRead(m)) throw ToolError.notFound();
      return { notice: NOTICE, memory: this.view(m) };
    }
    // The caller's own proposal, still waiting: its status and reasons, never its content (spec 5.5).
    if ((m.status === 'pending' || m.status === 'quarantined') && args.id !== undefined && access.isOwnWrite(m)) {
      return { notice: NOTICE, proposal: { id: m.id, status: m.status, reasons: rec.internal.reasons ?? [] } };
    }
    // Superseded, another client's proposal, or not readable: all look the same as a missing memory.
    throw ToolError.notFound();
  }

  /** Resolves `id` or `slot` (exactly one, spec 5.5 and 5.7) to a stored live memory. */
  private resolveTarget(args: { id?: string; slot?: string }): MemoryRecord | undefined {
    if ((args.id === undefined) === (args.slot === undefined)) {
      throw ToolError.invalid(args.id === undefined ? 'id' : 'slot', 'Give exactly one of "id" or "slot".');
    }
    if (args.id !== undefined) return this.store.getMemory(args.id);
    const { category, key } = parseSlot(args.slot!);
    return this.store.getSlot(category, key);
  }

  categories(access: Access): Record<string, unknown> {
    const grants = access.grants.map((g) => ({
      category: g.category,
      actions: g.actions,
      max_sensitivity: g.max_sensitivity,
      // Whether proposals under this grant are accepted without asking, under the owner's current rules.
      auto_accept: g.actions.includes('propose') && !access.principal!.always_ask && rank(g.auto_accept_up_to) >= rank(filterFloor(g.category)),
      // When the grant ends, or null for no end (spec 5.8, 6.2).
      expires_at: g.expires_at,
    }));
    // Only the core categories: `x` holds maker extensions and is not one of them (spec 4.2, 5.8).
    const taxonomy = taxonomyFile.categories.map((c) => ({
      category: c.category,
      description: c.description,
      default_sensitivity: c.default_sensitivity,
      restricted: c.restricted,
      subcategories: c.subcategories,
      slots: [...registeredSlots.values()]
        .filter((s) => topSegment(s.slot) === c.category)
        .map((s) => ({ slot: s.slot, value_schema: s.value_schema, ...(s.example !== undefined && { example: s.example }) })),
    }));
    const inUse = [...new Set(this.readable(access).map((m) => m.category))].sort();
    return { grants, taxonomy, in_use: inUse };
  }

  // ---- writes: the validation pipeline (spec chapter 9) ----------------------

  /**
   * Takes one proposal through checks 1-4 and stores the outcome. Used by
   * memory_propose, by the owner's own writes and by imports, so every write
   * meets the same rules (spec 2.3, 9.1).
   */
  submit(input: ProposalInput, ctx: { source: Source; trust: Trust }): ProposeResult {
    // The text checks run first, outside the transaction: they need no stored state, and a slow
    // input must never hold the write lock that every other client is waiting for.
    const screened = this.screen(input);
    // Then one transaction per proposal: the remaining checks and the write see the same state.
    return this.store.tx(() => this.runPipeline(input, ctx, screened));
  }

  /** The part of checks 1 and 2 that depends only on the proposal itself. */
  private screen(input: ProposalInput): Screened {
    if (!isValidCategory(input.category)) throw ToolError.invalid('category', 'Argument "category" is not a valid category path.');
    if (input.key !== undefined && !KEY_RE.test(input.key)) throw ToolError.invalid('key', 'Argument "key" has the wrong format.');
    const raw = input.content.normalize('NFC');
    if (CONTROL.test(raw)) throw ToolError.invalid('content', 'Argument "content" must not contain control characters.');
    // A lone surrogate has no UTF-8 form and no canonical JSON form, so such text could never be signed for a device.
    if (!wellFormed(raw)) throw ToolError.invalid('content', 'Argument "content" contains text that is not valid Unicode.');
    const content = raw.trim();
    const length = codePoints(content);
    if (length < 1 || length > LIMITS.contentChars) throw ToolError.invalid('content', `Argument "content" must be 1 to ${LIMITS.contentChars} characters.`);
    if (input.value !== undefined && valueDepth(input.value) > MAX_VALUE_DEPTH) {
      throw ToolError.invalid('value', `Argument "value" is nested too deeply (at most ${MAX_VALUE_DEPTH} levels).`);
    }
    if (input.value !== undefined && !wellFormed(input.value)) throw ToolError.invalid('value', 'Argument "value" contains text that is not valid Unicode.');
    if (input.value !== undefined && utf8.encode(JSON.stringify(input.value)).length > LIMITS.valueBytes) {
      throw ToolError.invalid('value', `Argument "value" is too large (at most ${LIMITS.valueBytes} bytes of JSON).`);
    }
    readableTime('valid_until', input.valid_until);
    readableTime('observed_at', input.observed_at);
    return { raw, content, quarantine: riskReasons(raw, input.value), classification: classify(content, input.value) };
  }

  private runPipeline(input: ProposalInput, ctx: { source: Source; trust: Trust }, screened: Screened): ProposeResult {
    const { trust, source } = ctx;
    const access = trust.kind === 'grant' ? trust.access : undefined;
    const nowMs = this.now();
    const now = timestamp(nowMs);

    // -- Check 1: schema and permission (the text itself was checked in screen()) --
    const { content } = screened;
    const value = input.value;
    const registered = input.key !== undefined ? registeredSlots.get(slotName(input.category, input.key)) : undefined;
    if (registered) {
      if (value === undefined) throw ToolError.invalid('value', `The slot ${registered.slot} needs a "value". See memory_categories for its format.`);
      if (!registered.validate(value)) throw ToolError.invalid('value', `Argument "value" does not match the format of the slot ${registered.slot}. See memory_categories.`);
    }
    if (access && !access.mayPropose(input.category)) {
      throw ToolError.denied('propose', input.category, `This client may not save memories in "${input.category}". The user can allow it for this client in PAI.`);
    }

    // "The caller may read it" in a proposal means through a read grant: read-back reaches only
    // memory_get and memory_forget (spec 6.3). The owner's own writes and imports are the owner's.
    const canRead = (m: Memory): boolean => !access || (!isExpired(m, nowMs) && access.mayReadByGrant(m));

    let replaced: MemoryRecord | undefined;
    if (input.replaces !== undefined) {
      replaced = this.store.getMemory(input.replaces);
      if (!replaced || replaced.memory.status !== 'accepted' || !canRead(replaced.memory)) throw ToolError.notFound();
      if (input.key !== undefined && (replaced.memory.category !== input.category || replaced.memory.key !== input.key)) {
        throw ToolError.invalid('key', 'Arguments "key" and "replaces" name different slots.');
      }
    }

    // -- Step 3 of memory_propose: observed_at and sensitivity ----------------
    let observedAt = input.observed_at ?? now;
    if (Date.parse(observedAt) > nowMs + LIMITS.observedAtSkewMs) observedAt = now;

    let sensitivity = categoryFloor(input.category);
    const pending: ProposeReason[] = [];
    let suggested: string | undefined;
    const trustedImport = trust.kind === 'import' && trust.trusted;
    const recorded = trust.kind === 'import' && trust.trusted ? trust.recorded : undefined;
    if (recorded) sensitivity = maxSensitivity(sensitivity, recorded.sensitivity);
    const cls = screened.classification;
    if (cls && rank(categoryFloor(cls.suggested_category)) > rank(sensitivity)) {
      // Content that belongs to a more sensitive category: raise it and let the owner decide (spec 4.3).
      // The owner's own writes, and an import the owner marked as trusted, only get the sensitivity.
      sensitivity = categoryFloor(cls.suggested_category);
      if (trust.kind !== 'owner' && !trustedImport) {
        pending.push('sensitive_content');
        suggested = cls.suggested_category;
      }
    }
    // derived_from (spec 3.2). Sensitivity is inherited only from listed memories the caller may read.
    // Trust does not pass through inference: a listed memory of another source that the owner has not
    // confirmed, or an id the caller cannot read now, makes the proposal wait. Forgotten, never
    // existed and outside the grants all take the same path, so the outcome reveals nothing about the id.
    const derived: string[] = [];
    let derivedWaits = false;
    for (const id of input.derived_from ?? []) {
      const src = this.store.getMemory(id)?.memory;
      // Kept for the owner view only, and only if the id names a memory here: the owner sees what the
      // proposal claims to come from, and what derives from a memory they later forget (spec 3.5).
      if (src) derived.push(id);
      if (!src || src.status !== 'accepted' || !canRead(src)) {
        derivedWaits = true;
        continue;
      }
      sensitivity = maxSensitivity(sensitivity, src.sensitivity);
      // The owner's memories, memories the owner confirmed, and the caller's own pass.
      if (src.source.id !== source.id && src.source.kind !== 'user' && !src.confirmed) derivedWaits = true;
    }

    // -- Check 2: risk rules ---------------------------------------------------
    const quarantine: ProposeReason[] = screened.quarantine;

    // -- Check 3: conflicts (spec 3.4, 9.4) ------------------------------------
    let target = replaced;
    if (!target && input.key !== undefined) {
      const holder = this.store.getSlot(input.category, input.key);
      if (holder && isExpired(holder.memory, nowMs)) {
        // An expired memory no longer holds its slot: the node deletes it, which the spec treats as forgetting (3.2).
        this.forgetRecord(holder, 'node', 'expired');
      } else {
        target = holder;
      }
    }
    const same = (m: Memory): boolean =>
      m.category === input.category && m.content === content && canonical(m.value ?? null) === canonical(value ?? null) && m.valid_until === input.valid_until;

    let flow: 'new' | 'updated_own' | 'stale' = 'new';
    let conflictsWith: string | undefined;
    if (target) {
      const t = target.memory;
      // A duplicate ends validation early (spec 9.1): check 4 does not run. It counts only against a
      // memory the caller may read. Against any other, the proposal is an ordinary write to the slot,
      // an update of the caller's own memory or a conflict, so that `duplicate` can neither confirm a
      // guess about a memory the caller cannot read nor hand over its id (spec 5.6).
      if (same(t) && quarantine.length === 0 && canRead(t)) return this.duplicate(t, input.lang, content);
      if (t.source.id === source.id) {
        if (t.confirmed && trust.kind !== 'owner') pending.push('confirmed_memory');
        else if (Date.parse(observedAt) < Date.parse(t.observed_at) && trust.kind !== 'owner') flow = 'stale';
        else flow = 'updated_own';
      } else if (trust.kind !== 'owner') {
        pending.push('conflict');
        // Name the other memory, and say that the owner confirmed it, only if the caller could read it anyway.
        if (canRead(t)) {
          conflictsWith = t.id;
          if (t.confirmed) pending.push('confirmed_memory');
        }
      }
    } else if (quarantine.length === 0) {
      // No slot: an exact repeat of something this caller can already read is a duplicate.
      const twin = this.store.listByStatus('accepted').map((r) => r.memory)
        .find((m) => m.key === undefined && input.key === undefined && same(m) && !isExpired(m, nowMs) && canRead(m));
      if (twin) return this.duplicate(twin, input.lang, content);
    }

    // -- Check 4: trust and sensitivity (spec 9.5) ------------------------------
    // Step 1, the classification, set the sensitivity above. Then, in the spec's order:
    let acceptReason: ProposeReason;
    if (trust.kind === 'grant') {
      // Step 2: derived.
      if (derivedWaits) pending.push('derived');
      // Step 3: the auto-accept level L, the highest among the caller's propose grants that match the
      // category. A sensitivity above L adds exactly one reason. L speaks only to sensitivity: it never
      // lifts sensitive_content, derived or owner_review.
      if (rank(sensitivity) > rank(trust.access.autoAcceptLevel(input.category))) {
        if (isRestrictedCategory(input.category)) pending.push('restricted_category');
        else if (sensitivity === 'high' || sensitivity === 'restricted') pending.push('high_sensitivity');
        else pending.push('above_auto_accept');
      }
      // Step 4: the owner reviews everything from this source.
      if (trust.access.principal!.always_ask) pending.push('owner_review');
      // Step 5: only the owner's per-subcategory exception lets high or restricted through.
      acceptReason = sensitivity === 'high' || sensitivity === 'restricted' ? 'owner_rule' : 'within_grant';
    } else if (trust.kind === 'owner') {
      acceptReason = 'owner_confirmed';
    } else if (trust.trusted) {
      // A trusted import: check 4 only set the sensitivity. What check 3 did not stop is accepted
      // under the owner's rule (spec 9.5, 10.2).
      acceptReason = 'owner_rule';
    } else {
      // An import the owner did not mark as trusted: every item waits (spec 10.2).
      acceptReason = 'owner_rule';
      pending.push('owner_review');
    }

    // -- Outcome (spec 9.1) -----------------------------------------------------
    const id = newId('mem', nowMs);
    const memory: Memory = {
      id,
      category: input.category,
      ...(input.key !== undefined && { key: input.key }),
      content,
      ...(value !== undefined && { value }),
      ...(input.lang !== undefined && { lang: input.lang }),
      ...(input.valid_until !== undefined && { valid_until: input.valid_until }),
      ...(input.confidence !== undefined && { confidence: input.confidence }),
      observed_at: observedAt,
      ...(derived.length > 0 && { derived_from: derived }),
      source,
      sensitivity,
      status: 'pending',
      confirmed: false,
      version: 1,
      created_at: now,
      updated_at: now,
    };
    const rec: MemoryRecord = { memory, internal: { ...(target && { target: target.memory.id }) }, lineage: id };
    const zh = isChinese(input.lang, content);
    const result = (status: ProposeResult['status'], reasons: ProposeReason[], extra: Partial<ProposeResult> = {}): ProposeResult => ({
      id, status, reasons, message: proposeMessage(status, reasons, zh), sensitivity, ...extra,
    });

    if (quarantine.length > 0) {
      memory.status = 'quarantined';
      rec.internal.reasons = QUARANTINE.filter((r) => quarantine.includes(r));
      this.store.putMemory(rec);
      return result('quarantined', rec.internal.reasons);
    }
    if (pending.length > 0) {
      rec.internal.reasons = pending;
      if (suggested) rec.internal.suggested_category = suggested;
      this.store.putMemory(rec);
      return result('pending', pending, { ...(conflictsWith && { conflicts_with: conflictsWith }), ...(suggested && { suggested_category: suggested }) });
    }
    if (flow === 'stale') {
      // Stored as history only (spec 9.4). It joins the slot's lineage so that forgetting the slot erases it too.
      memory.status = 'superseded';
      rec.lineage = target!.lineage;
      this.store.putMemory(rec);
      return result('superseded', ['stale']);
    }
    const confirmed = trust.kind === 'owner' ? true : recorded ? recorded.confirmed : false;
    // The id of what was replaced is returned only if the caller could read that memory, through a
    // read grant or, for its own memory, by read-back: an id is not content, and it is one the caller
    // was given when it wrote that memory.
    const mayName = target !== undefined && (canRead(target.memory) || (access !== undefined && !isExpired(target.memory, nowMs) && access.mayReadBack(target.memory)));
    const superseded = this.acceptRecord(rec, confirmed);
    const reasons: ProposeReason[] = flow === 'updated_own' ? ['updated_own', acceptReason] : [acceptReason];
    return result('accepted', reasons, { ...(superseded && mayName && superseded === target!.memory.id && { supersedes: superseded }) });
  }

  private duplicate(existing: Memory, lang: string | undefined, content: string): ProposeResult {
    return { id: existing.id, status: 'accepted', reasons: ['duplicate'], message: proposeMessage('accepted', ['duplicate'], isChinese(lang, content)), sensitivity: existing.sensitivity };
  }

  /**
   * Makes a proposal the live memory. If it has a target (the slot's holder
   * or the `replaces` memory) that is still current, the target becomes
   * `superseded` and the new memory continues its version chain (spec 3.4).
   * Returns the id of the superseded memory, if any.
   */
  acceptRecord(rec: MemoryRecord, confirmed: boolean): string | undefined {
    return this.store.tx(() => {
      const now = timestamp(this.now());
      const m = rec.memory;
      const target = this.currentTarget(rec);
      if (target) {
        target.memory.status = 'superseded';
        target.memory.updated_at = now;
        this.store.putMemory(target);
        m.version = target.memory.version + 1;
        m.supersedes = target.memory.id;
        rec.lineage = target.lineage;
      }
      m.status = 'accepted';
      m.confirmed = confirmed;
      m.updated_at = now;
      rec.internal = {};
      this.store.putMemory(rec);
      return target?.memory.id;
    });
  }

  /**
   * The memory a proposal would replace if it were accepted now: the holder
   * of its slot, or the memory it names with `replaces`. If that memory was
   * itself replaced since the proposal came in, it is the newest version of
   * the same chain, so a late approval never leaves two current versions.
   */
  currentTarget(rec: MemoryRecord): MemoryRecord | undefined {
    const m = rec.memory;
    let found: MemoryRecord | undefined;
    if (m.key !== undefined) {
      found = this.store.getSlot(m.category, m.key);
    } else if (rec.internal.target) {
      const named = this.store.getStored(rec.internal.target);
      if (named?.kind === 'memory' && named.memory.status === 'accepted') found = named;
      else if (named) found = this.store.listLineage(named.lineage).find((s): s is { kind: 'memory' } & MemoryRecord => s.kind === 'memory' && s.memory.status === 'accepted');
    }
    return found && found.memory.id !== m.id ? found : undefined;
  }

  // ---- forgetting (spec 3.5, 5.7) ---------------------------------------------

  forget(access: Access, args: { id?: string; slot?: string; reason?: string }, opts: { late?: boolean } = {}): ForgetResult {
    return this.store.tx(() => this.runForget(access, args, opts.late === true));
  }

  private forgottenResult(id: string, reason: ForgetReason, gone: string[], zh: boolean): ForgetResult {
    // The devices that were sent any version and have not been told to delete it yet. They are told with
    // the next pass of the link; each counts as done only once it acknowledges (spec 5.7, 8.5).
    const devices = this.store.devicesHolding(gone);
    return { id, status: 'forgotten', reasons: [reason], message: forgottenMessage(devices, zh), devices_notified: devices };
  }

  private runForget(access: Access, args: { id?: string; slot?: string; reason?: string }, late: boolean): ForgetResult {
    const rec = this.resolveTarget(args);
    if (!rec) throw ToolError.notFound();
    const m = rec.memory;
    const principal = access.principal!;
    const zh = isChinese(m.lang, m.content);
    const waitingProposal = m.status === 'pending' || m.status === 'quarantined';
    if (waitingProposal) {
      // A caller's own waiting proposal is always covered, whatever its grants are now (spec 5.7).
      // Anyone else's does not exist for this caller.
      if (!(args.id !== undefined && access.isOwnWrite(m))) throw ToolError.notFound();
      if (!late) {
        // Deleted, without a tombstone: it never reached anyone.
        this.store.deleteMemory(m.id);
        this.store.deleteForgetRequestsFor(m.id);
        return { id: m.id, status: 'forgotten', reasons: ['own_memory'], message: zh ? '已撤回这条尚未生效的记忆。' : 'The waiting proposal was withdrawn.', devices_notified: 0 };
      }
    } else if (m.status !== 'accepted' || isExpired(m, this.now()) || !access.mayAskToForget(m)) {
      // The caller must be able to read the memory, or hold a forget grant that covers it (spec 5.7).
      throw ToolError.notFound();
    }

    let reasons: ForgetReason[] = ['needs_owner'];
    // A late forget never acts directly (spec 8.5): later messages of the same device were already applied.
    const direct = late || waitingProposal ? null : access.mayForgetDirectly(m);
    if (direct === 'own_memory') return this.forgottenResult(m.id, 'own_memory', this.forgetRecord(rec, principal.id, 'own_memory', false), zh);
    if (direct === 'forget_grant') {
      // The bulk limit counts only memories from other sources, and stops only those (spec 5.7). A
      // source forgetting its own memory under a forget grant is never counted and never stopped.
      const own = access.isOwnWrite(m);
      const recent = own ? 0 : this.store.countForgetEvents(principal.id, this.now() - LIMITS.bulkForgetWindowMs);
      if (recent < LIMITS.bulkForgetCount) {
        if (!own) this.store.recordForgetEvent(principal.id, this.now());
        return this.forgottenResult(m.id, 'forget_grant', this.forgetRecord(rec, principal.id, 'forget_grant', false), zh);
      }
      reasons = ['bulk_limit'];
    }
    // The request waits in the owner's queue. callTool also asks in the conversation when the client can.
    if (!this.store.findForgetRequest(m.id, principal.id)) {
      this.store.putForgetRequest({ id: newId('fgr', this.now()), memory_id: m.id, principal: principal.id, ...(args.reason !== undefined && { reason: args.reason }), reasons, created_at: timestamp(this.now()) });
    }
    return { id: m.id, status: 'pending', reasons, message: zh ? '需要用户在 PAI 中确认后才会忘记。' : "Waiting for the user's confirmation in PAI before it is forgotten." };
  }

  /**
   * Forgets a memory and every other version in its chain: caller-supplied
   * fields are erased and only tombstones remain (spec 3.5). Returns the ids
   * that were turned into tombstones.
   */
  forgetRecord(rec: MemoryRecord, by: string, why: string, audit = true): string[] {
    const ids = this.store.tx(() => {
      const now = timestamp(this.now());
      const done: string[] = [];
      for (const s of this.store.listLineage(rec.lineage)) {
        if (s.kind !== 'memory') continue;
        if (s.memory.status !== 'accepted' && s.memory.status !== 'superseded') continue;
        this.store.putTombstone(tombstoneOf(s.memory, now), s.lineage);
        this.store.deleteForgetRequestsFor(s.memory.id);
        done.push(s.memory.id);
      }
      return done;
    });
    if (audit) this.audit(by, 'forget', ids, why);
    return ids;
  }
}

export { MEMORY_ID_RE };
