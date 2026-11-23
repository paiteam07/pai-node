// The memory object (spec chapter 3) and the other records a node keeps.
import type { AutoAccept, Sensitivity } from './taxonomy.ts';

export type Status = 'accepted' | 'pending' | 'quarantined' | 'superseded' | 'forgotten';
export type SourceKind = 'agent' | 'device' | 'cloud' | 'user' | 'import';

export interface Source {
  kind: SourceKind;
  id: string;
  name: string;
}

/** A live memory in the owner view (spec 3.1). */
export interface Memory {
  id: string;
  category: string;
  key?: string;
  content: string;
  value?: Record<string, unknown>;
  lang?: string;
  valid_until?: string;
  confidence?: number;
  observed_at: string;
  derived_from?: string[];
  source: Source;
  sensitivity: Sensitivity;
  status: Exclude<Status, 'forgotten'>;
  confirmed: boolean;
  version: number;
  supersedes?: string;
  created_at: string;
  updated_at: string;
}

/** What is left of a forgotten memory (spec 3.5). */
export interface Tombstone {
  id: string;
  category: string;
  key?: string;
  status: 'forgotten';
  version: number;
  created_at: string;
  updated_at: string;
}

/** What tools return to agents (spec 3.7). */
export interface AgentView {
  id: string;
  category: string;
  key?: string;
  content: string;
  value?: Record<string, unknown>;
  lang?: string;
  valid_until?: string;
  confidence?: number;
  observed_at?: string;
  source: { kind: SourceKind; name: string };
  sensitivity: Sensitivity;
  confirmed: boolean;
  updated_at: string;
}

export type ProposeReason =
  | 'within_grant' | 'owner_rule' | 'owner_confirmed' | 'updated_own' | 'duplicate'
  | 'high_sensitivity' | 'restricted_category' | 'above_auto_accept' | 'sensitive_content' | 'derived' | 'conflict' | 'confirmed_memory' | 'owner_review'
  | 'instruction_like' | 'payment' | 'prompt_injection' | 'secret'
  | 'stale' | 'owner_declined';

export type ForgetReason = 'own_memory' | 'forget_grant' | 'owner_confirmed' | 'needs_owner' | 'bulk_limit' | 'owner_declined';

/** Node-internal bookkeeping stored next to a memory. Never leaves the node. */
export interface MemoryInternal {
  /** Why a pending or quarantined proposal is waiting. */
  reasons?: ProposeReason[];
  suggested_category?: string;
  /** The memory this proposal supersedes once accepted: the slot's holder or the `replaces` target at proposal time. */
  target?: string;
  /**
   * The id of the in-conversation question that is open for this proposal, if
   * any. Only the request state of that question can decide it. It is removed
   * when the question is cancelled or its yes cannot be applied, so the same
   * request state cannot be used again.
   */
  question?: string;
}

export interface MemoryRecord {
  memory: Memory;
  internal: MemoryInternal;
  /** All versions of one slot (or one `replaces` chain) share a lineage, so forgetting can erase every version. */
  lineage: string;
}

export type Action = 'read' | 'propose' | 'forget';

/** The grant object (spec 6.2). */
export interface Grant {
  id: string;
  principal: string;
  category: string;
  actions: Action[];
  max_sensitivity: Sensitivity;
  auto_accept_up_to: AutoAccept;
  expires_at: string | null;
  created_at: string;
}

/** What the node keeps about a paired device or maker cloud (spec 6.1, 7.4). */
export interface DeviceInfo {
  category: 'ai_glasses' | 'ai_earbuds' | 'ai_wearable' | 'ai_desk_device' | 'smart_home' | 'car' | 'phone' | 'computer' | 'other';
  maker: string;
  model: string;
  /** The device's Ed25519 signing key and X25519 encryption key, base64url. */
  sign_pk: string;
  enc_pk: string;
  /** The device's own inbox on the relay. */
  inbox: string;
  /**
   * Every `key_update` the node accepted from this device, oldest first (spec 7.6). This node
   * accepts none itself yet; it keeps those that came with a restored backup, so that a later
   * restore can still follow the signed chain (spec 10.3).
   */
  key_updates?: Record<string, unknown>[];
}

export interface Principal {
  id: string;
  kind: 'agent' | 'device' | 'cloud';
  name: string;
  /** Present exactly when kind is device or cloud. */
  device?: DeviceInfo;
  created_at: string;
  /** "Always ask": every proposal from this source waits for the owner (spec 9.5). */
  always_ask: boolean;
  /** False once the owner revoked the client key. */
  has_key: boolean;
  /**
   * False if the owner turned off in-conversation confirmation for this agent
   * (spec 5.2.5). Its items then always go to the queue. Absent means on.
   */
  confirm_in_conversation?: boolean;
  /**
   * Set once the owner unpaired this device (spec 7.6). Its grants are gone and nothing more is
   * sent to it; the record and its keys are kept only to read its acknowledgement of the
   * `unpaired` message with this downlink `seq`, and are deleted when that arrives or after 30 days.
   */
  unpaired?: { at: string; seq: number };
}

export interface ForgetRequest {
  id: string;
  memory_id: string;
  principal: string;
  /** The agent's own words, shown to the owner (spec 5.7). */
  reason?: string;
  reasons: ForgetReason[];
  created_at: string;
  /** The id of the in-conversation question that is open for this request, if any. Removed when it is cancelled. */
  question?: string;
}

export interface AuditEntry {
  seq: number;
  at: string;
  /** Principal id, "user" for the owner, or "anonymous" for an unknown credential. */
  principal: string;
  /** Tool name, or an owner action such as "owner.approve". */
  action: string;
  memory_ids: string[];
  outcome: string;
  /** Extra non-content facts, e.g. the categories of a bridge export. */
  detail?: Record<string, unknown>;
}

/**
 * The agent view of a memory (spec 3.7): no source id, status, version, supersedes, derived_from or created_at.
 * `sourceName` replaces the stored name for a device or maker cloud, whose name in this view is its
 * generic category and never a model or brand (spec 3.2).
 */
export function agentView(m: Memory, sourceName: string = m.source.name): AgentView {
  return {
    id: m.id,
    category: m.category,
    ...(m.key !== undefined && { key: m.key }),
    content: m.content,
    ...(m.value !== undefined && { value: m.value }),
    ...(m.lang !== undefined && { lang: m.lang }),
    ...(m.valid_until !== undefined && { valid_until: m.valid_until }),
    ...(m.confidence !== undefined && { confidence: m.confidence }),
    observed_at: m.observed_at,
    source: { kind: m.source.kind, name: sourceName },
    sensitivity: m.sensitivity,
    confirmed: m.confirmed,
    updated_at: m.updated_at,
  };
}

export function tombstoneOf(m: { id: string; category: string; key?: string; version: number; created_at: string }, forgottenAt: string): Tombstone {
  return { id: m.id, category: m.category, ...(m.key !== undefined && { key: m.key }), status: 'forgotten', version: m.version, created_at: m.created_at, updated_at: forgottenAt };
}

export function slotName(category: string, key: string): string {
  return `${category}#${key}`;
}

export function isExpired(m: { valid_until?: string }, nowMs: number): boolean {
  if (m.valid_until === undefined) return false;
  const until = Date.parse(m.valid_until);
  // A time that cannot be read (a leap second, for one) counts as past: a memory is never kept alive by a value nobody can interpret.
  return Number.isNaN(until) || until <= nowMs;
}

/** RFC 3339 with an explicit offset; the node writes its own timestamps in UTC. */
export function timestamp(ms: number): string {
  return new Date(ms).toISOString();
}

/** Deterministic JSON, for comparing structured values. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
}
