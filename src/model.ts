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
  | 'high_sensitivity' | 'restricted_category' | 'sensitive_content' | 'conflict' | 'confirmed_memory' | 'owner_review'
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

export interface Principal {
  id: string;
  kind: 'agent';
  name: string;
  created_at: string;
  /** "Always ask": every proposal from this source waits for the owner (spec 9.5). */
  always_ask: boolean;
  /** False once the owner revoked the client key. */
  has_key: boolean;
}

export interface ForgetRequest {
  id: string;
  memory_id: string;
  principal: string;
  /** The agent's own words, shown to the owner (spec 5.7). */
  reason?: string;
  reasons: ForgetReason[];
  created_at: string;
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

export function agentView(m: Memory): AgentView {
  const v: AgentView = { id: m.id, category: m.category, content: m.content, source: { kind: m.source.kind, name: m.source.name }, sensitivity: m.sensitivity, confirmed: m.confirmed, updated_at: m.updated_at };
  if (m.key !== undefined) v.key = m.key;
  if (m.value !== undefined) v.value = m.value;
  if (m.lang !== undefined) v.lang = m.lang;
  if (m.valid_until !== undefined) v.valid_until = m.valid_until;
  if (m.confidence !== undefined) v.confidence = m.confidence;
  v.observed_at = m.observed_at;
  // Field order follows spec 3.7.
  return {
    id: v.id, category: v.category, ...(v.key !== undefined && { key: v.key }), content: v.content,
    ...(v.value !== undefined && { value: v.value }), ...(v.lang !== undefined && { lang: v.lang }),
    ...(v.valid_until !== undefined && { valid_until: v.valid_until }), ...(v.confidence !== undefined && { confidence: v.confidence }),
    observed_at: v.observed_at, source: v.source, sensitivity: v.sensitivity, confirmed: v.confirmed, updated_at: v.updated_at,
  };
}

export function tombstoneOf(m: { id: string; category: string; key?: string; version: number; created_at: string }, forgottenAt: string): Tombstone {
  return { id: m.id, category: m.category, ...(m.key !== undefined && { key: m.key }), status: 'forgotten', version: m.version, created_at: m.created_at, updated_at: forgottenAt };
}

export function slotName(category: string, key: string): string {
  return `${category}#${key}`;
}

export function isExpired(m: { valid_until?: string }, nowMs: number): boolean {
  return m.valid_until !== undefined && Date.parse(m.valid_until) <= nowMs;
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
