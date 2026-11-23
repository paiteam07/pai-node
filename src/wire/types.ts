// The objects that travel through inboxes (spec 7.3, 7.4, 8.4), as TypeScript types.
// The schemas in ../../protocol are the definition; these mirror them.
import type { Action, AgentView } from '../model.ts';
import type { AutoAccept, Sensitivity } from '../taxonomy.ts';

export const WIRE_VERSION = '0.1';

export type DeviceCategory = 'ai_glasses' | 'ai_earbuds' | 'ai_wearable' | 'ai_desk_device' | 'smart_home' | 'car' | 'phone' | 'computer' | 'other';
export type DeviceKind = 'device' | 'cloud';

export const DEVICE_CATEGORIES: readonly DeviceCategory[] = ['ai_glasses', 'ai_earbuds', 'ai_wearable', 'ai_desk_device', 'smart_home', 'car', 'phone', 'computer', 'other'];

const GENERIC_NAMES: Record<DeviceCategory, string> = {
  ai_glasses: 'AI glasses',
  ai_earbuds: 'AI earbuds',
  ai_wearable: 'AI wearable',
  ai_desk_device: 'Desk device',
  smart_home: 'Smart home',
  car: 'Car',
  phone: 'Phone',
  computer: 'Computer',
  other: 'Device',
};

/** The name agents see for a device or maker cloud: its category, never a model or brand (spec 3.2, 7.4). */
export function genericName(kind: DeviceKind, category: DeviceCategory): string {
  return kind === 'cloud' ? `${GENERIC_NAMES[category]} cloud` : GENERIC_NAMES[category];
}

export interface NodeCert {
  type: 'node_cert';
  v: string;
  user_id: string;
  identity_pk: string;
  node_sign_pk: string;
  node_enc_pk: string;
  inbox: string;
  relay: string;
  seq: number;
  issued_at: string;
  sig: string;
}

export interface PairInvite {
  type: 'pair_invite';
  v: string;
  relay: string;
  inbox: string;
  node_enc_pk: string;
  fp: string;
  secret: string;
  exp: string;
}

export interface RequestedAccess {
  category: string;
  actions: Action[];
  /** The ceiling the device asks for. Absent means medium, the default ceiling (spec 7.4). */
  max_sensitivity?: Sensitivity;
}

export interface GrantedAccess {
  category: string;
  actions: Action[];
  max_sensitivity: Sensitivity;
  auto_accept_up_to?: AutoAccept;
  /** When the grant ends. Absent or null: no end. */
  expires_at?: string | null;
}

export interface PairRequest {
  type: 'pair_request';
  v: string;
  kind: DeviceKind;
  device_category: DeviceCategory;
  maker: string;
  model: string;
  name: string;
  sign_pk: string;
  enc_pk: string;
  inbox: string;
  requested: RequestedAccess[];
  passport?: Record<string, unknown> | null;
  mac: string;
  sig: string;
}

export interface PairConfirm {
  type: 'pair_confirm';
  v: string;
  device_id: string;
  /** BLAKE2b-256 over the request this answers, without mac and sig, canonicalized (spec 7.4). */
  request: string;
  node_cert: NodeCert;
  grants: GrantedAccess[];
  issued_at: string;
  sig: string;
}

export interface PairDecline {
  type: 'pair_decline';
  v: string;
  request: string;
  issued_at: string;
  /** crypto_auth under the invitation secret: the device holds no node key yet (spec 7.4). */
  mac: string;
}

export type UplinkType = 'propose' | 'forget' | 'ack' | 'resync';
export type DownlinkType = 'result' | 'upsert' | 'tombstone' | 'grant_update' | 'snapshot' | 'checkpoint' | 'unpaired';
export type StreamType = UplinkType | DownlinkType;

export const UPLINK_TYPES: readonly string[] = ['propose', 'forget', 'ack', 'resync'];

export interface StreamMessage<B = Record<string, unknown>> {
  type: StreamType;
  v: string;
  from: string;
  to: string;
  id: string;
  seq: number;
  sent_at: string;
  body: B;
  sig: string;
}

export interface SnapshotBody {
  part: number;
  parts: number;
  grants: GrantedAccess[];
  memories: AgentView[];
}

export const DEVICE_ID_RE = /^(?:dev|cld)_[0-9A-HJKMNP-TV-Z]{26}$/;
