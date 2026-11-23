// Stream messages (spec 8.4) and the ordering rule every receiver follows (spec 8.5).
import { ulid } from '../ids.ts';
import { timestamp } from '../model.ts';
import { signObject, verifyObject } from './signed.ts';
import { type StreamMessage, type StreamType, WIRE_VERSION } from './types.ts';

export function newMessageId(nowMs: number): string {
  return `msg_${ulid(nowMs)}`;
}

export function buildMessage<B extends Record<string, unknown>>(
  fields: { type: StreamType; from: string; to: string; seq: number; body: B; id?: string; sentAt?: string },
  signSk: Uint8Array,
  nowMs: number,
): StreamMessage<B> {
  const unsigned = { type: fields.type, v: WIRE_VERSION, from: fields.from, to: fields.to, id: fields.id ?? newMessageId(nowMs), seq: fields.seq, sent_at: fields.sentAt ?? timestamp(nowMs), body: fields.body };
  return signObject(unsigned, signSk) as StreamMessage<B>;
}

export function verifyMessage(message: StreamMessage, senderSignPk: Uint8Array): boolean {
  return verifyObject(message as unknown as Record<string, unknown>, senderSignPk);
}

/**
 * Where a message stands against a stream's position (spec 8.5): `last` is
 * the highest seq processed in order.
 */
export function placeInStream(seq: number, last: number): 'duplicate' | 'next' | 'ahead' {
  if (seq <= last) return 'duplicate';
  return seq === last + 1 ? 'next' : 'ahead';
}
