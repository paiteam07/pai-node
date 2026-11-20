// Identifiers: a prefix followed by a 26-character ULID in Crockford base32 (spec 3.2, 6.1).
import { randomBytes } from './crypto.ts';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function ulid(nowMs: number = Date.now()): string {
  let time = '';
  let t = nowMs;
  for (let i = 0; i < 10; i++) {
    time = ALPHABET[t % 32] + time;
    t = Math.floor(t / 32);
  }
  // 80 random bits from libsodium, 5 bits per character.
  const rnd = randomBytes(10);
  let bits = 0n;
  for (const b of rnd) bits = (bits << 8n) | BigInt(b);
  let rand = '';
  for (let i = 0; i < 16; i++) {
    rand = ALPHABET[Number(bits & 31n)] + rand;
    bits >>= 5n;
  }
  return time + rand;
}

export type IdPrefix = 'mem' | 'agt' | 'grt' | 'imp' | 'fgr' | 'dev' | 'cld' | 'inv';

export function newId(prefix: IdPrefix, nowMs?: number): string {
  return `${prefix}_${ulid(nowMs)}`;
}

export const MEMORY_ID_RE = /^mem_[0-9A-HJKMNP-TV-Z]{26}$/;
export const AGENT_ID_RE = /^agt_[0-9A-HJKMNP-TV-Z]{26}$/;
