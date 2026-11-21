// Crockford base32 as the protocol uses it (spec 7.1): bits most significant
// first, the last character zero-padded, no "=" and no check character.
import { randomBytes } from '../crypto.ts';

export const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Encodes any number of bytes. A final partial group is padded with zero bits. */
export function base32Encode(bytes: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD[(buffer << (5 - bits)) & 31];
  return out;
}

export class TypedCodeError extends Error {}

/**
 * Reads what a person typed (spec 7.1): case, hyphens and spaces are ignored,
 * O is read as 0, I and L as 1, and any other character is refused.
 */
export function normalizeTyped(text: string): string {
  // Only the 26 ASCII letters change case. A general upper-casing would turn "ı" into "I" and "ſ" into "S".
  const clean = text.replace(/[ \t\r\n-]/g, '').replace(/[a-z]/g, (c) => c.toUpperCase()).replace(/O/g, '0').replace(/[IL]/g, '1');
  for (const ch of clean) if (!CROCKFORD.includes(ch)) throw new TypedCodeError('The code contains a character that is not allowed.');
  return clean;
}

/** `count` characters, each drawn uniformly from the alphabet (5 random bits per character). */
export function randomBase32(count: number): string {
  const bytes = randomBytes(count);
  let out = '';
  // 256 is a multiple of 32, so masking a random byte keeps the distribution uniform.
  for (const byte of bytes) out += CROCKFORD[byte & 31];
  return out;
}

/** A new inbox id: 128 random bits as 26 characters (spec 8.1). Never derived from any identity. */
export function newInboxId(): string {
  return `ibx_${base32Encode(randomBytes(16))}`;
}

export const INBOX_ID_RE = /^ibx_[0-9A-HJKMNP-TV-Z]{26}$/;
