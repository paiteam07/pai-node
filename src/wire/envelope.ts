// Inbox envelopes (spec 8.3):
//
//   envelope = crypto_box_seal(sodium_pad(plaintext), recipient_encryption_key)
//
// The plaintext is padded up to the smallest of four block sizes, so a relay
// learns only which of four lengths a message has.
import { sodium, utf8 } from '../crypto.ts';

export const BLOCK_SIZES = [1024, 4096, 16384, 65536] as const;
const SEAL_BYTES = 48; // crypto_box_SEALBYTES
export const ENVELOPE_SIZES: readonly number[] = BLOCK_SIZES.map((b) => b + SEAL_BYTES);

/**
 * The longest plaintext one envelope can carry. sodium_pad always adds at
 * least one byte, so a block of 65,536 holds 65,535 bytes of content.
 */
export const MAX_PLAINTEXT_BYTES = BLOCK_SIZES[BLOCK_SIZES.length - 1] - 1;

export class EnvelopeError extends Error {}

export function isEnvelopeSize(length: number): boolean {
  return ENVELOPE_SIZES.includes(length);
}

/** Seals one inbox object, given as its JSON text, to the recipient's encryption key. */
export function sealEnvelope(plaintext: string, recipientEncPk: Uint8Array): Uint8Array {
  const bytes = utf8.encode(plaintext);
  const block = BLOCK_SIZES.find((b) => bytes.length < b);
  if (block === undefined) throw new EnvelopeError(`The message is too large for one envelope (${bytes.length} bytes, at most ${MAX_PLAINTEXT_BYTES})`);
  const padded = sodium.pad(bytes, block);
  if (padded.length !== block) throw new EnvelopeError('Padding produced an unexpected length');
  return sodium.crypto_box_seal(padded, recipientEncPk);
}

/**
 * Opens an envelope with the recipient's key pair and returns the JSON text.
 * Throws EnvelopeError for a wrong length, a failed decryption or bad padding.
 */
export function openEnvelope(envelope: Uint8Array, encPk: Uint8Array, encSk: Uint8Array): string {
  if (!isEnvelopeSize(envelope.length)) throw new EnvelopeError('The envelope does not have one of the four allowed lengths');
  let padded: Uint8Array;
  try {
    padded = sodium.crypto_box_seal_open(envelope, encPk, encSk);
  } catch {
    throw new EnvelopeError('The envelope could not be decrypted');
  }
  let bytes: Uint8Array;
  try {
    bytes = sodium.unpad(padded, padded.length);
  } catch {
    throw new EnvelopeError('The envelope has invalid padding');
  }
  try {
    // A byte order mark is not stripped: it is not JSON, and the message is then refused like any other that is not.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new EnvelopeError('The envelope does not hold UTF-8 text');
  }
}
