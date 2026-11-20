// Signed relay requests (spec 8.2).
//
//   Authorization: PAI-Sig ts=<unix seconds>,sig=<base64url>
//
// The signature is by the inbox owner's key over
//
//   PAI-RELAY/0.1\n<METHOD>\n<path and query>\n<ts>\n<base64url(BLAKE2b-256(body))>
import { b64u, blake2b, utf8 } from '../crypto.ts';
import { signBytes, verifyBytes } from './signed.ts';

export const RELAY_AUTH_WINDOW_SECONDS = 300;

const EMPTY = new Uint8Array(0);

export function relaySigningBytes(method: string, pathAndQuery: string, ts: number, body: Uint8Array | undefined): Uint8Array {
  return utf8.encode(`PAI-RELAY/0.1\n${method.toUpperCase()}\n${pathAndQuery}\n${ts}\n${b64u(blake2b(body ?? EMPTY))}`);
}

export function relayAuthHeader(method: string, pathAndQuery: string, body: Uint8Array | undefined, signSk: Uint8Array, nowMs: number): string {
  const ts = Math.floor(nowMs / 1000);
  return `PAI-Sig ts=${ts},sig=${signBytes(relaySigningBytes(method, pathAndQuery, ts, body), signSk)}`;
}

export type RelayAuthFailure = 'missing' | 'malformed' | 'stale' | 'bad_signature';

/** Checks an Authorization header against the inbox owner's key. Returns undefined when it is valid. */
export function checkRelayAuth(header: string | undefined, method: string, pathAndQuery: string, body: Uint8Array | undefined, ownerPk: Uint8Array, nowMs: number): RelayAuthFailure | undefined {
  if (header === undefined) return 'missing';
  const match = /^PAI-Sig ts=([0-9]{1,12}),sig=([A-Za-z0-9_-]{86})$/.exec(header);
  if (!match) return 'malformed';
  const ts = Number(match[1]);
  if (Math.abs(Math.floor(nowMs / 1000) - ts) > RELAY_AUTH_WINDOW_SECONDS) return 'stale';
  return verifyBytes(relaySigningBytes(method, pathAndQuery, ts, body), match[2], ownerPk) ? undefined : 'bad_signature';
}
