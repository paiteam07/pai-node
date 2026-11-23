#!/usr/bin/env node
// Writes sdk/dart/test/vectors.json: what the reference implementation in this
// repository computes for a fixed set of inputs. An SDK in another language
// runs the same inputs and must get the same answers, byte for byte. Keys come
// from fixed seeds and Ed25519 signatures are deterministic, so everything in
// the file is the same on every run from the same protocol commit, except the
// sealed envelopes: sealing uses a fresh random key each time.
//
//   npm run build && node scripts/make-sdk-vectors.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { b64u, blake2b, fromB64u, sodium, utf8 } from '../dist/crypto.js';
import { fingerprintOf } from '../dist/identity.js';
import { filterCovers, filterMatches } from '../dist/taxonomy.js';
import { ajv } from '../dist/validate.js';
import { base32Encode, normalizeTyped } from '../dist/wire/base32.js';
import { openEnvelope, sealEnvelope } from '../dist/wire/envelope.js';
import { canonicalize } from '../dist/wire/jcs.js';
import { buildMessage, verifyMessage } from '../dist/wire/message.js';
import {
  accessWithin, buildNodeCert, buildPairConfirm, buildPairDecline, buildPairRequest, decodeInvitation, deriveFromCode, encodeInvitation,
  openDrop, parsePairingCode, requestHash, sealDrop, verifyNodeCert, verifyPairConfirm, verifyPairDecline, verifyPairRequest,
} from '../dist/wire/pairing.js';
import { relayAuthHeader, relaySigningBytes } from '../dist/wire/relay-auth.js';
import { isPublicRelayHost, normalizeRelayUrl } from '../dist/wire/relay-client.js';
import { matches } from '../dist/wire/schema.js';
import { coveredBytes, signObject, verifyObject } from '../dist/wire/signed.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const source = JSON.parse(readFileSync(`${root}protocol/SOURCE.json`, 'utf8'));
const attempt = (fn) => { try { return fn(); } catch { return null; } };
const seed = (n) => Uint8Array.from({ length: 32 }, (_, i) => (n * 31 + i * 7) & 255);
const signKey = (n) => sodium.crypto_sign_seed_keypair(seed(n));
const boxKey = (n) => sodium.crypto_box_seed_keypair(seed(n));
// A small generator with a fixed seed, so "random" inputs are the same on every run.
let rng = 0x2545f491;
const next = () => { rng ^= rng << 13; rng >>>= 0; rng ^= rng >>> 17; rng ^= rng << 5; rng >>>= 0; return rng; };

// ---- canonical JSON -------------------------------------------------------------------
const jsonTexts = [
  'null', 'true', 'false', '0', '-0', '1', '-1', '1.5', '1e21', '1e-7', '0.000001', '1e-6', '123456789012345680000', '1E2', '2.0', '-0.0', '100', '1e20', '1e22',
  '5e-324', '1.7976931348623157e308', '0.1', '0.30000000000000004', '9007199254740992', '9007199254740993', '-9007199254740993', '18446744073709551616', '1e400', '-1e400',
  '4.35', '0.000035', '333333333.33333329', '1E30', '4.50', '2e-3', '0.000000000000000000000000001', '123456789.123456789', '9223372036854775807', '9223372036854775808', '1.0e+2',
  '""', '"a"', '"\\u0000\\u001f\\"\\\\/\\b\\f\\n\\r\\t"', '"\\u00e9\\u4e2d\\ud83d\\ude00"', '"\\u2028\\u2029\\u0085\\u007f"', '"\\ud800"', '"\\udc00x"', '"\\ufeff"',
  '[]', '{}', '[1,[2,[3]],{"b":1,"a":2}]', '{"b":1,"a":{"d":[],"c":null},"":0}', '{"\\ud83d\\ude00":1,"\\uffff":2,"z":3,"\\u00e9":4,"A":5}', '{"a":1,"a":2}', '{"__proto__":1,"constructor":2}',
  '{"k":"\\ud800"}', '{"\\ud800":1}', ' { "a" : [ 1 , 2 ] } ',
];
for (let i = 0; i < 400; i++) {
  const bytes = new DataView(new ArrayBuffer(8));
  bytes.setUint32(0, next());
  bytes.setUint32(4, next());
  const x = bytes.getFloat64(0);
  if (Number.isFinite(x)) jsonTexts.push(JSON.stringify(x));
  jsonTexts.push(String(next() * (i % 2 ? 1 : 4294967296)), `${next()}e${(next() % 60) - 30}`, `0.${next()}`);
}
const jcs = jsonTexts.map((text) => ({ text, canonical: attempt(() => canonicalize(JSON.parse(text))) }));
const notJson = ['', '{', 'NaN', '[Infinity]', '{"a":-Infinity}', '﻿{}', "{'a':1}", '[1,]', '01', '1.', '.5', '+1', '"\t"', '"\\x41"', 'nul', '[1] x', '{"a":1,}', '0x10'];

// ---- encodings --------------------------------------------------------------------------
const base32 = [0, 1, 2, 3, 4, 5, 10, 16, 20, 33].map((n) => { const bytes = Uint8Array.from({ length: n }, () => next() & 255); return { hex: Buffer.from(bytes).toString('hex'), text: base32Encode(bytes) }; });
const typed = ['abcd-efgh-jkmn', ' OIL0 il1o ', '0123456789ABCDEFGHJKMNPQRSTVWXYZ', 'u', 'A B\tC\r\nD', 'A B', 'A_B', 'ａ', 'İ', '', 'ß', 'ı', 'a​b', 'ſ'].map((text) => ({ text, normalized: attempt(() => normalizeTyped(text)) }));
const b64 = ['', 'AA', 'AQ', 'AR', 'AAA', 'AAAA', 'AAAAA', '-_', '+/', 'AA==', 'A', 'AB', 'ABC', 'ABD', 'A A', 'AA\n', 'é', '____', '___', '__8', '__9'].map((text) => ({ text, hex: attempt(() => Buffer.from(fromB64u(text)).toString('hex')) }));

// ---- envelopes ---------------------------------------------------------------------------
const recipient = boxKey(1);
const stranger = boxKey(2);
const envelopeCases = [];
for (const plaintext of ['{}', 'x'.repeat(1023), 'x'.repeat(1024), 'é'.repeat(2047), 'x'.repeat(4096), 'x'.repeat(16384), 'x'.repeat(65535), '﻿{}']) {
  const sealed = sealEnvelope(plaintext, recipient.publicKey);
  envelopeCases.push({ note: `${utf8.encode(plaintext).length} bytes`, envelope: b64u(sealed), plaintext });
}
const good = sealEnvelope('{"a":1}', recipient.publicKey);
const flipped = Uint8Array.from(good); flipped[100] ^= 1;
const rawSeal = (bytes) => sodium.crypto_box_seal(bytes, recipient.publicKey);
const block = (fill) => { const b = new Uint8Array(1024).fill(fill); return b; };
const padded = (content) => sodium.pad(content, 1024);
envelopeCases.push(
  { note: 'one bit changed', envelope: b64u(flipped), plaintext: null },
  { note: 'sealed to another key', envelope: b64u(sealEnvelope('{"a":1}', stranger.publicKey)), plaintext: null },
  { note: 'not one of the four lengths', envelope: b64u(rawSeal(new Uint8Array(1000))), plaintext: null },
  { note: 'no padding marker', envelope: b64u(rawSeal(block(0))), plaintext: null },
  { note: 'bytes that are not UTF-8', envelope: b64u(rawSeal(padded(Uint8Array.from([0xff, 0xfe, 0x7b])))), plaintext: null },
  { note: 'a lone surrogate in UTF-8', envelope: b64u(rawSeal(padded(Uint8Array.from([0xed, 0xa0, 0x80])))), plaintext: null },
  { note: 'an overlong encoding', envelope: b64u(rawSeal(padded(Uint8Array.from([0xc0, 0xaf])))), plaintext: null },
  { note: 'empty content', envelope: b64u(rawSeal(padded(new Uint8Array(0)))), plaintext: '' },
);
for (const c of envelopeCases) {
  const opened = attempt(() => openEnvelope(fromB64u(c.envelope), recipient.publicKey, recipient.privateKey));
  if (opened !== c.plaintext) throw new Error(`envelope case "${c.note}" opened to something else`);
}
const sealOverflow = { bytes: 65536, error: attempt(() => sealEnvelope('x'.repeat(65536), recipient.publicKey)) === null };

// ---- signatures ---------------------------------------------------------------------------
const signer = signKey(3);
const other = signKey(4);
const signedBase = { type: 'x', n: 1.5, list: [1, 'two', null, { z: 1, a: 2 }], text: 'é "', ['__proto__']: { y: 1 }, big: 1e21 };
const signedGood = signObject(signedBase, signer.privateKey);
const signedCases = [
  { note: 'as signed', object: signedGood, valid: true },
  { note: 'members in another order', object: Object.fromEntries(Object.entries(signedGood).reverse()), valid: true },
  { note: 'a value changed', object: { ...signedGood, n: 1.6 }, valid: false },
  { note: 'a member added', object: { ...signedGood, extra: 1 }, valid: false },
  { note: 'signed by another key', object: signObject(signedBase, other.privateKey), valid: false },
  { note: 'no signature', object: signedBase, valid: false },
  { note: 'signature not text', object: { ...signedBase, sig: 5 }, valid: false },
  { note: 'signature of the wrong length', object: { ...signedBase, sig: signedGood.sig.slice(0, 85) }, valid: false },
  { note: 'signature with another alphabet', object: { ...signedBase, sig: signedGood.sig.replace(/[-_]/g, '+').padEnd(86, '+').replace(/^./, '+') }, valid: false },
  { note: 'signature not in canonical base64url', object: { ...signedBase, sig: `${signedGood.sig.slice(0, 85)}${signedGood.sig.endsWith('A') ? 'B' : String.fromCharCode(signedGood.sig.charCodeAt(85) + 1)}` }, valid: false },
];
for (const c of signedCases) if (verifyObject(c.object, signer.publicKey) !== c.valid) throw new Error(`signed case "${c.note}" is not as labelled`);
const covered = { object: signedGood, without: ['sig'], text: utf8.decode(coveredBytes(signedGood, ['sig'])) };

// ---- relay requests and addresses ------------------------------------------------------------
const inboxA = `ibx_${'0123456789ABCDEFGHJKMNPQRS'}`;
const relayAuth = [
  { method: 'GET', target: `/v1/inboxes/${inboxA}/messages?limit=20`, body: null, now_ms: 1796000000999 },
  { method: 'put', target: `/pai/v1/inboxes/${inboxA}`, body: '{"owner_pk":"x"}', now_ms: 1796000000000 },
  { method: 'POST', target: `/v1/inboxes/${inboxA}/acks`, body: '{"msg_ids":["a","b"]}', now_ms: 1 },
].map((c) => {
  const body = c.body === null ? undefined : utf8.encode(c.body);
  return { ...c, signing_text: utf8.decode(relaySigningBytes(c.method, c.target, Math.floor(c.now_ms / 1000), body)), header: relayAuthHeader(c.method, c.target, body, signer.privateKey, c.now_ms) };
});
const urls = [
  'https://relay.example', 'https://relay.example/', 'https://Relay.Example:443/pai/', 'https://relay.example:8443', 'https://relay.example:0443/a.b/c_d', 'https://relay.painetwork.net',
  'https://a.b.c.d.example.org:65535/x/y/z', 'https://relay.example:65536', 'https://relay.example:0', 'https://relay.example:00000', 'https://relay.example:99999',
  'http://relay.example', 'https://user:pw@relay.example', 'https://relay.example/?a=1', 'https://relay.example/#x', 'ftp://relay.example', 'relay.example', '', 'https://',
  'https://relay.example/a/../b', 'https://relay.example/./a', 'https://relay.example/a//b', 'https://relay.example/%2e%2e', 'https://relay.example\\x', 'https://rélay.example',
  'https://relay。example', 'https://relay.example.', 'https://-relay.example', 'https://relay-.example', 'https://relay..example', 'https://[::1]', 'https://relay.example/\n',
  'https://relay.example\n', ' https://relay.example', 'HTTPS://relay.example', `https://relay.example/${'a'.repeat(250)}`, `https://${'a'.repeat(63)}.example`, `https://${'a'.repeat(64)}.example`,
  'https://127.0.0.1', 'https://10.0.0.5:8443', 'https://localhost', 'https://intranet', 'https://db.internal', 'https://printer.local', 'https://169.254.169.254', 'https://0x7f.1',
  'https://relay.test', 'https://relay.example.0x7f000001', 'https://a.b.2130706433', 'https://relay.example.0x', 'https://relay.example.0X7F', 'https://017700000001', 'https://relay.example.com.',
  'https://xn--bcher-kva.example', 'https://relay.example/~user/-x', 'https://relay.example/.hidden', 'https://relay.example/a.', 'https://RELAY.TEST', 'https://relay.corp', 'https://my.home', 'https://a.lan',
  'https://relay.invalid', 'https://example', 'https://relay.example.org', 'https://relay.localhost', 'https://1.2.3.4.example.com', 'https://relay.example/a/', 'https://relay.example//',
].map((url) => ({ url, normalized: attempt(() => normalizeRelayUrl(url)), public: isPublicRelayHost(url) }));

// ---- categories ---------------------------------------------------------------------------
const filters = ['*', 'schedule.*', 'schedule', 'schedule.today', 'health.*', 'health', 'health.sleep', 'preference.food', 'preference.*', 'x.acme.thing.*', 'goal.*'];
const categories = ['schedule', 'schedule.today', 'schedules', 'health', 'health.sleep', 'finance.bank', 'identity', 'preference.food', 'preference.food.spicy', 'x.acme.thing', 'x.acme.thing.sub', 'goal.fitness'];
const taxonomy = {
  matches: filters.flatMap((f) => categories.map((c) => [f, c, filterMatches(f, c)])),
  covers: filters.flatMap((outer) => filters.map((inner) => [outer, inner, filterCovers(outer, inner)])),
};
const asked = [{ category: 'schedule.*', actions: ['read', 'propose'] }, { category: 'preference.food', actions: ['read'] }, { category: 'place.*', actions: ['read'], max_sensitivity: 'high' }];
const within = [
  [], [{ category: 'schedule.today', actions: ['read'] }], [{ category: 'schedule.*', actions: ['propose', 'read'] }, { category: 'preference.food', actions: ['read'] }],
  [{ category: '*', actions: ['read'] }], [{ category: 'preference.*', actions: ['read'] }], [{ category: 'preference.food', actions: ['propose'] }], [{ category: 'schedule.today', actions: ['forget'] }],
  [{ category: 'schedule', actions: [] }], [{ category: 'health.sleep', actions: ['read'] }],
  // Ceilings (spec 7.4): none asked for means medium.
  [{ category: 'place.home', actions: ['read'], max_sensitivity: 'high' }], [{ category: 'place.home', actions: ['read'], max_sensitivity: 'restricted' }], [{ category: 'place.home', actions: ['read'] }],
  [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'medium' }], [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'high' }], [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'low', expires_at: null, auto_accept_up_to: 'none' }],
].map((granted) => ({ granted, requested: asked, within: accessWithin(granted, asked) }));
within.push({ granted: [{ category: 'health.sleep', actions: ['read'] }], requested: [{ category: '*', actions: ['read'] }], within: accessWithin([{ category: 'health.sleep', actions: ['read'] }], [{ category: '*', actions: ['read'] }]) });

// ---- pairing -------------------------------------------------------------------------------
const NOW = Date.parse('2026-12-01T00:00:00.000Z');
const identity = signKey(5);
const nodeSign = signKey(6);
const nodeEnc = boxKey(7);
const deviceSign = signKey(8);
const deviceEnc = boxKey(9);
const fp = fingerprintOf(identity.publicKey);
const cert = buildNodeCert({ user_id: `usr_${fp}`, identity_pk: b64u(identity.publicKey), node_sign_pk: b64u(nodeSign.publicKey), node_enc_pk: b64u(nodeEnc.publicKey), inbox: inboxA, relay: 'https://relay.pai.test', seq: 1, issued_at: '2026-12-01T00:00:00.000Z' }, identity.privateKey);
const codes = ['0123456789AB', 'ZZZZZZZZZZZZ'].map((code) => { const d = deriveFromCode(code); return { code, lookup_id: d.lookup_id, drop_key: b64u(d.dropKey), secret: b64u(d.secret) }; });
const typedCodes = ['0123-4567-89ab', 'oIl0 1234 5678', '0123456789A', '0123456789ABC', '0123-4567-89AU', ''].map((text) => ({ text, code: attempt(() => parsePairingCode(text)) }));
const derived = deriveFromCode(codes[0].code);
const invite = { type: 'pair_invite', v: '0.1', relay: 'https://relay.pai.test', inbox: `ibx_${'Z'.repeat(26)}`, node_enc_pk: b64u(nodeEnc.publicKey), fp, secret: b64u(derived.secret), exp: '2026-12-01T00:10:00.000Z' };
const inviteText = encodeInvitation(invite);
const badText = (o) => `pai-pair:${b64u(utf8.encode(typeof o === 'string' ? o : JSON.stringify(o)))}`;
const invitations = [
  { note: 'good', text: inviteText }, { note: 'spaces around it', text: ` \n${inviteText}\t\r\n` }, { note: 'expired', text: inviteText, now_ms: NOW + 11 * 60000 },
  { note: 'expires this very millisecond', text: inviteText, now_ms: NOW + 10 * 60000 }, { note: 'no prefix', text: inviteText.slice(9) }, { note: 'another prefix', text: `PAI-PAIR:${inviteText.slice(9)}` },
  { note: 'not base64url', text: 'pai-pair:***' }, { note: 'not JSON', text: badText('{') }, { note: 'a byte order mark', text: badText(`﻿${JSON.stringify(invite)}`) },
  { note: 'another version', text: badText({ ...invite, v: '0.2' }) }, { note: 'an extra member', text: badText({ ...invite, extra: 1 }) }, { note: 'a key that cannot be sealed to', text: badText({ ...invite, node_enc_pk: b64u(new Uint8Array(32)) }) },
  { note: 'a secret that is not canonical base64url', text: badText({ ...invite, secret: `${invite.secret.slice(0, 42)}B` }) }, { note: 'http relay', text: badText({ ...invite, relay: 'http://relay.pai.test' }) },
  { note: 'a date that does not exist', text: badText({ ...invite, exp: '2026-02-30T00:00:00Z' }) }, { note: 'a leap second', text: badText({ ...invite, exp: '2026-12-31T23:59:60Z' }) },
  { note: 'a non-breaking space before it', text: ` ${inviteText}` },
].map((c) => ({ ...c, now_ms: c.now_ms ?? NOW, invite: attempt(() => decodeInvitation(c.text, c.now_ms ?? NOW)) }));
const nonce = Uint8Array.from({ length: 24 }, (_, i) => i);
const dropBody = sealDrop(invite, derived, nonce);
const otherDerived = deriveFromCode(codes[1].code);
const drops = [
  { note: 'good', code: codes[0].code, body: b64u(dropBody) },
  { note: 'opened with another code', code: codes[1].code, body: b64u(dropBody) },
  { note: 'one bit changed', code: codes[0].code, body: b64u(Uint8Array.from(dropBody, (b, i) => (i === 30 ? b ^ 1 : b))) },
  { note: 'too short', code: codes[0].code, body: b64u(dropBody.subarray(0, 24)) },
  { note: 'an invitation whose secret is not the code\'s', code: codes[1].code, body: b64u(sealDrop(invite, otherDerived, nonce)) },
].map((c) => ({ ...c, now_ms: NOW, invite: attempt(() => openDrop(fromB64u(c.body), deriveFromCode(c.code), NOW)) }));
const requestFields = { kind: 'device', device_category: 'ai_wearable', maker: 'Example Rings', model: 'Ring 2', name: 'My ring', sign_pk: b64u(deviceSign.publicKey), enc_pk: b64u(deviceEnc.publicKey), inbox: `ibx_${'1'.repeat(26)}`, requested: asked, passport: null };
const request = buildPairRequest(requestFields, deviceSign.privateKey, derived.secret);
if (!verifyPairRequest(request, derived.secret)) throw new Error('the request does not verify');
const ownHash = requestHash(request);
const grants = [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'medium' }];
const confirmFields = { device_id: `dev_${'2'.repeat(26)}`, request: ownHash, node_cert: cert, grants, issued_at: '2026-12-01T00:01:00.000Z' };
const confirm = buildPairConfirm(confirmFields, nodeSign.privateKey);
const strangerIdentity = signKey(10);
const strangerCert = buildNodeCert({ ...Object.fromEntries(Object.entries(cert).filter(([k]) => !['type', 'v', 'sig'].includes(k))), user_id: `usr_${fingerprintOf(strangerIdentity.publicKey)}`, identity_pk: b64u(strangerIdentity.publicKey) }, strangerIdentity.privateKey);
const confirms = [
  { note: 'good', confirm }, { note: 'signed by another key', confirm: buildPairConfirm(confirmFields, other.privateKey) },
  { note: 'answers another request', confirm: buildPairConfirm({ ...confirmFields, request: b64u(new Uint8Array(32)) }, nodeSign.privateKey) },
  { note: 'a certificate from another identity', confirm: buildPairConfirm({ ...confirmFields, node_cert: strangerCert }, nodeSign.privateKey) },
  { note: 'a certificate that was changed', confirm: buildPairConfirm({ ...confirmFields, node_cert: { ...cert, seq: 2 } }, nodeSign.privateKey) },
  { note: 'a member changed after signing', confirm: { ...confirm, device_id: `dev_${'3'.repeat(26)}` } },
  { note: 'another version', confirm: signObject({ type: 'pair_confirm', v: '0.2', ...confirmFields }, nodeSign.privateKey) },
  { note: 'not an object', confirm: 'pair_confirm' },
].map((c) => ({ ...c, valid: verifyPairConfirm(c.confirm, fp, ownHash) }));
const decline = buildPairDecline({ request: ownHash, issued_at: '2026-12-01T00:01:00.000Z' }, derived.secret);
const declines = [
  { note: 'good', decline }, { note: 'under another secret', decline: buildPairDecline({ request: ownHash, issued_at: '2026-12-01T00:01:00.000Z' }, otherDerived.secret) },
  { note: 'of another request', decline: buildPairDecline({ request: b64u(new Uint8Array(32)), issued_at: '2026-12-01T00:01:00.000Z' }, derived.secret) },
  { note: 'changed after it was made', decline: { ...decline, issued_at: '2026-12-01T00:02:00.000Z' } }, { note: 'with a member added', decline: { ...decline, sig: 'x' } },
].map((c) => ({ ...c, valid: verifyPairDecline(c.decline, derived.secret, ownHash) }));
const certs = [
  { note: 'good', cert }, { note: 'from another identity, itself valid', cert: strangerCert }, { note: 'changed after signing', cert: { ...cert, seq: 2 } },
  { note: 'a user id that is not the identity\'s', cert: buildNodeCert({ ...Object.fromEntries(Object.entries(cert).filter(([k]) => !['type', 'v', 'sig'].includes(k))), user_id: `usr_${'0'.repeat(16)}` }, identity.privateKey) },
  { note: 'an encryption key that cannot be sealed to', cert: buildNodeCert({ ...Object.fromEntries(Object.entries(cert).filter(([k]) => !['type', 'v', 'sig'].includes(k))), node_enc_pk: b64u(new Uint8Array(32)) }, identity.privateKey) },
].map((c) => ({ ...c, valid: verifyNodeCert(c.cert) }));

// ---- stream messages -----------------------------------------------------------------------
const mem = (id, category, content, extra = {}) => ({ id: `mem_${id.repeat(26)}`, category, content, source: { kind: 'user', name: 'User' }, sensitivity: 'low', confirmed: true, observed_at: '2026-12-01T00:00:00.000Z', updated_at: '2026-12-01T00:00:00.000Z', ...extra });
const deviceId = confirmFields.device_id;
const down = (type, seq, body) => buildMessage({ type, from: 'node', to: deviceId, seq, body, id: `msg_${String(seq).padStart(26, '0')}` }, nodeSign.privateKey, NOW + seq);
const up = (type, seq, body) => buildMessage({ type, from: deviceId, to: 'node', seq, body, id: `msg_${String(seq).padStart(25, '0')}Z` }, deviceSign.privateKey, NOW + seq);
const messages = [
  down('upsert', 1, { memories: [mem('A', 'schedule.today', 'Deep work until 3 pm.', { key: 'focus', value: { mode: 'focus', until: '2026-12-01T07:00:00.000Z' }, valid_until: '2026-12-01T07:00:00.000Z' }), mem('B', 'preference.food', 'Prefers oat milk. 喜欢燕麦奶 😀', { lang: 'en', confidence: 0.9 })] }),
  down('tombstone', 2, { ids: [`mem_${'A'.repeat(26)}`] }),
  down('grant_update', 3, { grants: [{ category: 'schedule.*', actions: ['read', 'propose'], max_sensitivity: 'medium', expires_at: '2027-01-01T00:00:00.000Z' }], purge: ['preference.*'] }),
  down('result', 4, { ref: `msg_${'5'.repeat(26)}`, results: [{ id: `mem_${'C'.repeat(26)}`, status: 'accepted', reasons: ['within_grant'], message: 'Saved.' }, { id: `mem_${'B'.repeat(26)}`, status: 'forgotten', reasons: ['own_memory'], message: 'Forgotten.', devices_notified: 2 }] }),
  down('snapshot', 5, { part: 1, parts: 1, grants, memories: [mem('B', 'preference.food', 'Prefers oat milk.')] }),
  down('unpaired', 6, {}),
  up('propose', 1, { proposals: [{ category: 'preference.travel', content: 'Prefers window seats.' }] }),
  up('forget', 2, { id: `mem_${'B'.repeat(26)}` }),
  up('ack', 3, { up_to: 5 }),
  up('resync', 4, {}),
  down('checkpoint', 7, {}),
];
for (const m of messages) {
  if (!matches('inbox', m)) throw new Error(`the ${m.type} message does not match the inbox schema`);
  if (!verifyMessage(m, m.from === 'node' ? nodeSign.publicKey : deviceSign.publicKey)) throw new Error(`the ${m.type} message does not verify`);
}

// ---- schemas --------------------------------------------------------------------------------
// Every base object is valid. Each is then changed in one place, in many ways, and the reference
// validator's verdict is recorded. An SDK's own validator must agree on every case.
const bases = [
  ...messages.map((m) => ['inbox', m]), ['pairInvite', invite], ['pairRequest', request], ['pairConfirm', confirm], ['pairDecline', decline], ['nodeCert', cert],
  ['inbox', down('upsert', 8, { memories: [mem('D', 'health.sleep', 'Sleeps six hours.', { sensitivity: 'restricted' }), mem('E', 'x.acme.ring.mode', 'Ring is in sport mode.', { source: { kind: 'device', name: 'AI wearable' }, confirmed: false, sensitivity: 'medium' })] })],
  ['inbox', up('propose', 5, { proposals: [{ category: 'schedule.today', key: 'focus', content: 'In a meeting.', value: { mode: 'meeting', until: '2026-12-01T09:00:00+08:00' }, valid_until: '2026-12-01T09:00:00+08:00', lang: 'en', confidence: 0.5, observed_at: '2026-12-01T00:00:00Z' }] })],
  ['inbox', up('forget', 6, { slot: 'schedule.today#focus', reason: 'No longer true.' })],
];
const nested = (levels) => { let v = 1; for (let i = 0; i < levels; i++) v = { v }; return v; };
const replacements = (value) => {
  const out = [null, true, 0, 1, -1, 1.5, 2 ** 53, '', 'x', [], {}, [value], 'x'.repeat(600)];
  if (typeof value === 'string') {
    out.push(`${value}\n`, ` ${value}`, value.toUpperCase(), value.toLowerCase(), `${value}x`, value.slice(0, -1), value.replace(/[0-9]/, '٣'), value.replace('Z', 'z').replace('T', 't'), value.replace('https://', 'http://'), `${value}\u0000`);
    if (/^\d{4}-/.test(value)) out.push('2026-02-30T00:00:00Z', '2026-12-01T24:00:00Z', '2026-12-31T23:59:60Z', '2026-12-01T07:50:00', '2026-12-01T07:50:00+24:00', '2026-12-01T07:50:00.123456789-23:59', '2026-12-01 07:50:00Z', '0000-01-01T00:00:00Z', '2028-02-29T00:00:00Z', '2027-02-29T00:00:00Z');
  }
  if (typeof value === 'number') out.push(value + 1, value + 0.5, -value, 1e21, 0.1, 1e-7, 4294967296, 2147483648);
  if (Array.isArray(value)) out.push([...value, ...value], value.slice(0, 0), Array.from({ length: 101 }, () => value[0]), [...value, null], [...value, 'x']);
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) out.push(nested(20), nested(31), nested(32), nested(40));
  return out;
};
const schemaCases = [];
const visit = (schema, baseIndex, base, value, path, depth) => {
  const record = (op, at, replacement) => {
    const changed = structuredClone(base);
    let parent = changed;
    for (const key of at.slice(0, -1)) parent = parent[key];
    const last = at[at.length - 1];
    if (op === 'delete') { if (Array.isArray(parent)) parent.splice(last, 1); else delete parent[last]; } else parent[last] = replacement;
    schemaCases.push({ schema, base: baseIndex, op, path: at, ...(op === 'set' && { value: replacement }), valid: matches(schema, changed) });
  };
  if (path.length > 0) {
    record('delete', path);
    for (const replacement of replacements(value)) record('set', path, replacement);
  }
  if (depth >= 6 || value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    value.forEach((item, i) => visit(schema, baseIndex, base, item, [...path, i], depth + 1));
  } else {
    record('set', [...path, 'unexpected_member'], 1);
    record('set', [...path, '__proto__x'], null);
    for (const key of Object.keys(value)) visit(schema, baseIndex, base, value[key], [...path, key], depth + 1);
  }
};
bases.forEach(([schema, base], i) => {
  if (!matches(schema, base)) throw new Error(`base ${i} (${schema}) is not valid`);
  visit(schema, i, base, base, [], 0);
});
// Cases a single change cannot reach.
const extra = (schema, value) => ({ schema, value, valid: matches(schema, value) });
const schemaExtras = [
  ...['inbox', 'pairInvite', 'pairRequest', 'pairConfirm', 'pairDecline', 'nodeCert'].flatMap((s) => [null, 1, 'x', [], {}, [messages[0]]].map((v) => extra(s, v))),
  extra('inbox', { ...messages[0], type: 'tombstone' }), extra('inbox', { ...messages[1], type: 'upsert' }), extra('inbox', { ...messages[8], from: 'node' }), extra('inbox', { ...messages[0], to: 'node' }),
  extra('inbox', { ...messages[6], body: { proposals: Array.from({ length: 21 }, () => ({ category: 'goal.x', content: 'x' })) } }),
  extra('inbox', { ...messages[6], body: { proposals: Array.from({ length: 20 }, () => ({ category: 'goal.x', content: 'x' })) } }),
  extra('inbox', { ...messages[6], body: { proposals: [{ category: 'goal.x', content: '😀'.repeat(500) }] } }), extra('inbox', { ...messages[6], body: { proposals: [{ category: 'goal.x', content: '😀'.repeat(501) }] } }),
  extra('inbox', { ...messages[7], body: { id: `mem_${'B'.repeat(26)}`, slot: 'schedule.today#focus' } }), extra('inbox', { ...messages[7], body: {} }),
  extra('inbox', { ...messages[4], body: { ...messages[4].body, part: 2, parts: 1 } }), extra('inbox', { ...messages[4], body: { ...messages[4].body, part: 0 } }),
  extra('inbox', { ...messages[2], body: { grants: [{ category: '*', actions: ['read', 'read'], max_sensitivity: 'medium' }], purge: [] } }),
  extra('inbox', { ...messages[2], body: { grants: [{ category: '*', actions: ['read'], max_sensitivity: 'medium', expires_at: null }], purge: [] } }),
  extra('inbox', { ...messages[0], seq: 2 ** 53 - 1 }), extra('inbox', { ...messages[0], seq: 2 ** 53 }), extra('inbox', { ...messages[8], body: { up_to: 2 ** 53 } }), extra('inbox', { ...messages[10], body: { x: 1 } }),
  extra('pairRequest', { ...request, requested: [{ category: 'place.*', actions: ['read'], max_sensitivity: 'high' }] }), extra('pairRequest', { ...request, requested: [{ category: 'place.*', actions: ['read'], max_sensitivity: 'top' }] }),
  extra('inbox', { ...messages[2], body: { grants: [{ category: 'health.*', actions: ['read'], max_sensitivity: 'restricted', auto_accept_up_to: 'none' }], purge: ['*'] } }),
];

// ---- dates ----------------------------------------------------------------------------------
const isDateTime = ajv.compile({ type: 'string', format: 'date-time' });
const dateTexts = [
  '2026-12-01T07:50:00Z', '2026-12-01T07:50:00.123Z', '2026-12-01T07:50:00.123456789Z', '2028-02-29T23:59:59+08:00', '2026-12-01T07:50:00-05:30', '2026-12-01t07:50:00z', '2026-12-01 07:50:00Z',
  '2026-02-30T00:00:00Z', '2027-02-29T00:00:00Z', '2026-13-01T00:00:00Z', '2026-00-10T00:00:00Z', '2026-12-00T00:00:00Z', '2026-12-32T00:00:00Z', '2026-12-01T24:00:00Z', '2026-12-01T07:60:00Z', '2026-12-01T07:50:00', '2026-12-01',
  '2026-12-01T07:50:00+24:00', '2026-12-01T07:50:00+23:59', '2026-12-01T07:50:00+00:60', '2026-12-31T23:59:60Z', '2026-12-31T23:59:61Z', '2026-12-31T15:59:60-08:00', '2027-01-01T07:59:60+08:00', '2026-12-31T22:59:60Z',
  '٢٠٢٦-12-01T07:50:00Z', '2026-12-01T07:50:00Z\n', '', '0000-01-01T00:00:00Z', '9999-12-31T23:59:59.999Z', '1900-02-29T00:00:00Z', '2000-02-29T00:00:00Z', '2026-12-01T07:50:00.Z', '2026-12-01T07:50Z', '20261201T075000Z',
  '2026-12-01T07:50:00+0800', '2026-12-01T07:50:00 +08:00', '+2026-12-01T07:50:00Z', '2026-12-01T07:50:00.9999Z', '1969-12-31T23:59:59.999Z', '2026-06-15T12:00:00.5+05:45', '2026-12-01T00:00:00-00:00',
];
for (let i = 0; i < 300; i++) {
  const p = (n, w) => String(next() % n).padStart(w, '0');
  dateTexts.push(`${p(3000, 4)}-${p(14, 2)}-${p(33, 2)}T${p(25, 2)}:${p(61, 2)}:${p(62, 2)}${i % 3 ? '' : `.${next() % 100000}`}${i % 2 ? 'Z' : `${i % 4 ? '+' : '-'}${p(25, 2)}:${p(61, 2)}`}`);
}
const dates = dateTexts.map((text) => { const ms = Date.parse(text); return { text, valid: isDateTime(text) === true, ms: Number.isNaN(ms) ? null : ms }; });
const timestamps = [0, 1, 999, NOW, NOW + 1, 253402300799999, 951782400000].map((ms) => ({ ms, text: new Date(ms).toISOString() }));

const vectors = {
  note: 'Generated by scripts/make-sdk-vectors.mjs from the reference implementation. Do not edit by hand.',
  protocol_commit: source.commit,
  keys: { recipient: { enc_pk: b64u(recipient.publicKey), enc_sk: b64u(recipient.privateKey) }, signer: { sign_pk: b64u(signer.publicKey), sign_sk: b64u(signer.privateKey) }, node_sign_pk: b64u(nodeSign.publicKey), device_sign_pk: b64u(deviceSign.publicKey), device_sign_sk: b64u(deviceSign.privateKey), node_sign_sk: b64u(nodeSign.privateKey) },
  jcs, not_json: notJson, base32, typed, b64u: b64, envelopes: envelopeCases, seal_overflow: sealOverflow, signed: signedCases, covered, relay_auth: relayAuth, relay_urls: urls, taxonomy, within,
  pairing: { fingerprint: fp, identity_pk: b64u(identity.publicKey), codes, typed_codes: typedCodes, invitations, drops, request_fields: requestFields, request_secret: b64u(derived.secret), request, request_hash: ownHash, confirms, declines, certs },
  messages: messages.map((m, i) => ({ message: m, now_ms: NOW + m.seq, signer: m.from === 'node' ? 'node' : 'device' })),
  schema_bases: bases.map(([schema, value]) => ({ schema, value })), schema_cases: schemaCases, schema_extras: schemaExtras, dates, timestamps,
};
const text = `${JSON.stringify(vectors)}\n`;
writeFileSync(`${root}sdk/dart/test/vectors.json`, text);
const count = (v) => (Array.isArray(v) ? v.length : 0);
console.error(`vectors: ${schemaCases.length} schema cases (${schemaCases.filter((c) => c.valid).length} valid), ${jcs.length} canonical JSON cases, ${dates.length} dates, ${count(urls)} relay addresses, ${(text.length / 1024).toFixed(0)} KiB`);
