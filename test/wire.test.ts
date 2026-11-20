// The shared protocol layer: canonical JSON, encodings, envelopes, signatures, relay request signing, pairing objects.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { b64u, fromB64u, randomBytes, sodium, utf8 } from '../src/crypto.ts';
import { deriveIdentity } from '../src/identity.ts';
import { base32Encode, newInboxId, INBOX_ID_RE, normalizeTyped, randomBase32 } from '../src/wire/base32.ts';
import { BLOCK_SIZES, ENVELOPE_SIZES, EnvelopeError, MAX_PLAINTEXT_BYTES, openEnvelope, sealEnvelope } from '../src/wire/envelope.ts';
import { canonicalize, CanonicalizationError } from '../src/wire/jcs.ts';
import { buildMessage, placeInStream, verifyMessage } from '../src/wire/message.ts';
import {
  buildNodeCert, buildPairConfirm, buildPairRequest, decodeInvitation, deriveFromCode, encodeInvitation, formatPairingCode, newPairingCode,
  buildPairDecline, openDrop, PairingError, parsePairingCode, requestHash, sealDrop, verifyNodeCert, verifyPairConfirm, verifyPairDecline, verifyPairRequest,
} from '../src/wire/pairing.ts';
import { checkRelayAuth, relayAuthHeader } from '../src/wire/relay-auth.ts';
import { isPublicRelayHost, normalizeRelayUrl, parseDevMap } from '../src/wire/relay-client.ts';
import { matches } from '../src/wire/schema.ts';
import { newEncryptionKeyPair, newSigningKeyPair, signObject, verifyObject } from '../src/wire/signed.ts';
import type { PairInvite } from '../src/wire/types.ts';

const vectors = JSON.parse(readFileSync(new URL('../protocol/conformance/crypto-vectors.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');

describe('canonical JSON (RFC 8785)', () => {
  it('matches the RFC example for numbers, strings and literals', () => {
    const input = JSON.parse('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}');
    assert.equal(canonicalize(input), '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}');
  });

  it('sorts member names by UTF-16 code units', () => {
    const input = { '€': 1, '\r': 2, 'דּ': 3, '1': 4, '😀': 5, '\u0080': 6, 'ö': 7 };
    assert.deepEqual([...canonicalize(input).matchAll(/:(\d)/g)].map((m) => Number(m[1])), [2, 4, 6, 7, 1, 5, 3]);
  });

  it('is the same for any member order and nesting', () => {
    assert.equal(canonicalize({ b: [{ z: 1, a: 2 }], a: null }), canonicalize({ a: null, b: [{ a: 2, z: 1 }] }));
    assert.equal(canonicalize({ a: -0 }), '{"a":0}');
  });

  it('refuses what has no canonical form', () => {
    for (const bad of [NaN, Infinity, undefined, 1n, () => 1, '\ud800', { a: undefined }, { '\udfff': 1 }, new Date(0), new Map()]) {
      assert.throws(() => canonicalize(bad), CanonicalizationError);
    }
  });
});

describe('Crockford base32', () => {
  it('pads the last character with zero bits', () => {
    assert.equal(base32Encode(new Uint8Array([0xff])), 'ZW');
    assert.equal(base32Encode(new Uint8Array([0, 0, 0, 0, 0])), '00000000');
    assert.equal(base32Encode(new Uint8Array(16)).length, 26);
  });

  it('reads typed input as the spec says', () => {
    assert.equal(normalizeTyped(' 7k2q-9xmb t4rw '), '7K2Q9XMBT4RW');
    assert.equal(normalizeTyped('oOiIlL'), '001111');
    assert.throws(() => normalizeTyped('ABCU'));
    assert.throws(() => normalizeTyped('AB_C'));
  });

  it('makes inbox ids of 128 random bits', () => {
    const ids = new Set(Array.from({ length: 50 }, newInboxId));
    assert.equal(ids.size, 50);
    for (const id of ids) assert.match(id, INBOX_ID_RE);
    assert.match(randomBase32(12), /^[0-9A-HJKMNP-TV-Z]{12}$/);
  });
});

describe('envelopes', () => {
  const key = newEncryptionKeyPair();

  it('always have one of four lengths, and round-trip', () => {
    for (const [length, expected] of [[0, 1072], [1, 1072], [1023, 1072], [1024, 4144], [4095, 4144], [4096, 16432], [16384, 65584], [MAX_PLAINTEXT_BYTES, 65584]] as const) {
      const text = 'a'.repeat(length);
      const envelope = sealEnvelope(text, key.publicKey);
      assert.equal(envelope.length, expected, `plaintext of ${length} bytes`);
      assert.equal(openEnvelope(envelope, key.publicKey, key.privateKey), text);
    }
    assert.deepEqual([...ENVELOPE_SIZES], BLOCK_SIZES.map((b) => b + 48));
  });

  it('counts bytes, not characters', () => {
    assert.equal(sealEnvelope('好'.repeat(341), key.publicKey).length, 1072);
    assert.equal(sealEnvelope('好'.repeat(342), key.publicKey).length, 4144);
  });

  it('refuses a message that does not fit', () => {
    assert.throws(() => sealEnvelope('a'.repeat(MAX_PLAINTEXT_BYTES + 1), key.publicKey), EnvelopeError);
  });

  it('refuses wrong lengths, wrong keys and changed bytes', () => {
    const envelope = sealEnvelope('{"a":1}', key.publicKey);
    assert.throws(() => openEnvelope(envelope.subarray(1), key.publicKey, key.privateKey), EnvelopeError);
    const other = newEncryptionKeyPair();
    assert.throws(() => openEnvelope(envelope, other.publicKey, other.privateKey), EnvelopeError);
    const changed = Uint8Array.from(envelope);
    changed[100] ^= 1;
    assert.throws(() => openEnvelope(changed, key.publicKey, key.privateKey), EnvelopeError);
  });

  it('refuses a box whose content is not padded', () => {
    // A sender that skips the padding step produces the right length only by accident; make one on purpose.
    const raw = sodium.crypto_box_seal(new Uint8Array(1024), key.publicKey);
    assert.throws(() => openEnvelope(raw, key.publicKey, key.privateKey), EnvelopeError);
  });
});

describe('signed objects', () => {
  const key = newSigningKeyPair();

  it('verify whatever the member order, and fail on any change', () => {
    const signed = signObject({ type: 'x', n: 1, nested: { b: 2, a: [1, 2] } }, key.privateKey);
    assert.ok(verifyObject(signed, key.publicKey));
    assert.ok(verifyObject({ sig: signed.sig, nested: { a: [1, 2], b: 2 }, n: 1, type: 'x' }, key.publicKey));
    assert.ok(!verifyObject({ ...signed, n: 2 }, key.publicKey));
    assert.ok(!verifyObject({ ...signed, extra: true }, key.publicKey));
    assert.ok(!verifyObject(signed, newSigningKeyPair().publicKey));
  });

  it('never throw on a bad signature value', () => {
    const signed = signObject({ a: 1 }, key.privateKey);
    for (const sig of [undefined, null, 5, '', 'short', 'A'.repeat(86), signed.sig + 'A', `${signed.sig.slice(0, 85)}!`]) {
      assert.equal(verifyObject({ a: 1, sig }, key.publicKey), false);
    }
    assert.equal(verifyObject({ a: Infinity, sig: signed.sig }, key.publicKey), false);
    assert.throws(() => signObject({ a: 1, sig: 'x' }, key.privateKey));
  });
});

describe('relay request signatures', () => {
  const key = newSigningKeyPair();
  const body = utf8.encode('{"msg_ids":[]}');

  it('accept the owner within the time window', () => {
    const header = relayAuthHeader('POST', '/v1/inboxes/ibx_X/acks', body, key.privateKey, NOW);
    assert.equal(checkRelayAuth(header, 'POST', '/v1/inboxes/ibx_X/acks', body, key.publicKey, NOW + 299_000), undefined);
    assert.equal(checkRelayAuth(header, 'POST', '/v1/inboxes/ibx_X/acks', body, key.publicKey, NOW - 299_000), undefined);
  });

  it('refuse another method, path, query, body, key or time', () => {
    const path = '/v1/inboxes/ibx_X/messages?after=3&limit=20';
    const header = relayAuthHeader('GET', path, undefined, key.privateKey, NOW);
    assert.equal(checkRelayAuth(header, 'GET', path, undefined, key.publicKey, NOW), undefined);
    assert.equal(checkRelayAuth(header, 'DELETE', path, undefined, key.publicKey, NOW), 'bad_signature');
    assert.equal(checkRelayAuth(header, 'GET', path.replace('after=3', 'after=0'), undefined, key.publicKey, NOW), 'bad_signature');
    assert.equal(checkRelayAuth(header, 'GET', path, body, key.publicKey, NOW), 'bad_signature');
    assert.equal(checkRelayAuth(header, 'GET', path, undefined, newSigningKeyPair().publicKey, NOW), 'bad_signature');
    assert.equal(checkRelayAuth(header, 'GET', path, undefined, key.publicKey, NOW + 301_000), 'stale');
    assert.equal(checkRelayAuth(header, 'GET', path, undefined, key.publicKey, NOW - 301_000), 'stale');
    assert.equal(checkRelayAuth(undefined, 'GET', path, undefined, key.publicKey, NOW), 'missing');
    for (const bad of ['', 'Bearer x', 'PAI-Sig ts=1', `${header} `, header.replace('ts=', 'ts=-'), header.toLowerCase()]) {
      assert.equal(checkRelayAuth(bad, 'GET', path, undefined, key.publicKey, NOW), 'malformed');
    }
  });
});

describe('relay addresses', () => {
  it('must be https, without credentials, query or fragment', () => {
    assert.equal(normalizeRelayUrl('https://relay.example/'), 'https://relay.example');
    assert.equal(normalizeRelayUrl('https://relay.example/pai/'), 'https://relay.example/pai');
    for (const bad of ['http://relay.example', 'https://user:pw@relay.example', 'https://relay.example/?a=1', 'https://relay.example/#x', 'ftp://relay.example', 'relay.example', '', 'https://']) {
      assert.throws(() => normalizeRelayUrl(bad), Error, bad);
    }
  });

  it('are refused from an invitation when they point inside a network', () => {
    assert.ok(isPublicRelayHost('https://relay.painetwork.net'));
    for (const bad of ['https://127.0.0.1', 'https://10.0.0.5:8443', 'https://[::1]', 'https://localhost', 'https://intranet', 'https://db.internal', 'https://printer.local', 'https://169.254.169.254', 'https://0x7f.1', 'https://relay.test']) {
      assert.equal(isPublicRelayHost(bad), false, bad);
    }
  });

  it('a development mapping may only point at plain HTTP on a loopback address', () => {
    assert.equal(parseDevMap('https://relay.pai.test=http://127.0.0.1:4725').get('https://relay.pai.test'), 'http://127.0.0.1:4725');
    assert.equal(parseDevMap(undefined).size, 0);
    for (const bad of ['https://relay.pai.test=http://10.0.0.1:80', 'https://relay.pai.test=https://127.0.0.1:1', 'https://relay.pai.test=http://127.0.0.1:1/path', 'http://relay.pai.test=http://127.0.0.1:1', 'nonsense']) {
      assert.throws(() => parseDevMap(bad), Error, bad);
    }
  });
});

describe('pairing code and drop (spec 8.2)', () => {
  const v = vectors.pairing_drop;

  it('derives the published vector', () => {
    const code = parsePairingCode(v.code_shown);
    assert.equal(code, v.code_bytes);
    const derived = deriveFromCode(code);
    assert.equal(derived.lookup_id, v.lookup_id);
    assert.equal(Buffer.from(derived.dropKey).toString('hex'), v.drop_key_hex);
    assert.equal(b64u(derived.secret), v.invitation_secret_b64u);
    const invite = JSON.parse(v.plaintext) as PairInvite;
    assert.equal(b64u(sealDrop(invite, derived, Buffer.from(v.nonce_hex, 'hex'))), v.body_b64u);
    assert.deepEqual(openDrop(fromB64u(v.body_b64u), derived, Date.parse(invite.exp) - 1000), invite);
  });

  it('refuses a drop under another code, an expired one, and one whose secret is not the code\'s', () => {
    const derived = deriveFromCode(v.code_bytes);
    const invite = JSON.parse(v.plaintext) as PairInvite;
    const body = fromB64u(v.body_b64u);
    assert.throws(() => openDrop(body, deriveFromCode('7K2Q9XMBT4RX'), NOW), PairingError);
    assert.throws(() => openDrop(body, derived, Date.parse(invite.exp)), PairingError);
    const foreign = sealDrop({ ...invite, secret: b64u(randomBytes(32)) }, derived);
    assert.throws(() => openDrop(foreign, derived, Date.parse(invite.exp) - 1000), PairingError);
    assert.throws(() => openDrop(body.subarray(0, 24), derived, NOW), PairingError);
  });

  it('makes codes of 12 characters and reads them as typed', () => {
    const code = newPairingCode();
    assert.match(code, /^[0-9A-HJKMNP-TV-Z]{12}$/);
    assert.equal(parsePairingCode(formatPairingCode(code).toLowerCase()), code);
    for (const bad of ['', 'ABCD-EFGH', 'ABCD-EFGH-JKMN-P', 'ABCD-EFGH-JKM!']) assert.throws(() => parsePairingCode(bad), PairingError);
  });
});

// The verifiers are type predicates. Called through these, a failed check does not narrow the test's own values.
const requestOk = (request: unknown, secret: Uint8Array): boolean => verifyPairRequest(request, secret);
const confirmOk = (confirm: unknown, fp: string, request: string): boolean => verifyPairConfirm(confirm, fp, request);
const declineOk = (decline: unknown, secret: Uint8Array, request: string): boolean => verifyPairDecline(decline, secret, request);
const certOk = (cert: unknown): boolean => verifyNodeCert(cert);

describe('pairing objects (spec 7.3, 7.4)', () => {
  const identity = deriveIdentity(randomBytes(20));
  const identitySk = sodium.crypto_sign_seed_keypair(fromB64u(identity.identity_seed)).privateKey;
  const nodeSign = newSigningKeyPair();
  const nodeEnc = newEncryptionKeyPair();
  const cert = buildNodeCert({
    user_id: identity.user_id, identity_pk: identity.identity_pk, node_sign_pk: b64u(nodeSign.publicKey), node_enc_pk: b64u(nodeEnc.publicKey),
    inbox: newInboxId(), relay: 'https://relay.example', seq: 1, issued_at: '2026-12-01T00:00:00Z',
  }, identitySk);
  const secret = randomBytes(32);
  const invite: PairInvite = { type: 'pair_invite', v: '0.1', relay: 'https://relay.example', inbox: newInboxId(), node_enc_pk: b64u(nodeEnc.publicKey), fp: identity.fingerprint, secret: b64u(secret), exp: '2026-12-01T00:10:00Z' };
  const deviceSign = newSigningKeyPair();
  const deviceEnc = newEncryptionKeyPair();
  const request = () => buildPairRequest({
    kind: 'device', device_category: 'ai_glasses', maker: 'Example Maker', model: 'Model A', name: 'AI glasses',
    sign_pk: b64u(deviceSign.publicKey), enc_pk: b64u(deviceEnc.publicKey), inbox: newInboxId(),
    requested: [{ category: 'schedule.*', actions: ['read'] }], passport: null,
  }, deviceSign.privateKey, secret);

  it('a node certificate verifies only when the identity key signed it and it names that identity', () => {
    assert.ok(matches('nodeCert', cert));
    assert.ok(certOk(cert));
    assert.ok(!certOk({ ...cert, seq: 2 }));
    assert.ok(!certOk({ ...cert, node_sign_pk: b64u(newSigningKeyPair().publicKey) }));
    // Signed by some other key that puts its own public key in the certificate, but keeps the victim's user id.
    const other = deriveIdentity(randomBytes(20));
    const otherSk = sodium.crypto_sign_seed_keypair(fromB64u(other.identity_seed)).privateKey;
    const { sig: _sig, type: _type, v: _v, ...fields } = cert;
    assert.ok(!certOk(buildNodeCert({ ...fields, identity_pk: other.identity_pk }, otherSk)));
    assert.ok(!certOk(null));
    assert.ok(!certOk({}));
  });

  it('an invitation survives the QR text, and is refused when expired or damaged', () => {
    const text = encodeInvitation(invite);
    assert.ok(text.startsWith('pai-pair:'));
    assert.deepEqual(decodeInvitation(`  ${text}\n`, NOW), invite);
    assert.throws(() => decodeInvitation(text, Date.parse(invite.exp)), PairingError);
    assert.throws(() => decodeInvitation(text.slice(0, -4), NOW), PairingError);
    assert.throws(() => decodeInvitation('https://example.com', NOW), PairingError);
    assert.throws(() => decodeInvitation(encodeInvitation({ ...invite, relay: 'http://relay.example' }), NOW), PairingError);
    assert.throws(() => decodeInvitation(encodeInvitation({ ...invite, extra: 1 } as PairInvite), NOW), PairingError);
  });

  it('a request passes only with the invitation secret and the key it names', () => {
    const r = request();
    assert.ok(matches('pairRequest', r));
    assert.ok(requestOk(r, secret));
    assert.ok(!requestOk(r, randomBytes(32)), 'another secret');
    // A relay that swaps in its own keys cannot make the MAC (spec 13.1, pairing interception).
    const thief = newSigningKeyPair();
    assert.ok(!requestOk({ ...r, sign_pk: b64u(thief.publicKey) }, secret));
    assert.ok(!requestOk({ ...r, enc_pk: b64u(newEncryptionKeyPair().publicKey) }, secret));
    assert.ok(!requestOk({ ...r, inbox: newInboxId() }, secret));
    assert.ok(!requestOk({ ...r, requested: [{ category: '*', actions: ['read'] }] }, secret));
    // Someone who knows the secret but not the device's signing key: the MAC holds, the signature does not.
    const forged = buildPairRequest({ ...r, sign_pk: b64u(deviceSign.publicKey) } as never, thief.privateKey, secret);
    assert.ok(!requestOk(forged, secret));
    assert.ok(!requestOk({ ...r, mac: 'A'.repeat(43) }, secret));
    assert.ok(!requestOk(undefined, secret));
  });

  it('a confirmation passes the checks of step 5, and nothing less', () => {
    const r = request();
    const hash = requestHash(r);
    const confirm = buildPairConfirm({ device_id: 'dev_01JD8JZ4M2P6Q8R0S2T4V6W8X0', request: hash, node_cert: cert, grants: [{ category: 'schedule.*', actions: ['read'], max_sensitivity: 'medium' }], issued_at: '2026-12-01T00:01:00Z' }, nodeSign.privateKey);
    assert.ok(matches('pairConfirm', confirm));
    assert.ok(confirmOk(confirm, invite.fp, hash));
    assert.ok(!confirmOk(confirm, deriveIdentity(randomBytes(20)).fingerprint, hash), 'another identity than the invitation named');
    assert.ok(!confirmOk({ ...confirm, grants: [{ category: '*', actions: ['read'], max_sensitivity: 'high' }] }, invite.fp, hash), 'changed grants');
    // A confirmation the same node issued for another device's request does not pass for this one.
    assert.ok(!confirmOk(confirm, invite.fp, requestHash(request())), 'bound to one request');
    // Signed by a key that is not the certificate's node key.
    const { sig: _s, type: _t, v: _v, ...fields } = confirm;
    assert.ok(!confirmOk(buildPairConfirm(fields, newSigningKeyPair().privateKey), invite.fp, hash));
    // A certificate from another identity that claims the invited fingerprint cannot be built: the fingerprint is computed from the key.
    const other = deriveIdentity(randomBytes(20));
    const otherSk = sodium.crypto_sign_seed_keypair(fromB64u(other.identity_seed)).privateKey;
    const { sig: _cs, type: _ct, v: _cv, ...certFields } = cert;
    const otherCert = buildNodeCert({ ...certFields, user_id: other.user_id, identity_pk: other.identity_pk }, otherSk);
    assert.ok(certOk(otherCert));
    assert.ok(!confirmOk(buildPairConfirm({ ...fields, node_cert: otherCert }, nodeSign.privateKey), invite.fp, hash));
  });

  it('a decline is accepted only from whoever holds the invitation secret, and only for this request', () => {
    const r = request();
    const hash = requestHash(r);
    const decline = buildPairDecline({ request: hash, issued_at: '2026-12-01T00:02:00Z' }, secret);
    assert.ok(matches('pairDecline', decline));
    assert.ok(declineOk(decline, secret, hash));
    assert.ok(!declineOk(decline, randomBytes(32), hash), 'someone without the secret, for example the relay');
    assert.ok(!declineOk(decline, secret, requestHash(request())), 'a decline of another request');
    assert.ok(!declineOk({ ...decline, issued_at: '2026-12-01T00:03:00Z' }, secret, hash));
    assert.ok(!declineOk({ type: 'pair_decline', v: '0.1', issued_at: '2026-12-01T00:02:00Z', sig: 'A'.repeat(86) }, secret, hash), 'the old, unverifiable form');
  });

  it('the request hash and the decline MAC match the published vector', () => {
    const v = vectors.pairing_binding;
    const vectorSecret = Buffer.from(v.invitation_secret_hex, 'hex');
    assert.equal(canonicalize(v.request_without_mac_and_sig), v.request_canonical);
    assert.equal(requestHash({ ...v.request_without_mac_and_sig, mac: 'x', sig: 'y' }), v.request_hash_b64u);
    assert.equal(b64u(sodium.crypto_auth(utf8.encode(v.request_canonical), vectorSecret)), v.request_mac_b64u);
    const decline = buildPairDecline({ request: v.decline_without_mac.request, issued_at: v.decline_without_mac.issued_at }, vectorSecret);
    assert.equal(decline.mac, v.decline_mac_b64u);
    assert.ok(declineOk(decline, vectorSecret, v.request_hash_b64u));
  });

  it('stream messages are signed by their sender and placed by seq', () => {
    const m = buildMessage({ type: 'ack', from: 'dev_01JD8JZ4M2P6Q8R0S2T4V6W8X0', to: 'node', seq: 3, body: { up_to: 7 } }, deviceSign.privateKey, NOW);
    assert.ok(matches('inbox', m));
    assert.ok(verifyMessage(m, deviceSign.publicKey));
    assert.ok(!verifyMessage({ ...m, seq: 4 }, deviceSign.publicKey));
    assert.ok(!verifyMessage({ ...m, body: { up_to: 8 } }, deviceSign.publicKey));
    assert.ok(!verifyMessage(m, nodeSign.publicKey));
    assert.equal(placeInStream(3, 3), 'duplicate');
    assert.equal(placeInStream(1, 3), 'duplicate');
    assert.equal(placeInStream(4, 3), 'next');
    assert.equal(placeInStream(6, 3), 'ahead');
    // The schema ties direction to type: a device cannot send a downlink type, the node cannot send an uplink type.
    assert.ok(!matches('inbox', { ...m, type: 'upsert', body: { memories: [] } }));
    assert.ok(!matches('inbox', { ...m, from: 'node', to: 'dev_01JD8JZ4M2P6Q8R0S2T4V6W8X0' }));
  });
});
