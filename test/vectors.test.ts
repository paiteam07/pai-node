// The protocol's own test vectors (conformance/crypto-vectors.json): the recovery key
// derivation (spec 7.2), sealed exports (10.1) and backup files (10.3). The pairing-drop
// vector is not used: this node has no pairing yet.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { restoreNode } from '../src/app.ts';
import { type BackupArchive, BackupError, buildArchive, checkArchive, decodeBackup, encodeBackup, restoreArchive } from '../src/backup.ts';
import { b64u, deriveKeys, fromB64u, passphraseKey, randomBytes, sodium, utf8 } from '../src/crypto.ts';
import { backupKeyFor, deriveIdentity, formatRecoveryKey, openRecoveryKey, parseRecoveryKey, seqSigMessage, verifySeqSig } from '../src/identity.ts';
import { OwnerError } from '../src/owner.ts';
import { Store } from '../src/store.ts';
import { verifyNodeCert } from '../src/wire/pairing.ts';
import { openBackup, ownerKeys } from './backup-helpers.ts';
import { iso, makeNode } from './helpers.ts';

const vectors = JSON.parse(readFileSync(fileURLToPath(new URL('../protocol/conformance/crypto-vectors.json', import.meta.url)), 'utf8'));
const hex = (bytes: Uint8Array): string => sodium.to_hex(bytes);
const temp = (): string => mkdtempSync(join(tmpdir(), 'pai-node-vectors-'));

describe('protocol vector: the recovery key (spec 7.2)', () => {
  const v = vectors.recovery_key;

  it('derives the identity key, the fingerprint and the backup root from the 20 bytes the characters encode', () => {
    const bytes = parseRecoveryKey(v.recovery_key_shown);
    assert.equal(hex(bytes), v.recovery_key_hex);
    assert.equal(formatRecoveryKey(bytes), v.recovery_key_shown);
    const id = deriveIdentity(bytes);
    assert.equal(hex(fromB64u(id.identity_seed)), v.identity_seed_hex);
    assert.equal(id.identity_pk, v.identity_public_key_b64u);
    assert.equal(id.fingerprint, v.fingerprint);
    assert.equal(id.user_id, v.user_id);
    assert.equal(hex(fromB64u(id.backup_root)), v.backup_root_hex);
  });

  it('derives one backup key per certificate from the backup root, and signs the certificate seq for backups', () => {
    const b = vectors.backup;
    const root = sodium.from_hex(v.backup_root_hex);
    assert.equal(hex(backupKeyFor(root, b.seq)), b.backup_key_hex);
    assert.notEqual(hex(backupKeyFor(root, b.seq + 1)), b.backup_key_hex, 'another certificate, another key');
    // The subkey id is the whole 64-bit seq, not its low 32 bits.
    assert.notEqual(hex(backupKeyFor(root, b.seq + 2 ** 32)), b.backup_key_hex);
    assert.equal(utf8.decode(seqSigMessage(v.fingerprint, b.seq)), b.seq_sig_message);
    const header = JSON.parse(b.header_line);
    assert.equal(verifySeqSig(v.identity_public_key_b64u, header.seq, header.seq_sig), true);
    assert.equal(verifySeqSig(v.identity_public_key_b64u, header.seq + 1, header.seq_sig), false, 'the signature covers the seq');
    // Ed25519 is deterministic: the node's own signing reproduces the vector's signature and key.
    const keys = openRecoveryKey(parseRecoveryKey(v.recovery_key_shown));
    assert.equal(keys.seqSig(b.seq), header.seq_sig);
    assert.equal(hex(keys.backupKey(b.seq)), b.backup_key_hex);
    assert.deepEqual(keys.identity, { user_id: v.user_id, fingerprint: v.fingerprint, identity_pk: v.identity_public_key_b64u });
    keys.erase();
    assert.throws(() => keys.seqSig(b.seq), /erased/, 'nothing can be derived once the keys are erased');
    assert.throws(() => keys.backupKey(b.seq), /erased/);
    assert.throws(() => keys.identitySk, /erased/);
  });

  it('reads the key the way spec 7.1 says typed input is read', () => {
    const typed = v.recovery_key_shown.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'L');
    assert.equal(hex(parseRecoveryKey(typed)), v.recovery_key_hex);
    assert.equal(hex(parseRecoveryKey(v.recovery_key_shown.replace(/1/g, 'i'))), v.recovery_key_hex);
    assert.throws(() => parseRecoveryKey(v.recovery_key_shown.replace('G', 'U')));
  });
});

describe('protocol vector: a sealed export (spec 10.1)', () => {
  const v = vectors.sealed_export;

  it('opens the vector file with its passphrase', () => {
    const t = makeNode();
    assert.deepEqual(t.owner.openExport(JSON.stringify(v.file), v.passphrase), JSON.parse(v.plaintext));
    assert.throws(() => t.owner.openExport(JSON.stringify(v.file), 'another passphrase'), OwnerError);
    // A file that asks for more memory than can be given is refused cleanly.
    assert.throws(() => t.owner.openExport(JSON.stringify({ ...v.file, kdf: { ...v.file.kdf, memlimit: 2 ** 40 } }), v.passphrase), /cannot run/);
  });

  it('reproduces the key and the ciphertext from the stated inputs', () => {
    const key = passphraseKey(v.passphrase, sodium.from_hex(v.salt_hex), v.opslimit, v.memlimit);
    assert.equal(hex(key), v.key_hex);
    const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(utf8.encode(v.plaintext), v.additional_data, null, sodium.from_hex(v.nonce_hex), key);
    assert.equal(b64u(ct), v.file.ct);
  });

  it('writes files the same way: the AEAD, the fixed additional data, the NFC passphrase', () => {
    const t = makeNode();
    t.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    const file = t.owner.exportData();
    const composed = 'café au lait';
    const decomposed = 'café au lait';
    const sealed = t.owner.sealExport(file, decomposed);
    const key = passphraseKey(composed, fromB64u(sealed.kdf.salt), sealed.kdf.opslimit, sealed.kdf.memlimit);
    const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, fromB64u(sealed.ct), 'pai-export-sealed/0.1', fromB64u(sealed.nonce), key);
    assert.deepEqual(JSON.parse(utf8.decode(plain)), file);
    assert.throws(() => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, fromB64u(sealed.ct), null, fromB64u(sealed.nonce), key), 'the additional data is required');
    assert.deepEqual(t.owner.openExport(JSON.stringify(sealed), composed), file);
    assert.deepEqual(t.owner.openExport(JSON.stringify(sealed), decomposed), file);
  });

  it('still opens an export this node sealed before the protocol named the cipher', () => {
    const t = makeNode();
    t.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    const file = t.owner.exportData();
    const salt = randomBytes(sodium.crypto_pwhash_SALTBYTES);
    const nonce = randomBytes(sodium.crypto_secretbox_NONCEBYTES);
    const old = (passphrase: string) => {
      const key = passphraseKey(passphrase, salt, 2, 67108864);
      return JSON.stringify({ format: 'pai-export-sealed', v: '0.1', kdf: { alg: 'argon2id13', salt: b64u(salt), opslimit: 2, memlimit: 67108864 }, nonce: b64u(nonce), ct: b64u(sodium.crypto_secretbox_easy(utf8.encode(JSON.stringify(file)), nonce, key)) });
    };
    assert.deepEqual(t.owner.openExport(old('old passphrase'), 'old passphrase'), file);
    // The old form used the passphrase exactly as typed.
    assert.deepEqual(t.owner.openExport(old('café'), 'café'), file);
    assert.throws(() => t.owner.openExport(old('old passphrase'), 'wrong'), OwnerError);
  });
});

describe('protocol vector: a backup file (spec 10.3)', () => {
  const v = vectors.backup;
  const key = sodium.from_hex(v.backup_key_hex);
  const bytes = fromB64u(v.file_b64u);

  it('decodes to the vector\'s header and archive', () => {
    const { header, archive } = decodeBackup(bytes, key);
    assert.deepEqual(header, JSON.parse(v.header_line));
    assert.deepEqual(archive, v.archive);
    assert.equal(utf8.decode(bytes.subarray(0, bytes.indexOf(10))), v.header_line);
    // The header's seq is the seq of the certificate inside, and the identity signed both.
    assert.equal(header.seq, v.seq);
    assert.equal(archive.node_cert.seq, v.seq);
    assert.ok(verifyNodeCert(archive.node_cert));
    assert.equal(verifySeqSig(vectors.recovery_key.identity_public_key_b64u, header.seq, header.seq_sig), true);
    // A restore finds the key from the recovery key and the header alone.
    assert.deepEqual(openBackup(bytes, vectors.recovery_key.recovery_key_shown).archive, v.archive);
  });

  it('restores into a new node with the vector\'s recovery key', () => {
    const file = join(temp(), 'vector.paibak');
    writeFileSync(file, bytes);
    const restored = restoreNode(join(temp(), 'home'), 'file', file, vectors.recovery_key.recovery_key_shown);
    assert.equal(restored.owner.identity()!.fingerprint, vectors.recovery_key.fingerprint);
    assert.deepEqual(restored.owner.listMemories().map((m) => [m.id, m.content, m.status]), [[v.archive.memories[0].id, 'The user prefers short answers.', 'accepted']]);
    const [agent] = restored.owner.listAgents();
    assert.deepEqual([agent.id, agent.name, agent.always_ask, agent.has_key], [v.archive.principals[0].id, 'Desktop assistant', false, false]);
    assert.deepEqual(restored.owner.listGrants().map((g) => g.id), [v.archive.grants[0].id]);
    assert.ok(restored.owner.auditLog({ limit: 100 }).some((e) => e.action === 'memory_propose' && e.principal === agent.id));
    // The restored node issued its own certificate, above the one in the backup, for the same relay.
    const cert = restored.owner.certificate()!;
    assert.ok(cert.seq > v.seq);
    assert.equal(cert.relay, v.archive.node_cert.relay);
    assert.notEqual(cert.node_sign_pk, v.archive.node_cert.node_sign_pk);
    restored.store.close();
  });

  it('rejects bytes after the final chunk, an oversized chunk, and a file with no final chunk', () => {
    assert.throws(() => decodeBackup(Buffer.concat([bytes, Buffer.from([0])]), key), BackupError);
    assert.throws(() => decodeBackup(Buffer.concat([bytes, Buffer.from([0, 0, 0, 0])]), key), BackupError);
    assert.throws(() => decodeBackup(bytes.subarray(0, bytes.length - 1), key), BackupError);
    // A chunk of 65,554 bytes is refused by its length alone, before any decryption.
    const header = JSON.parse(v.header_line);
    const lineEnd = bytes.indexOf(10) + 1;
    const { state, header: streamHeader } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
    const big = sodium.crypto_secretstream_xchacha20poly1305_push(state, new Uint8Array(65_537).fill(32), v.header_line, sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL);
    assert.equal(big.length, 65_554);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(big.length);
    assert.throws(() => decodeBackup(Buffer.concat([bytes.subarray(0, lineEnd), streamHeader, length, big]), key), BackupError);
    // The largest allowed chunk is read (and then fails only because spaces are not an archive).
    const { state: s2, header: h2 } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
    const full = sodium.crypto_secretstream_xchacha20poly1305_push(s2, new Uint8Array(65_536).fill(32), v.header_line, sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL);
    length.writeUInt32BE(full.length);
    assert.throws(() => decodeBackup(Buffer.concat([bytes.subarray(0, lineEnd), h2, length, full]), key), /archive is not JSON/);
    assert.equal(header.fp, vectors.recovery_key.fingerprint);
  });
});

describe('the backup archive against the protocol\'s schema (spec 10.3)', () => {
  const v = vectors.backup;
  const key = sodium.from_hex(v.backup_key_hex);
  const header = JSON.parse(v.header_line);
  const file = (archive: object): Uint8Array => encodeBackup(header, archive as BackupArchive, key);
  const bytesAfterHeader = (bytes: Uint8Array): Uint8Array => bytes.subarray(bytes.indexOf(10) + 1);

  it('refuses a top-level field the schema does not have, and an archive that names another user', () => {
    assert.throws(() => checkArchive({ ...v.archive, node_state: { implementation: 'pai-node' } } as never), /archive schema/);
    assert.throws(() => decodeBackup(file({ ...v.archive, node_state: {} }), key), /archive schema/);
    assert.throws(() => decodeBackup(file({ ...v.archive, user_id: 'usr_0000000000000000' }), key), /does not belong to its contents/);
    assert.throws(() => decodeBackup(file({ ...v.archive, created_at: '2026-12-02T03:00:00+08:00' }), key), /does not belong to its contents/);
    // An agent never carries device keys, and an audit entry never carries a sequence number.
    assert.throws(() => checkArchive({ ...v.archive, principals: [{ ...v.archive.principals[0], sign_pk: 'A'.repeat(43) }] } as never), /archive schema/);
    assert.throws(() => checkArchive({ ...v.archive, audit: [{ ...v.archive.audit[0], seq: 1 }] } as never), /archive schema/);
  });

  it('refuses an archive with no certificate, and a header that names another certificate than the archive holds', () => {
    // Every node has a certificate from setup (spec 7.2), so an archive without one is not a backup.
    assert.throws(() => checkArchive({ ...v.archive, node_cert: null } as never), /archive schema/);
    const { node_cert: _cert, ...without } = v.archive;
    assert.throws(() => checkArchive(without as never), /archive schema/);
    // The header's seq picks the key and decides the order of backups. It must be the certificate's (spec 10.3).
    const other = { ...v.archive, node_cert: { ...v.archive.node_cert, seq: v.seq + 1 } };
    assert.throws(() => decodeBackup(file(other), key), /another node certificate/);
    // Even with a header signed for that other seq and the matching key, the stream still binds the header it was written with.
    const owner = ownerKeys(vectors.recovery_key.recovery_key_shown);
    const moved = Buffer.concat([Buffer.from(JSON.stringify(owner.header(v.seq + 1, header.created_at)) + '\n'), bytesAfterHeader(file(v.archive))]);
    assert.throws(() => decodeBackup(moved, owner.backupKey(v.seq + 1)), /cannot be decrypted/);
    assert.throws(() => decodeBackup(moved, key), /cannot be decrypted/);
  });

  it('carries unpaired_at, key updates and answered results in the standard fields', () => {
    const device = {
      id: 'dev_01JD8H0000000000000000000D', kind: 'device', name: 'Glasses', created_at: v.archive.created_at, device_category: 'ai_glasses', maker: 'Example', model: 'A',
      sign_pk: v.archive.node_cert.node_sign_pk, enc_pk: v.archive.node_cert.node_enc_pk, inbox: 'ibx_01JD8H0000000000000000000D', unpaired_at: v.archive.created_at,
    };
    const answered = [{ ref: 'msg_01JD8H0000000000000000000M', answered_at: v.archive.created_at, results: [{ status: 'accepted' }] }];
    const archive = { ...v.archive, principals: [...v.archive.principals, device], streams: [{ principal: device.id, uplink_last: 3, downlink_last: 5, downlink_acked: 4, answered }] };
    const decoded = decodeBackup(file(archive), key).archive;
    assert.equal(decoded.principals[1].unpaired_at, v.archive.created_at);
    assert.deepEqual(decoded.streams[0].answered, answered);
    assert.throws(() => checkArchive({ ...archive, streams: [{ ...archive.streams[0], answered: [{ ...answered[0], results: [] }] }] } as never), /archive schema/, 'an answer has at least one result');
  });

  it('ignores other implementations\' data in ext, and reads the two per-principal settings from the standard fields', () => {
    const archive = {
      ...v.archive,
      principals: [{ ...v.archive.principals[0], always_ask: true, confirm_in_conversation: false }],
      ext: { 'another-node': { anything: [1, 2, 3] }, 'pai-node': { state_version: 99, memories: 'a newer shape' } },
    };
    const { archive: decoded } = decodeBackup(file(archive), key);
    const store = new Store(':memory:', deriveKeys(randomBytes(32)));
    const summary = restoreArchive(store, decoded);
    assert.deepEqual([summary.memories, summary.agents, summary.grants, summary.audit], [1, 1, 1, 1]);
    const [agent] = store.listPrincipals();
    assert.deepEqual([agent.always_ask, agent.confirm_in_conversation], [true, false]);
    store.close();
  });

  it('carries always-ask, the confirmation switch, waiting items and forget requests through a backup of its own', () => {
    const t = makeNode();
    const { recoveryKey } = t.owner.setupRecovery();
    const writer = t.agent('Writer', [{ category: 'preference.*', actions: ['read', 'propose'] }, { category: 'relationship.*', actions: ['read', 'propose'], max_sensitivity: 'high' }]);
    const other = t.agent('Other', [{ category: 'preference.*', actions: ['read', 'propose'] }]);
    t.owner.setAlwaysAsk(writer.principal.id, true);
    t.owner.setConfirmInConversation(other.principal.id, false);
    const waiting = t.call(writer, 'memory_propose', { category: 'relationship.work', content: "The user's manager is Alice." });
    assert.equal(waiting.status, 'pending');
    const kept = t.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    assert.equal(t.call(other, 'memory_forget', { id: kept.id }).status, 'pending');
    const owner = ownerKeys(recoveryKey);
    const archive = buildArchive(t.store, t.owner.identity()!, iso(t.now()));
    checkArchive(archive);
    assert.deepEqual(archive.principals.map((p) => [p.name, p.always_ask, p.confirm_in_conversation]), [['Writer', true, undefined], ['Other', false, false]]);
    const ext = archive.ext!['pai-node'] as any;
    assert.deepEqual(Object.keys(ext).sort(), ['clock_seen', 'forget_events', 'forget_requests', 'memories', 'state_version']);
    assert.ok(!('principals' in ext), 'nothing a standard field carries is repeated in ext');

    const store = new Store(':memory:', deriveKeys(randomBytes(32)));
    const seq = t.owner.certificate()!.seq;
    restoreArchive(store, decodeBackup(encodeBackup(owner.header(seq, archive.created_at), archive, owner.backupKey(seq)), owner.backupKey(seq)).archive);
    assert.deepEqual(store.listPrincipals().map((p) => [p.name, p.always_ask, p.confirm_in_conversation]), [['Writer', true, undefined], ['Other', false, false]]);
    assert.deepEqual(store.getMemory(waiting.id)!.internal.reasons, t.store.getMemory(waiting.id)!.internal.reasons);
    assert.equal(store.listForgetRequests().length, 1);
    store.close();
  });
});
