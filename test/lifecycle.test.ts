// The life of a node's certificate (spec 7.2, 7.3, 10.3): what a node keeps, the one-time migration of a
// home that still stored the identity secret, backups that follow a change within minutes whichever
// process made it, and a node that stops when another has replaced it.
import assert from 'node:assert/strict';
import { type ChildProcess, execFileSync, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { initNode, type OpenNode, openNode, restoreNode } from '../src/app.ts';
import { backupFileName, encodeBackup, readBackupHeader } from '../src/backup.ts';
import { DEFAULT_RELAY, nextSeq, setupRelay } from '../src/certificate.ts';
import { ToolError } from '../src/errors.ts';
import { deriveIdentity, parseRecoveryKey, verifySeqSig } from '../src/identity.ts';
import { Link } from '../src/link/link.ts';
import { LinkWorker } from '../src/link/worker.ts';
import { MOVED_NOTICE, OwnerError } from '../src/owner.ts';
import { buildNodeCert, verifyNodeCert } from '../src/wire/pairing.ts';
import { everythingStored, holdsNoneOf, openBackup, ownerKeys } from './backup-helpers.ts';
import { DAY, iso, makeNode, T0 } from './helpers.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const temp = (name = 'pai-node-life-'): string => mkdtempSync(join(tmpdir(), name));
const RELAY = 'https://relay.pai.test';
const children: ChildProcess[] = [];
after(() => { for (const child of children) child.kill(); });

/** Every file of a home, as raw bytes: the key store, the database and its write-ahead log. */
function onDisk(home: string): string {
  return readdirSync(home).map((f) => readFileSync(join(home, f)).toString('latin1')).join('\n');
}

describe('choosing a certificate seq (spec 7.3)', () => {
  it('is the larger of the previous seq plus 1 (or 1 at setup) and the time in Unix seconds', () => {
    assert.equal(nextSeq(undefined, 0), 1, 'at setup, with a clock at zero: 1');
    assert.equal(nextSeq(undefined, 1_796_081_400_999), 1_796_081_400);
    assert.equal(nextSeq(1_796_081_400, 1_796_081_400_999), 1_796_081_401, 'twice in one second');
    assert.equal(nextSeq(1_796_081_400, 1_796_090_000_000), 1_796_090_000);
    assert.equal(nextSeq(2_000_000_000, 1_796_090_000_000), 2_000_000_001, 'a clock that is behind never lowers it');
    assert.throws(() => nextSeq(Number.MAX_SAFE_INTEGER, 0), /out of range/);
  });

  it('takes the relay for a new node from one place: the choice, the environment, or the default', () => {
    assert.equal(setupRelay(undefined, {}), DEFAULT_RELAY);
    assert.equal(setupRelay('', { PAI_DEFAULT_RELAY: '' }), DEFAULT_RELAY);
    assert.equal(setupRelay(undefined, { PAI_DEFAULT_RELAY: 'https://Env.Example:443/' }), 'https://env.example');
    assert.equal(setupRelay('https://chosen.example', { PAI_DEFAULT_RELAY: 'https://env.example' }), 'https://chosen.example');
    assert.throws(() => setupRelay('ftp://chosen.example', {}), /https/);
    assert.throws(() => setupRelay(undefined, { PAI_DEFAULT_RELAY: 'not a url' }), /https/);
    // A refused relay leaves no half-made home behind: init can simply be run again.
    const home = join(temp(), 'home');
    assert.throws(() => initNode(home, 'file', {}, { relay: 'http://not-https.example' }), /https/);
    assert.equal(existsSync(home), false);
    initNode(home, 'file', {}, { relay: RELAY }).store.close();
  });
});

describe('what the node keeps (spec 7.2)', () => {
  it('holds nothing derived from the recovery key after setup, a relay change, a key rotation and a restore, except one backup key', () => {
    const dir = temp();
    const home = join(dir, 'home');
    const n = initNode(home, 'file', {}, { relay: RELAY });
    const owner = ownerKeys(n.recoveryKey);
    const check = (opened: OpenNode, where: string, moment: string): void => {
      const cert = opened.owner.certificate()!;
      const stored = everythingStored(opened.store);
      assert.equal(holdsNoneOf(stored, owner.secretForms), -1, `${moment}: the store`);
      assert.equal(holdsNoneOf(onDisk(where), owner.secretForms), -1, `${moment}: the files`);
      // What it does keep: the identity public key, and the backup key and seq_sig of the current certificate only.
      const credential = opened.store.getSecret<{ seq: number; key: string; seq_sig: string }>('backup_credential')!;
      assert.deepEqual(Object.keys(credential).sort(), ['key', 'seq', 'seq_sig']);
      assert.equal(credential.seq, cert.seq, moment);
      assert.deepEqual(Buffer.from(credential.key, 'base64url'), Buffer.from(owner.backupKey(cert.seq)), moment);
      assert.equal(verifySeqSig(owner.identity_pk, cert.seq, credential.seq_sig), true, moment);
      assert.deepEqual(opened.store.getSecret('identity'), { user_id: owner.user_id, fingerprint: owner.fingerprint, identity_pk: owner.identity_pk });
      assert.ok(verifyNodeCert(cert));
    };
    check(n, home, 'after setup');
    const first = n.owner.certificate()!;
    const link = new Link(n.owner);
    link.enable('https://other.pai.test', { recoveryKey: n.recoveryKey });
    check(n, home, 'after a relay change');
    const afterRelay = n.owner.certificate()!;
    assert.ok(afterRelay.seq > first.seq);
    // The key of the previous certificate is gone: the node can no longer read its own older backups.
    assert.ok(!everythingStored(n.store).includes(Buffer.from(owner.backupKey(first.seq)).toString('base64url')));
    link.rotateNodeKeys(n.recoveryKey);
    check(n, home, 'after a node key rotation');
    n.owner.setBackupDir(join(dir, 'backups'));
    n.owner.backupNow();
    n.store.close();
    const restoredHome = join(dir, 'restored');
    const r = restoreNode(restoredHome, 'file', join(dir, 'backups'), n.recoveryKey);
    check(r, restoredHome, 'after a restore');
    r.store.close();
  });

  it('refuses a new certificate without the recovery key, and with another identity\'s', () => {
    const t = makeNode();
    const { recoveryKey } = t.owner.setupRecovery({ relay: RELAY });
    const other = makeNode().owner.setupRecovery({ relay: RELAY }).recoveryKey;
    const link = new Link(t.owner);
    const before = everythingStored(t.store);
    for (const key of [undefined, '', '   ']) assert.throws(() => link.enable('https://other.pai.test', { recoveryKey: key }), /only your recovery key can sign/);
    assert.throws(() => link.enable('https://other.pai.test', { recoveryKey: other }), /not this node's recovery key/);
    assert.throws(() => link.enable('https://other.pai.test', { recoveryKey: 'too short' }), /32 characters/);
    assert.throws(() => link.rotateNodeKeys(other), /not this node's recovery key/);
    assert.equal(everythingStored(t.store), before, 'nothing was written by a refused attempt');
    assert.equal(t.owner.verifyRecoveryKey(recoveryKey), true);
    assert.equal(t.owner.verifyRecoveryKey(other), false);
  });
});

describe('a home from before the node stopped keeping the identity key', () => {
  /** Turns a fresh home into what such a home held: the identity seed and the backup root, sealed in the store. */
  function legacyHome(withCertificate: boolean) {
    const dir = temp();
    const home = join(dir, 'home');
    const n = initNode(home, 'file', {}, { relay: RELAY });
    const { recoveryKey } = n;
    const d = deriveIdentity(parseRecoveryKey(recoveryKey));
    const keys = n.store.getSecret<{ sign_pk: string; enc_pk: string }>('link_keys')!;
    n.store.setSecret('identity', { user_id: d.user_id, fingerprint: d.fingerprint, identity_pk: d.identity_pk, identity_seed: d.identity_seed, backup_key: d.backup_root });
    n.store.deleteSecret('backup_credential');
    let oldCert: unknown;
    if (withCertificate) {
      // Such homes numbered their certificates 1, 2, 3.
      oldCert = buildNodeCert({ user_id: d.user_id, identity_pk: d.identity_pk, node_sign_pk: keys.sign_pk, node_enc_pk: keys.enc_pk, inbox: 'ibx_01JD8H0000000000000000000N', relay: 'https://old.pai.test', seq: 2, issued_at: iso(T0) }, ownerKeys(recoveryKey).identitySk());
      n.store.setSecret('link_config', { relay: 'https://old.pai.test', inbox: 'ibx_01JD8H0000000000000000000N', cert: oldCert });
      n.store.setSecret('link_cert_base', 1);
    } else {
      n.store.deleteSecret('link_config');
      n.store.deleteSecret('link_keys');
    }
    n.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    // The sealed bytes of the old secret, to look for in the files afterwards.
    const sealed = (n.store.db.prepare("SELECT value FROM meta WHERE key = 'secret:identity'").get() as { value: Uint8Array }).value;
    n.store.close();
    const trace = Buffer.from(sealed.subarray(30, 78)).toString('latin1');
    assert.ok(onDisk(home).includes(trace), 'the old sealed secret is on disk before the migration');
    return { dir, home, recoveryKey, owner: ownerKeys(recoveryKey), trace, oldCert, keys };
  }

  it('with no certificate yet: gets one at the first start, with its backup key, and the secret is erased', () => {
    const { dir, home, recoveryKey, owner, trace } = legacyHome(false);
    const n = openNode(home, { PAI_DEFAULT_RELAY: 'https://env.pai.test' });
    const cert = n.owner.certificate()!;
    assert.ok(verifyNodeCert(cert));
    assert.deepEqual([cert.identity_pk, cert.relay], [owner.identity_pk, 'https://env.pai.test']);
    assert.ok(cert.seq >= Math.floor(Date.now() / 1000) - 5);
    const credential = n.store.getSecret<{ seq: number; key: string; seq_sig: string }>('backup_credential')!;
    assert.deepEqual([credential.seq, Buffer.from(credential.key, 'base64url')], [cert.seq, Buffer.from(owner.backupKey(cert.seq))]);
    assert.equal(verifySeqSig(owner.identity_pk, cert.seq, credential.seq_sig), true);
    // The secret is gone: from the store, and from the files, where even its sealed form is no longer found.
    assert.deepEqual(n.store.getSecret('identity'), { user_id: owner.user_id, fingerprint: owner.fingerprint, identity_pk: owner.identity_pk });
    assert.equal(holdsNoneOf(everythingStored(n.store), owner.secretForms), -1);
    assert.equal(n.store.getSecret('erase_pending'), undefined);
    // Looked for now, with the store still open: closing it would empty the log anyway, and so would hide
    // a migration that left the old sealed secret there.
    assert.ok(!onDisk(home).includes(trace), 'the old sealed secret is gone from the database and its log as soon as the node is open');
    assert.equal(n.owner.auditLog({ limit: 50 }).filter((e) => e.action === 'owner.identity.migrate').length, 1);
    // It goes on working: backups, checking the recovery key, and a restore of what it now writes.
    assert.equal(n.owner.verifyRecoveryKey(recoveryKey), true);
    assert.equal(n.owner.backupPending(), true);
    const backup = n.owner.backupNow({ dir: join(dir, 'backups') });
    assert.equal(openBackup(backup.path, recoveryKey).archive.memories.length, 1);
    n.store.close();
    assert.ok(!onDisk(home).includes(trace), 'the old sealed secret is not left in the database or its log');
    // A second start changes nothing.
    const again = openNode(home, {});
    assert.deepEqual(again.owner.certificate(), cert);
    assert.equal(again.owner.auditLog({ limit: 50 }).filter((e) => e.action === 'owner.identity.migrate').length, 1);
    again.store.close();
    const r = restoreNode(join(dir, 'restored'), 'file', backup.path, recoveryKey);
    assert.equal(r.owner.listMemories().length, 1);
    r.store.close();
  });

  it('with a certificate: keeps it, gets the backup key and seq_sig for it, and the secret is erased', () => {
    const { dir, home, recoveryKey, owner, trace, oldCert, keys } = legacyHome(true);
    const n = openNode(home, {});
    assert.deepEqual(n.owner.certificate(), oldCert, 'paired devices hold this certificate: it is not replaced');
    assert.deepEqual(n.store.getSecret<{ sign_pk: string }>('link_keys')!.sign_pk, keys.sign_pk);
    const credential = n.store.getSecret<{ seq: number; key: string; seq_sig: string }>('backup_credential')!;
    assert.deepEqual([credential.seq, Buffer.from(credential.key, 'base64url')], [2, Buffer.from(owner.backupKey(2))]);
    assert.equal(verifySeqSig(owner.identity_pk, 2, credential.seq_sig), true);
    assert.equal(holdsNoneOf(everythingStored(n.store), owner.secretForms), -1);
    assert.equal(n.store.getSecret('link_cert_base'), undefined);
    // With the store still open (see above).
    assert.ok(!onDisk(home).includes(trace), 'the old sealed secret is gone from the database and its log as soon as the node is open');
    assert.equal(holdsNoneOf(onDisk(home), owner.secretForms), -1);
    const backup = n.owner.backupNow({ dir: join(dir, 'backups') });
    assert.equal(backup.header.seq, 2);
    // From now on a new certificate needs the recovery key, and its seq follows the clock.
    const link = new Link(n.owner);
    assert.throws(() => link.enable('https://other.pai.test'), /recovery key/);
    assert.ok(link.enable('https://other.pai.test', { recoveryKey }).cert.seq >= Math.floor(Date.now() / 1000) - 5);
    n.store.close();
    assert.ok(!onDisk(home).includes(trace));
    assert.equal(holdsNoneOf(onDisk(home), owner.secretForms), -1);
    const r = restoreNode(join(dir, 'restored'), 'file', backup.path, recoveryKey);
    assert.equal(r.owner.listMemories().length, 1);
    r.store.close();
  });

  it('rotates out its old-format backups like any other, and never offers them for a restore', () => {
    const t = makeNode();
    const { recoveryKey } = t.owner.setupRecovery({ relay: RELAY });
    const dir = temp();
    t.owner.setBackupDir(dir);
    const fp = t.owner.identity()!.fingerprint;
    const oldFile = (name: string, createdAt: string, fingerprint = fp): string => {
      const path = join(dir, name);
      writeFileSync(path, Buffer.concat([Buffer.from(JSON.stringify({ format: 'pai-backup', v: '0.1', fp: fingerprint, created_at: createdAt }) + '\n'), Buffer.alloc(100, 1)]));
      return path;
    };
    const stale = oldFile('pai-backup-old-1.paibak', iso(T0 - 40 * DAY));
    const recent = oldFile('pai-backup-old-2.paibak', iso(T0 - 5 * DAY));
    const foreign = oldFile('pai-backup-old-3.paibak', iso(T0 - 40 * DAY), 'YXGZDZ6X339XA272');
    t.owner.backupNow();
    assert.deepEqual([existsSync(stale), existsSync(recent), existsSync(foreign)], [false, true, true], 'forgotten content must leave every backup within 30 days, whatever its format');
    assert.equal(t.owner.backups().length, 1, 'old-format files are not counted as backups');
    assert.throws(() => restoreNode(join(temp(), 'home'), 'file', recent, recoveryKey), /older format/);
  });
});

describe('backups after a change a restore must not lose (spec 10.3)', () => {
  /** One home, opened twice: `a` makes the changes, `b` is "whatever process runs next". */
  function twoProcesses() {
    const dir = temp();
    const home = join(dir, 'home');
    const a = initNode(home, 'file', {}, { relay: RELAY });
    const backups = join(dir, 'backups');
    a.owner.setBackupDir(backups);
    a.owner.backupNow();
    const b = openNode(home, {});
    const count = (): number => readdirSync(backups).length;
    const newest = () => openBackup(join(backups, readdirSync(backups).sort().at(-1)!), a.recoveryKey).archive;
    /** Runs a change in one process and expects the other to write the backup that holds it. */
    const followedByBackup = (what: string, change: () => void, holds: (archive: ReturnType<typeof newest>) => boolean): void => {
      assert.equal(b.owner.backupIfDue(), false, `${what}: nothing is due before the change`);
      const before = count();
      change();
      assert.equal(count(), before, `${what}: the process that made the change wrote nothing itself here`);
      assert.equal(b.owner.backupPending(), true, `${what}: the mark is in the store, for any process to see`);
      // The other process runs its housekeeping, as every long-lived process does once a minute.
      b.owner.housekeeping();
      assert.equal(count(), before + 1, `${what}: a backup followed`);
      assert.ok(holds(newest()), `${what}: and it holds the change`);
      assert.equal(a.owner.backupPending(), false, what);
    };
    return { a, b, dir, backups, count, newest, followedByBackup, close: () => { a.store.close(); b.store.close(); } };
  }

  it('writes one after a memory is forgotten: by the owner, by an agent, through the queue, or by expiry', () => {
    const p = twoProcesses();
    const agent = p.a.owner.addAgent('Assistant', [{ category: 'preference.*', actions: ['read', 'propose', 'forget'] }]);
    const reader = p.a.owner.addAgent('Reader', [{ category: 'preference.*', actions: ['read'] }]);
    p.b.owner.housekeeping();
    const add = (content: string, extra: object = {}): string => (p.a.node.callTool(p.a.node.authenticate(agent.clientKey), 'memory_propose', { category: 'preference.food', content, ...extra }) as { id: string }).id;
    const forgotten = (id: string) => (archive: ReturnType<typeof p.newest>) => archive.memories.find((m) => m.id === id)?.status === 'forgotten';

    const one = add('The user likes tea.');
    assert.equal(p.a.owner.backupPending(), false, 'a new memory is not one of the changes that need a backup within minutes');
    p.followedByBackup('the owner forgets', () => { p.a.owner.forget(one); }, forgotten(one));
    const two = add('The user likes coffee.');
    p.followedByBackup('an agent forgets its own memory', () => { p.a.node.callTool(p.a.node.authenticate(agent.clientKey), 'memory_forget', { id: two }); }, forgotten(two));
    const three = add('The user likes juice.');
    p.a.node.callTool(p.a.node.authenticate(reader.clientKey), 'memory_forget', { id: three });
    assert.equal(p.a.owner.backupPending(), false, 'a request to forget is not a forget yet');
    const request = p.a.owner.queue().forgets[0].request.id;
    p.followedByBackup('the owner approves a forget request', () => { p.a.owner.approveForget(request); }, forgotten(three));
    const four = add('The user is at the dentist.', { valid_until: new Date(Date.now() + 1500).toISOString() });
    p.followedByBackup('a long-expired memory is swept', () => { p.a.owner.sweep({ expiredAfterDays: -1 }); }, forgotten(four));
    p.close();
  });

  it('writes one after a grant is created, changed or revoked', () => {
    const p = twoProcesses();
    const agent = p.a.owner.addAgent('Assistant', []);
    p.b.owner.housekeeping();
    let id = '';
    p.followedByBackup('a grant is created', () => { id = p.a.owner.addGrant(agent.principal.id, { category: 'preference.*', actions: ['read'] }).id; }, (archive) => archive.grants.some((g) => g.id === id));
    p.followedByBackup('a grant is changed', () => { p.a.store.putGrant({ ...p.a.store.getGrant(id)!, actions: ['read', 'propose'] }); }, (archive) => archive.grants.find((g) => g.id === id)!.actions.length === 2);
    p.followedByBackup('a grant is revoked', () => { p.a.owner.revokeGrant(id); }, (archive) => !archive.grants.some((g) => g.id === id));
    assert.equal(p.a.store.deleteGrant('grt_01JD8H0000000000000000000G'), false);
    assert.equal(p.a.owner.backupPending(), false, 'revoking a grant that does not exist changes nothing');
    p.close();
  });

  it('writes one after a principal is added, changed, removed or unpaired, and after a new certificate', () => {
    const p = twoProcesses();
    let id = '';
    p.followedByBackup('an agent is added', () => { id = p.a.owner.addAgent('Assistant', []).principal.id; }, (archive) => archive.principals.some((x) => x.id === id));
    p.followedByBackup('the owner turns on always-ask', () => { p.a.owner.setAlwaysAsk(id, true); }, (archive) => archive.principals.find((x) => x.id === id)!.always_ask === true);
    p.followedByBackup('an agent is removed', () => { p.a.owner.removeAgent(id); }, (archive) => !archive.principals.some((x) => x.id === id));
    // A device, put into the store as pairing does, and then unpaired through the link.
    const device = { id: 'dev_01JD8H0000000000000000000D', kind: 'device' as const, name: 'Glasses', created_at: iso(Date.now()), always_ask: false, has_key: false, device: { category: 'ai_glasses' as const, maker: 'Example', model: 'A', ...deviceKeys(), inbox: 'ibx_01JD8H0000000000000000000D' } };
    p.followedByBackup('a device is paired', () => { p.a.store.putPrincipal(device, null); }, (archive) => archive.principals.some((x) => x.id === device.id && x.sign_pk === device.device.sign_pk));
    // Unpaired: its record stays in the backup, marked, until it acknowledges or 30 days pass (spec 7.6, 10.3).
    p.followedByBackup('a device is given a grant', () => { p.a.owner.addGrant(device.id, { category: 'goal.*', actions: ['read'] }); }, (archive) => archive.grants.some((g) => g.principal === device.id));
    p.followedByBackup('a device is unpaired', () => { new Link(p.a.owner).unpair(device.id); }, (archive) => archive.principals.find((x) => x.id === device.id)?.unpaired_at !== undefined && !archive.grants.some((g) => g.principal === device.id));
    p.followedByBackup('an unpaired device is given up on', () => {
      const store = p.a.store;
      const waiting = store.getPrincipal(device.id)!;
      store.putPrincipal({ ...waiting, unpaired: { ...waiting.unpaired!, at: iso(Date.now() - 31 * 24 * 3600 * 1000) } });
      assert.equal(new Link(p.a.owner).expireUnpaired(), 1);
    }, (archive) => !archive.principals.some((x) => x.id === device.id));
    const before = p.a.owner.certificate()!.seq;
    p.followedByBackup('a new certificate is issued', () => { new Link(p.a.owner).rotateNodeKeys(p.a.recoveryKey); }, (archive) => Number(archive.node_cert.seq) > before);
    p.close();
  });

  it('keeps the mark while the folder cannot be reached, and writes the backup as soon as it can', () => {
    const p = twoProcesses();
    const agent = p.a.owner.addAgent('Assistant', []);
    // The folder is replaced by a file: nothing can be written into it.
    const blocked = join(p.dir, 'blocked');
    writeFileSync(blocked, 'not a folder');
    p.a.owner.setBackupDir(join(blocked, 'inside'));
    assert.throws(() => p.b.owner.housekeeping());
    assert.equal(p.b.owner.backupPending(), true, 'still due');
    p.a.owner.setBackupDir(p.backups);
    const before = p.count();
    p.b.owner.housekeeping();
    assert.equal(p.count(), before + 1);
    assert.ok(p.newest().principals.some((x) => x.id === agent.principal.id));
    assert.equal(p.b.owner.backupPending(), false);
    p.close();
  });

  it('counts a change made while a backup was being written as not backed up', () => {
    const t = makeNode();
    t.owner.setupRecovery({ relay: RELAY });
    t.owner.setBackupDir(temp());
    t.owner.backupNow();
    assert.equal(t.owner.backupPending(), false);
    // The snapshot records how many changes it holds. One more afterwards, and a backup is due again,
    // even if "saved" is written later than the change.
    const held = t.store.backupChanges();
    t.agent('Assistant', []);
    t.store.setBackupSaved(held);
    assert.equal(t.owner.backupPending(), true);
    assert.equal(t.owner.backupIfDue(), true);
    assert.equal(t.owner.backupIfDue(), false);
    // A backup written to another folder leaves the owner's folder as far behind as it was.
    t.agent('Second', []);
    t.owner.backupNow({ dir: temp() });
    assert.equal(t.owner.backupPending(), true);
  });

  it('is written by a running MCP server, and by the next command, after a change another process made', async () => {
    const dir = temp();
    const home = join(dir, 'home');
    const backups = join(dir, 'backups');
    const n = initNode(home, 'file', {}, { relay: RELAY });
    const agent = n.owner.addAgent('Assistant', [{ category: 'preference.*', actions: ['read', 'propose'] }]);
    n.owner.setBackupDir(backups);
    n.owner.backupNow();
    const env = { PATH: process.env.PATH ?? '', PAI_NODE_HOME: home, PAI_CLIENT_KEY: agent.clientKey, PAI_HOUSEKEEPING_MS: '150', PAI_RELAY_DEV_MAP: `${RELAY}=http://127.0.0.1:9` };
    const server = mcpServer(env);
    assert.equal((await server.call('memory_categories', {})).isError, undefined);
    const before = readdirSync(backups).length;
    // This process makes the change. The server process, which keeps running, writes the backup.
    const memory = n.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    n.owner.forget(memory.id);
    await until(() => readdirSync(backups).length === before + 1, 'the running server wrote the backup');
    assert.equal(openBackup(join(backups, readdirSync(backups).sort().at(-1)!), n.recoveryKey).archive.memories.find((m) => m.id === memory.id)?.status, 'forgotten');
    server.child.kill();
    // No process is running now. The next command of any kind writes what is due before it ends.
    const revoked = n.owner.listGrants(agent.principal.id)[0];
    n.owner.revokeGrant(revoked.id);
    const count = readdirSync(backups).length;
    execFileSync(process.execPath, [CLI, 'agent', 'list'], { env, encoding: 'utf8' });
    assert.equal(readdirSync(backups).length, count + 1);
    assert.equal(openBackup(join(backups, readdirSync(backups).sort().at(-1)!), n.recoveryKey).archive.grants.length, 0);
    n.store.close();
  });
});

function deviceKeys(): { sign_pk: string; enc_pk: string } {
  const d = ownerKeys('0000-0000-0000-0000-0000-0000-0000-0000');
  // Any valid public keys do: the node never holds a device's private keys.
  return { sign_pk: d.identity_pk, enc_pk: d.identity_pk };
}

async function until(condition: () => boolean, what: string, ms = 8000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

/** A real `pai-node serve` process, spoken to as an MCP client of the 2025 era does. */
function mcpServer(env: Record<string, string>) {
  const child = spawn(process.execPath, [CLI, 'serve'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  children.push(child);
  let buffer = '';
  let stderr = '';
  const waiting = new Map<number, (message: any) => void>();
  child.stderr.on('data', (chunk) => { stderr += String(chunk); });
  child.stdout.on('data', (chunk) => {
    buffer += String(chunk);
    for (let newline = buffer.indexOf('\n'); newline >= 0; newline = buffer.indexOf('\n')) {
      const message = JSON.parse(buffer.slice(0, newline));
      buffer = buffer.slice(newline + 1);
      waiting.get(message.id)?.(message);
    }
  });
  let next = 1;
  const request = (method: string, params: object): Promise<any> => new Promise((resolve, reject) => {
    const id = next++;
    const timer = setTimeout(() => reject(new Error(`no answer to ${method}`)), 10_000);
    waiting.set(id, (message) => { clearTimeout(timer); resolve(message); });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  const ready = request('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '0' } })
    .then(() => { child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n'); });
  return {
    child,
    stderr: () => stderr,
    call: async (name: string, args: object): Promise<any> => {
      await ready;
      return (await request('tools/call', { name, arguments: args })).result;
    },
  };
}

describe('a node that has been replaced (spec 2.2, 10.3 "Only one node writes")', () => {
  /** An old node with a backup folder, and a new node restored from it that writes into the same folder. */
  function replaced() {
    const dir = temp();
    const backups = join(dir, 'backups');
    const home = join(dir, 'home');
    const old = initNode(home, 'file', {}, { relay: RELAY });
    const agent = old.owner.addAgent('Assistant', [{ category: 'preference.*', actions: ['read', 'propose', 'forget'] }]);
    const memory = old.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    old.owner.setBackupDir(backups);
    old.owner.backupNow();
    const call = (n: OpenNode, tool: string, args: object = {}) => n.node.callTool(n.node.authenticate(agent.clientKey), tool, args);
    const moveAway = (): OpenNode => {
      const fresh = restoreNode(join(dir, `new-${readdirSync(dir).length}`), 'file', backups, old.recoveryKey, { backupDir: backups });
      return fresh;
    };
    return { dir, backups, home, old, agent, memory, call, moveAway };
  }

  it('stops when it finds a backup under a newer certificate: no agents, no devices, no backups, and it says so', async () => {
    const r = replaced();
    const { old } = r;
    assert.equal(old.owner.checkReplaced(), undefined, 'its own backups do not stop it');
    assert.ok('grants' in (r.call(old, 'memory_categories') as object));
    const fresh = r.moveAway();
    const newSeq = fresh.owner.certificate()!.seq;
    assert.equal(old.node.stopped(), false, 'not noticed yet');

    // The check runs before each backup, and with the housekeeping every minute.
    const files = readdirSync(r.backups).length;
    old.owner.addGrant(r.agent.principal.id, { category: 'schedule.*', actions: ['read'] });
    old.owner.housekeeping();
    const state = old.owner.replaced()!;
    assert.deepEqual([state.seq, state.own_seq, existsSync(state.file)], [newSeq, old.owner.certificate()!.seq, true]);
    assert.equal(readdirSync(r.backups).length, files, 'the due backup was not written');
    assert.equal(old.owner.backupIfDue(), false);
    assert.throws(() => old.owner.backupNow(), (e) => e instanceof OwnerError && e.message === MOVED_NOTICE);
    assert.throws(() => old.owner.backupNow({ dir: temp() }), /moved to another machine/, 'nor anywhere else');
    assert.equal(readdirSync(r.backups).length, files);
    assert.ok(old.owner.auditLog({ limit: 10 }).some((e) => e.action === 'node.replaced' && e.outcome === 'stopped'));

    // Agents: every tool fails, with a message that tells the user where their PAI is. Nothing is read or written.
    for (const [tool, args] of [['memory_categories', {}], ['memory_profile', {}], ['memory_search', { query: 'tea' }], ['memory_get', { id: r.memory.id }], ['memory_propose', { category: 'preference.food', content: 'The user likes coffee.' }], ['memory_forget', { id: r.memory.id }]] as const) {
      assert.throws(() => r.call(old, tool, args), (e) => e instanceof ToolError && e.body.code === 'internal' && /moved to another machine/.test(e.body.message), tool);
    }
    assert.equal(old.owner.listMemories().length, 1, 'the forget and the proposal did nothing');

    // Devices: the link worker does nothing. It does not even reach for the relay.
    let requests = 0;
    const worker = new LinkWorker(new Link(old.owner), old.node, { fetch: (() => { requests++; return Promise.reject(new Error('no network in this test')); }) as typeof fetch });
    const report = await worker.tick();
    assert.deepEqual([report.active, report.problem, requests], [false, 'moved', 0]);
    await worker.stop();

    // Every other process that has this node open stops with it, at once: the fact is in the store.
    const second = openNode(r.home, {});
    assert.equal(second.node.stopped(), true);
    assert.throws(() => r.call(second, 'memory_categories'), /moved to another machine/);
    second.store.close();
    // And it stays stopped: across a restart, and even if the newer backup disappears from the folder.
    old.store.close();
    for (const f of readdirSync(r.backups)) if (readBackupHeader(readFileSync(join(r.backups, f))).header.seq === newSeq) unlinkSync(join(r.backups, f));
    const reopened = openNode(r.home, {});
    assert.deepEqual(reopened.owner.replaced(), state);
    assert.throws(() => reopened.owner.backupNow(), /moved to another machine/);
    // The owner can still read what is there, for example to export it.
    assert.equal(reopened.owner.exportData().memories.length, 1);
    reopened.store.close();

    // The node that replaced it is not affected by the old node's backups, and carries on.
    assert.equal(fresh.owner.checkReplaced(), undefined);
    fresh.owner.backupNow();
    fresh.store.close();
  });

  it('notices at start-up, and an MCP server that is already running stops serving within its next check', async () => {
    const r = replaced();
    const env = { PATH: process.env.PATH ?? '', PAI_NODE_HOME: r.home, PAI_CLIENT_KEY: r.agent.clientKey, PAI_HOUSEKEEPING_MS: '150', PAI_RELAY_DEV_MAP: `${RELAY}=http://127.0.0.1:9` };
    const server = mcpServer(env);
    assert.equal((await server.call('memory_search', { query: 'tea' })).structuredContent.items.length, 1);
    r.moveAway().store.close();
    // The running server finds the newer backup with its next housekeeping pass, and from then on refuses.
    let last: any;
    for (const deadline = Date.now() + 8000; last?.isError !== true; ) {
      assert.ok(Date.now() < deadline, 'the running server stopped serving');
      await new Promise((resolve) => setTimeout(resolve, 50));
      last = await server.call('memory_search', { query: 'tea' });
    }
    assert.equal(last.structuredContent.error.code, 'internal');
    assert.match(last.content[0].text, /^internal: The user's PAI has moved to another machine/);
    server.child.kill();
    // A server started afterwards refuses from its first call, and tells the owner on its error output.
    const late = mcpServer(env);
    const answer = await late.call('memory_categories', {});
    assert.equal(answer.isError, true);
    assert.match(answer.content[0].text, /moved to another machine/);
    await until(() => /Your PAI has moved to another machine/.test(late.stderr()), 'the owner is told');
    late.child.kill();
    // So does a node opened at start-up by any other entry point.
    r.old.store.close();
    const reopened = openNode(r.home, {});
    assert.ok(reopened.owner.replaced());
    reopened.store.close();
    // The command line says it with every command.
    const status = spawnSyncText([CLI, 'status'], env);
    assert.match(status.stderr, /Your PAI has moved to another machine/);
    assert.match(status.stdout, /STOPPED/);
  });

  it('is not stopped by a header the identity did not sign, by another identity\'s backups, or by its own', () => {
    const r = replaced();
    const { old } = r;
    const owner = ownerKeys(old.recoveryKey);
    const seq = old.owner.certificate()!.seq;
    const archive = openBackup(join(r.backups, readdirSync(r.backups)[0]), old.recoveryKey).archive;
    const plant = (header: object, at: string): void => {
      writeFileSync(join(r.backups, backupFileName(at)), encodeBackup({ ...(header as any), created_at: at }, { ...archive, created_at: at }, owner.backupKey(seq)));
    };
    // A higher seq with the signature of the node's own, lower, seq: anyone who can read the folder can make this.
    plant({ ...owner.header(seq, ''), seq: seq + 50 }, iso(Date.now() + 1000));
    // A higher seq with a signature by another identity's key, under this fingerprint.
    const stranger = ownerKeys('0000-0000-0000-0000-0000-0000-0000-0001');
    plant({ ...owner.header(seq, ''), seq: seq + 60, seq_sig: stranger.seqSig(seq + 60) }, iso(Date.now() + 2000));
    // Another identity's own, valid backups in the same folder.
    const other = makeNode();
    other.advance(400 * DAY);
    other.owner.setupRecovery({ relay: RELAY });
    other.owner.backupNow({ dir: r.backups });
    assert.equal(old.owner.checkReplaced(), undefined);
    old.owner.housekeeping();
    assert.equal(old.node.stopped(), false);
    assert.ok('grants' in (r.call(old, 'memory_categories') as object));
    assert.equal(old.owner.backups().length, 1, 'only its own, signed backups count');
    old.owner.backupNow();
    assert.equal(readdirSync(r.backups).length, 5, 'and the planted files are neither used nor deleted');
    // Only a header whose seq the identity signed stops it.
    plant(owner.header(seq + 70, ''), iso(Date.now() + 3000));
    assert.equal(old.owner.checkReplaced()!.seq, seq + 70);
    old.store.close();
  });
});

function spawnSyncText(args: string[], env: Record<string, string>): { stdout: string; stderr: string } {
  const done = spawnSync(process.execPath, args, { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return { stdout: done.stdout, stderr: done.stderr };
}
