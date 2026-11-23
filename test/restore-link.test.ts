// Moving the home node (spec 7.3; 12.2 "Portability": a restore with the recovery key keeps devices paired).
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { BackupError, restoreArchive } from '../src/backup.ts';
import type { DeviceState } from '../src/device/device.ts';
import { openRecoveryKey, parseRecoveryKey } from '../src/identity.ts';
import { Link } from '../src/link/link.ts';
import { certificateOf, restoreLink } from '../src/link/restore.ts';
import { LinkWorker } from '../src/link/worker.ts';
import { planRestore, prepareRestore } from '../src/restore.ts';
import { buildNodeCert, verifyNodeCert } from '../src/wire/pairing.ts';
import { everythingStored, holdsNoneOf, openBackup, ownerKeys, writeBackup } from './backup-helpers.ts';
import { makeNode, rw, type TestNode } from './helpers.ts';
import { eventsOf, linkBench } from './link-helpers.ts';

const temp = (): string => mkdtempSync(join(tmpdir(), 'pai-node-move-'));

/**
 * Restores into a node that shares the bench's clock (so that it can talk to the bench's relay):
 * the plan from the folder, the archive into the store, and the link's take-over.
 */
function restoreInto(fresh: TestNode, dir: string, recoveryKey: string, choices: Parameters<typeof planRestore>[2] = {}) {
  return prepareRestore(dir, recoveryKey, choices, (prepared, keys) => {
    const summary = restoreArchive(fresh.store, prepared.archive);
    const link = restoreLink(fresh.owner, keys, prepared.archive, { previousSeq: prepared.previousSeq, unpair: prepared.unpair });
    return { plan: prepared.plan, summary, link };
  });
}

describe('link: moving the home node', () => {
  it('a restored node takes over with a new certificate, and devices follow it without pairing again', async () => {
    const b = await linkBench();
    const fresh = makeNode();
    let worker2: LinkWorker | undefined;
    try {
      const agent = b.t.agent('Assistant', [rw('*')]);
      const kept = b.t.call(agent, 'memory_propose', { category: 'interest.music', content: 'Likes jazz.' });
      const gone = b.t.call(agent, 'memory_propose', { category: 'interest.films', content: 'Likes old films.' });
      const d = await b.pair([{ category: 'interest.*', actions: ['read', 'propose'] }]);
      assert.equal(d.device.memories().length, 2);

      // The backup is taken; afterwards one memory is forgotten and one added on the old node. Neither reaches the device.
      const dir = temp();
      const { archive } = openBackup(b.t.owner.backupNow({ dir }).path, b.recoveryKey);
      assert.ok(verifyNodeCert(archive.node_cert));
      assert.equal(archive.principals.filter((p) => p.kind === 'device').length, 1);
      assert.equal(archive.streams.length, 1);
      assert.ok(!JSON.stringify(archive).includes('sign_sk'), 'no private key of the node or of a device is in a backup');
      const oldCert = b.link.config()!.cert;

      // The old machine is gone. A new node is set up from the backup and the recovery key.
      await b.worker.stop();
      fresh.advance(b.t.now() - fresh.now());
      const { plan, summary, link: took } = restoreInto(fresh, dir, b.recoveryKey);
      assert.equal(summary.devices, 1);
      assert.deepEqual([took.reconnected, took.unpaired], [1, 0]);
      // Before anything was sent, the plan listed the device with when it was paired and last heard from (spec 10.3).
      assert.deepEqual(plan.devices.reconnect.map((x) => [x.id, x.name, x.paired_at]), [[d.principal.id, d.principal.name, d.principal.created_at]]);
      assert.ok(plan.devices.reconnect[0].last_heard_at !== null);
      const link2 = new Link(fresh.owner);
      const config = link2.config()!;
      assert.equal(config.cert.seq, oldCert.seq + 1, 'in the same second as the old certificate: one above it');
      // The restored node keeps nothing derived from the recovery key but the backup key of its new certificate.
      assert.equal(holdsNoneOf(everythingStored(fresh.store), ownerKeys(b.recoveryKey).secretForms), -1);
      assert.equal(config.relay, oldCert.relay);
      assert.notEqual(config.inbox, oldCert.inbox);
      assert.notEqual(config.cert.node_sign_pk, oldCert.node_sign_pk);
      assert.notEqual(config.cert.node_enc_pk, oldCert.node_enc_pk);
      assert.equal(config.cert.identity_pk, oldCert.identity_pk);
      fresh.owner.forget(gone.id);

      worker2 = new LinkWorker(link2, fresh.node, { devMap: b.devMap, pollEveryMs: 0 });
      assert.equal((await worker2.tick()).problem, undefined);

      // Something the device sent to the old node just before the move never arrived there.
      const ref = await d.device.propose([{ category: 'interest.books', content: 'Likes detective stories.' }]);

      const events = await d.sync();
      assert.deepEqual(eventsOf(events, 'node_moved').map((e) => e.cert_seq), [config.cert.seq]);
      assert.equal(d.device.status, 'paired');
      assert.equal(d.device.deviceId, d.principal.id, 'the same device, not a new pairing');
      // The snapshot replaces the cache: what was forgotten on the new node is gone from the device.
      assert.deepEqual(d.device.memories().map((m) => m.id), [kept.id]);
      assert.deepEqual(eventsOf(events, 'purge').map((e) => [e.ids, e.reason]), [[[gone.id], 'snapshot']]);
      const st = (await d.storage.load()) as DeviceState;
      assert.equal(st.paired!.cert.seq, config.cert.seq);

      // The unanswered proposal went to the new node's inbox, and is answered by it.
      assert.equal((await worker2.tick()).problem, undefined);
      const result = eventsOf(await d.sync(), 'result');
      assert.equal(result[0].ref, ref);
      assert.equal(result[0].results[0].status, 'accepted');
      assert.ok(fresh.owner.listMemories().some((m) => m.content === 'Likes detective stories.' && m.source.id === d.principal.id));

      // From here on everything works as before the move.
      fresh.owner.forget(kept.id);
      assert.equal((await worker2.tick()).problem, undefined);
      await d.sync();
      assert.ok(!d.device.memories().some((m) => m.id === kept.id));
      assert.equal((await worker2.tick()).problem, undefined);
      assert.deepEqual(link2.deletionProgress([kept.id]), { told: 1, confirmed: 1 });

      // The old node, if it ever came back, could no longer speak to the device: an older certificate is refused,
      // and so is anything signed with the old node key.
      const older = b.link.sync();
      assert.equal(older, 0);
      b.t.call(agent, 'memory_propose', { category: 'interest.games', content: 'Likes chess.' });
      const old = new LinkWorker(b.link, b.t.node, { devMap: b.devMap, pollEveryMs: 0 });
      await old.tick();
      await old.stop();
      assert.deepEqual(await d.sync(), []);
      assert.ok(!d.device.memories().some((m) => m.content === 'Likes chess.'));
    } finally {
      await worker2?.stop();
      fresh.store.close();
      await b.close();
    }
  });

  it('a backup whose certificate the identity did not sign is not restored, whatever key it was written under', () => {
    const a = makeNode();
    const other = makeNode();
    const target = makeNode();
    try {
      const { recoveryKey } = a.owner.setupRecovery({ relay: 'https://relay.example' });
      const stranger = other.owner.setupRecovery({ relay: 'https://relay.example' });
      a.owner.addMemory({ category: 'profile.name', content: 'Goes by Sam.' });
      const dir = temp();
      const { archive } = openBackup(a.owner.backupNow({ dir }).path, recoveryKey);
      const mine = a.owner.identity()!;
      assert.ok(certificateOf(archive, mine.identity_pk));

      // A certificate signed by someone else's identity is not taken over.
      const foreign = other.owner.certificate()!;
      assert.equal(certificateOf({ ...archive, node_cert: foreign as never }, mine.identity_pk), undefined);
      // Nor one edited to name this identity: it fails its signature.
      const edited = { ...foreign, identity_pk: mine.identity_pk, user_id: mine.user_id };
      assert.equal(certificateOf({ ...archive, node_cert: edited as never }, mine.identity_pk), undefined);
      const keys = openRecoveryKey(parseRecoveryKey(recoveryKey));
      assert.throws(() => restoreLink(target.owner, keys, { ...archive, node_cert: edited as never }, { previousSeq: 1 }), BackupError);
      keys.erase();
      assert.equal(new Link(target.owner).config(), undefined);

      // Such a backup in the folder, under a seq the identity really signed, counts as one that cannot be read.
      const seq = Number(archive.node_cert.seq);
      const { type: _type, v: _v, sig: _sig, ...fields } = foreign;
      const forged = { ...archive, node_cert: buildNodeCert({ ...fields, seq }, ownerKeys(stranger.recoveryKey).identitySk()) };
      const bad = temp();
      writeBackup(bad, recoveryKey, forged as never);
      assert.throws(() => planRestore(bad, recoveryKey), /not signed by your identity|does not belong to its contents/);
    } finally {
      a.store.close();
      other.store.close();
      target.store.close();
    }
  });

  it('a device the owner removes at the restore, and one that was being unpaired, get the certificate and unpaired, and no snapshot', async () => {
    const b = await linkBench();
    const fresh = makeNode();
    let worker2: LinkWorker | undefined;
    try {
      const agent = b.t.agent('Assistant', [rw('*')]);
      b.t.call(agent, 'memory_propose', { category: 'interest.music', content: 'Likes jazz.' });
      const keep = await b.pair([{ category: 'interest.*', actions: ['read', 'propose'] }]);
      const drop = await b.pair([{ category: 'interest.*', actions: ['read'] }]);
      const leaving = await b.pair([{ category: 'interest.*', actions: ['read'] }]);
      // The kept device proposed something, and the old node answered it: the answer is in the backup.
      const ref = await keep.device.propose([{ category: 'interest.books', content: 'Likes detective stories.' }]);
      await b.tick();
      assert.equal(eventsOf(await keep.sync(), 'result')[0].ref, ref);
      await b.tick();
      const dir = temp();
      const written = openBackup(b.t.owner.backupNow({ dir }).path, b.recoveryKey).archive;
      const stream = written.streams.find((s) => s.principal === keep.principal.id)!;
      assert.deepEqual(stream.answered!.map((x) => [x.ref, x.results.length]), [[ref, 1]], 'the results of the past 30 days, by the id of the message they answer');
      // Another implementation's backup may say a device was sent `unpaired` and has not acknowledged it yet.
      const marked = { ...written, principals: written.principals.map((p) => (p.id === leaving.principal.id ? { ...p, unpaired_at: written.created_at } : p)) };
      const folder = temp();
      writeBackup(folder, b.recoveryKey, marked);

      await b.worker.stop();
      fresh.advance(b.t.now() - fresh.now());
      assert.throws(() => planRestore(folder, b.recoveryKey, { removeDevices: ['dev_01JD8H0000000000000000000D'] }), /no device or maker cloud with this id/);
      const { plan, link: took } = restoreInto(fresh, folder, b.recoveryKey, { removeDevices: [drop.principal.id] });
      assert.deepEqual(plan.devices.reconnect.map((x) => x.id), [keep.principal.id]);
      assert.deepEqual(plan.devices.unpair.map((x) => [x.id, x.reason]).sort(), [[drop.principal.id, 'removed_by_owner'], [leaving.principal.id, 'unpaired_before']].sort());
      assert.deepEqual([took.reconnected, took.unpaired, took.answered], [1, 2, 1]);
      assert.deepEqual(fresh.owner.listDevices().map((p) => p.id), [keep.principal.id]);
      assert.equal(fresh.store.listGrants(drop.principal.id).length, 0, 'unpairing deletes the grants at once');
      assert.equal(fresh.store.linkAnswered(0).filter((x) => x.device === keep.principal.id && x.ref === ref).length, 1, 'the old node\'s answer is kept for a device that asks again');

      const link2 = new Link(fresh.owner);
      worker2 = new LinkWorker(link2, fresh.node, { devMap: b.devMap, pollEveryMs: 0 });
      assert.equal((await worker2.tick()).problem, undefined);
      const kept = await keep.sync();
      assert.deepEqual(eventsOf(kept, 'node_moved').map((e) => e.cert_seq), [link2.config()!.cert.seq]);
      assert.equal(keep.device.status, 'paired');
      assert.equal(keep.device.memories().length, 2);
      for (const gone of [drop, leaving]) {
        const events = await gone.sync();
        assert.equal(eventsOf(events, 'unpaired').length, 1, 'told to unpair by the new node');
        assert.deepEqual(eventsOf(events, 'purge').map((e) => [e.ids, e.reason]), [['all', 'unpaired']]);
        assert.equal(gone.device.memories().length, 0);
        assert.notEqual(gone.device.status, 'paired');
      }
      // The restored node waits for their acknowledgements as after any unpairing (spec 7.6), and reads them:
      // they are sealed to its new keys, because each device took the new certificate first.
      assert.deepEqual(link2.removedDevices().map((r) => r.state), ['waiting', 'waiting']);
      for (const gone of [drop, leaving]) await gone.sync();
      assert.equal((await worker2.tick()).problem, undefined);
      assert.deepEqual(link2.removedDevices().map((r) => [r.id, r.state]).sort(), [[drop.principal.id, 'confirmed'], [leaving.principal.id, 'confirmed']].sort());
      assert.equal(fresh.owner.listUnpairedDevices().length, 0, 'their keys are deleted');

    } finally {
      await worker2?.stop();
      fresh.store.close();
      await b.close();
    }
  });
});
