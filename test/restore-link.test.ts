// Moving the home node (spec 7.3; 12.2 "Portability": a restore with the recovery key keeps devices paired).
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildArchive, checkArchive, restoreArchive } from '../src/backup.ts';
import type { DeviceState } from '../src/device/device.ts';
import type { IdentitySecrets } from '../src/identity.ts';
import { Link } from '../src/link/link.ts';
import { restoreLink } from '../src/link/restore.ts';
import { LinkWorker } from '../src/link/worker.ts';
import { timestamp } from '../src/model.ts';
import { verifyNodeCert } from '../src/wire/pairing.ts';
import { makeNode, rw } from './helpers.ts';
import { eventsOf, linkBench } from './link-helpers.ts';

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
      const identity = b.t.owner.identity()!;
      const archive = b.t.store.tx(() => buildArchive(b.t.store, identity, timestamp(b.t.now())));
      checkArchive(archive);
      assert.ok(verifyNodeCert(archive.node_cert));
      assert.equal(archive.principals.filter((p) => p.kind === 'device').length, 1);
      assert.equal(archive.streams.length, 1);
      assert.ok(!JSON.stringify(archive).includes('sign_sk'), 'no private key of the node or of a device is in a backup');
      const oldCert = b.link.config()!.cert;

      // The old machine is gone. A new node is set up from the backup and the recovery key.
      await b.worker.stop();
      fresh.advance(b.t.now() - fresh.now());
      fresh.owner.adoptIdentity(b.t.store.getSecret<IdentitySecrets>('identity')!);
      const summary = restoreArchive(fresh.store, archive);
      assert.equal(summary.devices, 1);
      assert.equal(restoreLink(fresh.owner, archive), 1);
      const link2 = new Link(fresh.owner);
      const config = link2.config()!;
      assert.equal(config.cert.seq, oldCert.seq + 1);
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

  it('a backup with no certificate, or one for another identity, restores the memories and leaves the link off', () => {
    const a = makeNode();
    const other = makeNode();
    const target = makeNode();
    try {
      a.owner.setupRecovery();
      other.owner.setupRecovery();
      a.owner.addMemory({ category: 'profile.name', content: 'Goes by Sam.' });
      const archive = a.store.tx(() => buildArchive(a.store, a.owner.identity()!, timestamp(a.now())));
      assert.equal(archive.node_cert, null);
      target.owner.adoptIdentity(a.store.getSecret<IdentitySecrets>('identity')!);
      restoreArchive(target.store, archive);
      assert.equal(restoreLink(target.owner, archive), undefined);
      assert.equal(new Link(target.owner).config(), undefined);

      // A certificate signed by someone else's identity is not taken over.
      const foreign = new Link(other.owner).enable('https://relay.example').cert;
      assert.equal(restoreLink(target.owner, { ...archive, node_cert: foreign as unknown as Record<string, unknown> }), undefined);
      assert.equal(restoreLink(target.owner, { ...archive, node_cert: { ...foreign, identity_pk: a.owner.identity()!.identity_pk } }), undefined, 'a certificate edited to name this identity fails its signature');
      assert.equal(new Link(target.owner).config(), undefined);
    } finally {
      a.store.close();
      other.store.close();
      target.store.close();
    }
  });
});
