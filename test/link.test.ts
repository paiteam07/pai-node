// Pairing and the encrypted inbox, end to end: a node, a real relay and SDK devices (spec 7.4, 8, 2.4; 12.2 "Pairing", "Inbox", "Forgetting").
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { LinkError } from '../src/link/link.ts';
import { LinkWorker } from '../src/link/worker.ts';
import { rw } from './helpers.ts';
import { CLOUD, eventsOf, GLASSES, linkBench, type LinkBench, RELAY_URL } from './link-helpers.ts';

describe('link: pairing (spec 7.4)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  it('needs a recovery key and an https relay before anything else', async () => {
    const fresh = await linkBench({ enable: false });
    try {
      assert.throws(() => fresh.link.createInvite('qr'), LinkError);
      assert.throws(() => fresh.link.enable('http://relay.pai.test'), LinkError);
      const config = fresh.link.enable(`${RELAY_URL}/`);
      assert.equal(config.relay, RELAY_URL);
      assert.equal(config.cert.seq, 1);
      assert.deepEqual(fresh.link.enable(RELAY_URL), config, 'the same relay again changes nothing');
    } finally {
      await fresh.close();
    }
  });

  it('pairs a device by QR code: request, approval, confirmation, first snapshot', async () => {
    const agent = b.t.agent('Assistant', [rw('*')]);
    b.t.call(agent, 'memory_propose', { category: 'schedule.today', key: 'focus', content: 'Deep work until 3 pm.', value: { mode: 'focus', until: '2026-12-01T15:00:00+08:00' } });
    b.t.call(agent, 'memory_propose', { category: 'preference.food', content: 'Prefers oat milk.' });

    const d = await b.newDevice();
    assert.equal(d.device.status, 'unpaired');
    const invite = b.link.createInvite('qr');
    assert.equal(invite.state, 'new');
    await b.tick();
    assert.equal(b.link.getInvite(invite.id)!.state, 'open');
    await d.device.pair({ invitation: b.link.presentation(invite).qr!, request: [{ category: 'schedule.*', actions: ['read', 'propose'] }] });
    assert.equal(d.device.status, 'waiting');
    assert.deepEqual(await d.sync(), [], 'nothing arrives before the owner answers');

    await b.tick();
    const waiting = b.link.getInvite(invite.id)!;
    assert.equal(waiting.state, 'requested');
    assert.deepEqual(waiting.request!.requested, [{ category: 'schedule.*', actions: ['read', 'propose'] }]);
    assert.equal(waiting.request!.maker, 'Example Maker');
    assert.equal(b.t.owner.listDevices().length, 0, 'no principal exists before the owner approves');

    const principal = b.link.approve(invite.id, { grants: [{ category: 'schedule.*', actions: ['read', 'propose'] }] });
    assert.match(principal.id, /^dev_/);
    assert.equal(principal.kind, 'device');
    assert.equal(b.link.getInvite(invite.id), undefined, 'an invitation is used once');
    await b.tick();

    const events = await d.sync();
    assert.equal(d.device.status, 'paired');
    assert.equal(d.device.deviceId, principal.id);
    assert.deepEqual(eventsOf(events, 'paired').map((e) => e.device_id), [principal.id]);
    // The first snapshot holds exactly what the grant covers: the schedule memory, not the food preference.
    assert.deepEqual(d.device.memories().map((m) => m.category), ['schedule.today']);
    assert.equal(d.device.memories()[0].source.name, 'Assistant');
    assert.equal((d.device.memories()[0] as unknown as Record<string, unknown>).version, undefined, 'devices receive the agent view');

    const status = b.link.devices();
    assert.equal(status.length, 1);
    assert.equal(status[0].generic_name, 'AI glasses');
    assert.equal(status[0].grants.length, 1);
    assert.equal(b.t.owner.listAgents().length, 1, 'a device is not listed as an agent');
    // The pairing inbox is gone, so the invitation cannot be answered again.
    assert.equal(b.relay.stats().drops, 0);
  });

  it('pairs with a 12-character code through the relay, and a maker cloud is its own kind of principal', async () => {
    const d = await b.newDevice(CLOUD);
    const invite = b.link.createInvite('code');
    await b.tick();
    const { code } = b.link.presentation(invite);
    assert.match(code!, /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    assert.equal(b.relay.stats().drops, 1);
    await assert.rejects(d.device.pair({ code: code!, request: [] }), /relay/);
    await assert.rejects(d.device.pair({ code: 'AAAA-AAAA-AAAA', relay: RELAY_URL, request: [] }), /No invitation/);
    // Typed the way people type: lower case, no hyphens.
    await d.device.pair({ code: code!.toLowerCase().replace(/-/g, ''), relay: RELAY_URL, request: [{ category: 'preference.*', actions: ['read'] }] });
    assert.equal(b.relay.stats().drops, 0, 'a drop is handed out once');
    await b.tick();
    const principal = b.link.approve(invite.id, { name: 'Desk One at home', grants: [{ category: 'preference.*', actions: ['read'] }] });
    assert.match(principal.id, /^cld_/);
    assert.equal(principal.name, 'Desk One at home');
    await b.tick();
    await d.sync();
    assert.equal(d.device.status, 'paired');
    assert.deepEqual(d.device.memories().map((m) => m.content), ['Prefers oat milk.']);
    assert.equal(b.link.devices().find((s) => s.principal.id === principal.id)!.generic_name, 'Desk device cloud');
  });

  it('accepts one request per invitation: a second device with the same QR code gets nowhere', async () => {
    const first = await b.newDevice();
    const second = await b.newDevice();
    const invite = b.link.createInvite('qr');
    await b.tick();
    const qr = b.link.presentation(invite).qr!;
    await first.device.pair({ invitation: qr, request: [{ category: 'goal.*', actions: ['read'] }] });
    await second.device.pair({ invitation: qr, request: [{ category: '*', actions: ['read', 'propose', 'forget'] }] });
    await b.tick();
    assert.deepEqual(b.link.getInvite(invite.id)!.request!.requested, [{ category: 'goal.*', actions: ['read'] }], 'the first valid request wins');
    // Once the request is in, the pairing inbox is gone.
    const third = await b.newDevice();
    await assert.rejects(third.device.pair({ invitation: qr, request: [] }));
    b.link.decline(invite.id);
    await b.tick();
    assert.deepEqual(eventsOf(await first.sync(), 'declined').map((e) => e.reason), ['owner']);
    assert.equal(first.device.status, 'unpaired');
    assert.deepEqual(await second.sync(), []);
    assert.equal(second.device.status, 'waiting');
  });

  it('refuses a request that arrives after the invitation ran out, and forgets the invitation', async () => {
    const d = await b.newDevice();
    const invite = b.link.createInvite('qr');
    await b.tick();
    const qr = b.link.presentation(invite).qr!;
    b.t.advance(9 * 60_000);
    await d.device.pair({ invitation: qr, request: [{ category: 'goal.*', actions: ['read'] }] });
    b.t.advance(3 * 60_000);
    await b.tick();
    assert.equal(b.link.getInvite(invite.id), undefined);
    assert.equal(b.t.owner.listDevices().some((p) => p.name === 'never'), false);
    const late = await b.newDevice();
    await assert.rejects(late.device.pair({ invitation: qr, request: [] }), /expired/);
  });

  it('gives a device no more than it asked for at pairing, and lets the owner give less', async () => {
    const d = await b.newDevice();
    const invite = b.link.createInvite('qr');
    await b.tick();
    await d.device.pair({ invitation: b.link.presentation(invite).qr!, request: [{ category: 'schedule.*', actions: ['read', 'propose'] }, { category: 'preference.*', actions: ['read'] }] });
    await b.tick();
    assert.throws(() => b.link.approve(invite.id, { grants: [{ category: '*', actions: ['read'] }] }), LinkError);
    assert.throws(() => b.link.approve(invite.id, { grants: [{ category: 'preference.*', actions: ['read', 'forget'] }] }), LinkError);
    assert.throws(() => b.link.approve(invite.id, { grants: [{ category: 'health.sleep', actions: ['read'] }] }), LinkError);
    assert.equal(b.link.getInvite(invite.id)!.state, 'requested', 'a refused approval leaves the request waiting');
    const principal = b.link.approve(invite.id, { grants: [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'low' }] });
    await b.tick();
    const events = await d.sync();
    assert.deepEqual(eventsOf(events, 'paired')[0].grants, [{ category: 'schedule.today', actions: ['read'], max_sensitivity: 'low', auto_accept_up_to: 'medium' }]);
    assert.equal(b.t.store.listGrants(principal.id).length, 1);
  });

  it('declines a request the owner left unanswered for a day', async () => {
    const d = await b.newDevice();
    const invite = b.link.createInvite('qr');
    await b.tick();
    await d.device.pair({ invitation: b.link.presentation(invite).qr!, request: [] });
    await b.tick();
    b.t.advance(24 * 3_600_000 + 60_000);
    await b.tick();
    assert.equal(b.link.getInvite(invite.id), undefined);
    const events = await d.sync();
    assert.equal(eventsOf(events, 'declined').length, 1);
    assert.equal(d.device.status, 'unpaired');
  });

  it('keeps at most four invitations open, cancelling the oldest', () => {
    const ids = Array.from({ length: 6 }, () => b.link.createInvite('qr').id);
    // A withdrawn invitation stays until the next pass has deleted its inbox on the relay; it is marked as run out.
    const open = b.link.listInvites().filter((i) => Date.parse(i.exp) > 0).map((i) => i.id);
    assert.deepEqual(open.filter((id) => ids.includes(id)), ids.slice(2));
    for (const id of ids) b.link.cancelInvite(id);
  });

  it('lets only one worker hold the link', async () => {
    const second = new LinkWorker(b.link, b.t.node, { devMap: b.devMap, pollEveryMs: 0 });
    assert.equal((await second.tick()).active, false);
    await b.worker.stop();
    assert.equal((await second.tick()).active, true);
    await second.stop();
    await b.tick();
  });
});
