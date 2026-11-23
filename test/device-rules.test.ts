// The device SDK against the rules protocol commit 4a2acec added: cache freshness and `checkpoint`,
// the resend schedule, `unpaired` with its acknowledgement, ceilings in pairing, and the nesting limit.
// Messages are made here with the node's real signing key and put straight into the device's inbox.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { fromB64u } from '../src/crypto.ts';
import { DEVICE_LIMITS, type DeviceState } from '../src/device/device.ts';
import { openEnvelope, sealEnvelope } from '../src/wire/envelope.ts';
import { buildMessage } from '../src/wire/message.ts';
import { accessWithin } from '../src/wire/pairing.ts';
import { matches, MAX_DEPTH } from '../src/wire/schema.ts';
import type { StreamMessage, StreamType } from '../src/wire/types.ts';
import { DAY, HOUR, MINUTE } from './helpers.ts';
import { linkBench, type LinkBench, type TestDevice } from './link-helpers.ts';

type Paired = TestDevice & { principal: { id: string } };

describe('device rules of protocol 4a2acec', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  const stateOf = async (d: TestDevice): Promise<DeviceState> => (await d.storage.load()) as DeviceState;
  const view = (n: number, extra: Record<string, unknown> = {}) => ({ id: `mem_${String(n).padStart(26, '0')}`, category: 'goal.x', content: `Goal ${n}.`, source: { kind: 'user', name: 'User' }, sensitivity: 'low', confirmed: true, updated_at: '2026-12-01T00:00:00Z', ...extra });
  /** Sends the device a message signed by the node, at the next position of its stream unless `seq` says otherwise. */
  const send = async (d: TestDevice, type: StreamType, body: Record<string, unknown>, o: { seq?: number; sentAt?: string } = {}): Promise<StreamMessage> => {
    const st = await stateOf(d);
    const message = buildMessage({ type, from: 'node', to: st.paired!.device_id, seq: o.seq ?? st.down_last + 1, body, sentAt: o.sentAt }, b.link.signingKey().privateKey, b.t.now());
    await b.client.deliver(st.inbox!, sealEnvelope(JSON.stringify(message), fromB64u(st.keys!.enc_pk)));
    return message;
  };
  /** What the device has put into the node's inbox, opened with the node's key, without the node processing it. */
  const uplink = async (): Promise<StreamMessage[]> => {
    const cfg = b.link.config()!;
    // The node's own key, which the link keeps to itself: read here only to look into its inbox.
    const enc = (b.link as unknown as { encryptionKey(): { publicKey: Uint8Array; privateKey: Uint8Array } }).encryptionKey();
    const { messages } = await b.client.fetchMessages(cfg.cert.inbox, b.link.signingKey().privateKey, { limit: 50 });
    await b.client.ack(cfg.cert.inbox, b.link.signingKey().privateKey, messages.map((m) => m.msg_id));
    return messages.map((m) => JSON.parse(openEnvelope(m.envelope, enc.publicKey, enc.privateKey)) as StreamMessage);
  };
  const pair = async (): Promise<Paired> => {
    const d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose'] }]);
    await uplink();
    return d;
  };
  const done = async (d: Paired): Promise<void> => {
    b.link.unpair(d.principal.id);
    await b.tick();
    await uplink();
  };

  it('stops using its cache 7 days after the last message it processed in order, and says so', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(1)] });
    await d.sync();
    assert.equal(d.device.memories().length, 1);
    b.t.advance(DEVICE_LIMITS.freshMs - MINUTE);
    assert.equal(d.device.cacheCurrent, true);
    assert.equal(d.device.memories().length, 1);
    b.t.advance(2 * MINUTE);
    // Without any call to the relay: the rule holds at the moment of reading.
    assert.equal(d.device.cacheCurrent, false);
    assert.deepEqual(d.device.memories(), []);
    assert.deepEqual(d.device.search('goal'), []);
    assert.ok(!d.device.context().includes('Goal 1'));
    b.net.down = true;
    const blind = await d.device.sync();
    b.net.down = false;
    assert.deepEqual(blind.events.map((e) => e.type), ['cache_stale'], 'the product is told, even with the relay out of reach');
    await d.device.handled(blind.token);
    await d.device.sync();
    assert.ok((await uplink()).some((m) => m.type === 'resync'), 'and the node is asked for the whole state');
    assert.deepEqual((await d.device.sync()).events, [], 'told once');
    // A checkpoint is enough to make the cache current again: nothing was missed.
    await send(d, 'checkpoint', {});
    const back = await d.device.sync();
    assert.deepEqual(back.events.map((e) => e.type), ['cache_current']);
    assert.equal(d.device.memories().length, 1);
    await d.device.handled(back.token);
    await done(d);
  });

  it('a checkpoint a day keeps a quiet cache current', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(2)] });
    await d.sync();
    for (let day = 0; day < 10; day++) {
      b.t.advance(DAY);
      await send(d, 'checkpoint', {});
      assert.deepEqual(await d.sync(), []);
    }
    assert.equal(d.device.cacheCurrent, true);
    assert.equal(d.device.memories().length, 1);
    assert.equal((await stateOf(d)).down_last, (await stateOf(d)).acked, 'checkpoints are acknowledged like any other message');
    await done(d);
  });

  it('messages that are only buffered do not keep the cache current', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(3)] });
    await d.sync();
    const last = (await stateOf(d)).down_last;
    b.t.advance(6 * DAY);
    // The relay holds one message back and lets later ones through.
    await send(d, 'checkpoint', {}, { seq: last + 2 });
    await d.sync();
    b.t.advance(2 * DAY);
    await send(d, 'checkpoint', {}, { seq: last + 3 });
    await d.device.sync();
    assert.equal(d.device.cacheCurrent, false);
    assert.deepEqual(d.device.memories(), []);
    await done(d);
  });

  it('a sent_at ahead of the device clock counts as the time of receipt', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(4)] }, { sentAt: new Date(b.t.now() + 30 * DAY).toISOString() });
    await d.sync();
    assert.equal((await stateOf(d)).fresh_ms, b.t.now());
    b.t.advance(DEVICE_LIMITS.freshMs + MINUTE);
    assert.equal(d.device.cacheCurrent, false);
    await done(d);
  });

  it('resends an unanswered request after an hour, then at growing intervals, at least daily, and gives up after 30 days', async () => {
    const d = await pair();
    const id = await d.device.propose([{ category: 'goal.fitness', content: 'Wants to swim.' }]);
    const first = (await uplink()).filter((m) => m.id === id);
    assert.equal(first.length, 1);
    const sentAfter: number[] = [];
    const start = b.t.now();
    for (let hour = 1; hour <= 5 * 24; hour++) {
      b.t.advance(HOUR);
      // Kept current, so that only the resend schedule is at work.
      if (hour % 24 === 0) await send(d, 'checkpoint', {});
      await d.device.sync();
      for (const m of await uplink()) {
        if (m.id !== id) continue;
        assert.deepEqual([m.seq, m.sent_at], [first[0].seq, first[0].sent_at], 'the same message, not a new one');
        sentAfter.push(Math.round((b.t.now() - start) / HOUR));
      }
    }
    assert.deepEqual(sentAfter, [1, 3, 7, 15, 31, 55, 79, 103], 'after 1 hour, then 2, 4, 8, 16, and from there every 24');
    b.t.advance(26 * DAY);
    await send(d, 'checkpoint', {});
    const result = await d.device.sync();
    assert.deepEqual(result.events.filter((e) => e.type === 'unanswered'), [{ type: 'unanswered', ref: id }]);
    assert.deepEqual((await stateOf(d)).queue.filter((q) => q.id === id), []);
    await d.device.handled(result.token);
    await done(d);
  });

  it('on unpaired: deletes at once, keeps its keys until the product has deleted too, acknowledges, then deletes keys and inbox', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(5)] });
    await d.sync();
    await uplink();
    const before = await stateOf(d);
    // It arrives far out of order, and is acted on all the same.
    const unpaired = await send(d, 'unpaired', {}, { seq: before.down_last + 40 });
    const result = await d.device.sync();
    assert.deepEqual(result.events, [{ type: 'purge', ids: 'all', reason: 'unpaired' }, { type: 'unpaired' }]);
    assert.equal(d.device.status, 'unpaired');
    assert.equal(d.device.deviceId, undefined);
    assert.deepEqual(d.device.memories(), []);
    const waiting = await stateOf(d);
    assert.deepEqual(waiting.cache, {});
    assert.ok(waiting.keys, 'the keys are still there: the acknowledgement has to be signed');
    assert.deepEqual((await uplink()).filter((m) => m.type === 'ack'), [], 'nothing is acknowledged before the product has deleted its own copies');
    await assert.rejects(d.device.propose([{ category: 'goal.x', content: 'x' }]), /not paired/);
    // Syncing again changes nothing while the product has not confirmed.
    assert.equal((await d.device.sync()).events.length, 2);
    assert.ok((await stateOf(d)).keys);
    b.net.down = true;
    await d.device.handled(result.token);
    b.net.down = false;
    assert.ok((await stateOf(d)).keys, 'the acknowledgement could not be sent yet');
    await d.device.sync();
    const acks = (await uplink()).filter((m) => m.type === 'ack' && m.from === before.paired!.device_id);
    assert.deepEqual(acks.map((m) => m.body), [{ up_to: unpaired.seq }]);
    const gone = await stateOf(d);
    assert.equal(gone.keys, undefined);
    assert.equal(gone.inbox, undefined);
    assert.equal(gone.paired, undefined);
    assert.equal(await b.client.fetchMessages(before.inbox!, fromB64u(before.keys!.sign_sk)).then(() => 'there', (e: { status: number }) => e.status), 404, 'its inbox is deleted');
    await done(d);
  });

  it('a clock that went back does not make an old cache look new', async () => {
    const d = await pair();
    await send(d, 'upsert', { memories: [view(7)] });
    await d.sync();
    await uplink();
    b.t.advance(-4 * MINUTE);
    assert.equal(d.device.cacheCurrent, true, 'a few minutes of drift are nothing');
    // The device starts again with its clock a year behind.
    b.t.advance(-365 * DAY);
    assert.equal(d.device.cacheCurrent, false);
    assert.deepEqual(d.device.memories(), []);
    b.t.advance(365 * DAY + 4 * MINUTE);
    assert.equal(d.device.cacheCurrent, true);
    await done(d);
  });

  it('a removed device gives up on its acknowledgement after 30 days without the relay', async () => {
    const d = await pair();
    await send(d, 'unpaired', {});
    const result = await d.device.sync();
    b.net.down = true;
    await d.device.handled(result.token);
    b.t.advance(29 * DAY);
    assert.equal((await d.device.sync()).problem, 'unreachable');
    assert.ok((await stateOf(d)).keys);
    b.t.advance(2 * DAY);
    await d.device.sync();
    assert.equal((await stateOf(d)).keys, undefined);
    b.net.down = false;
    await done(d);
  });

  it('a grant with no end may say so with null', async () => {
    const d = await pair();
    await send(d, 'grant_update', { grants: [{ category: 'goal.*', actions: ['read'], max_sensitivity: 'medium', expires_at: null }], purge: [] });
    await send(d, 'upsert', { memories: [view(6)] }, { seq: (await stateOf(d)).down_last + 2 });
    await d.sync();
    assert.equal(d.device.memories().length, 1);
    await done(d);
  });
});

describe('wire rules of protocol 4a2acec', () => {
  it('a confirmation may not raise the ceiling above the one asked for', () => {
    const asked = [{ category: 'place.*', actions: ['read' as const], max_sensitivity: 'high' as const }, { category: 'goal.*', actions: ['read' as const] }];
    const within = (category: string, max_sensitivity?: string) => accessWithin([{ category, actions: ['read'], ...(max_sensitivity && { max_sensitivity }) }], asked);
    assert.equal(within('place.home', 'high'), true);
    assert.equal(within('place.home', 'medium'), true);
    assert.equal(within('place.home', 'restricted'), false);
    assert.equal(within('goal.fitness', 'medium'), true, 'without a ceiling, medium was asked for');
    assert.equal(within('goal.fitness', 'low'), true);
    assert.equal(within('goal.fitness', 'high'), false);
    assert.equal(within('goal.fitness'), true);
  });

  it('drops an inbox object nested more than 32 levels deep', () => {
    assert.equal(MAX_DEPTH, 32);
    const nested = (levels: number): unknown => { let v: unknown = 1; for (let i = 0; i < levels; i++) v = { v }; return v; };
    const base = { type: 'upsert', v: '0.1', from: 'node', to: `dev_${'0'.repeat(26)}`, id: `msg_${'0'.repeat(26)}`, seq: 1, sent_at: '2026-12-01T00:00:00Z', sig: 'A'.repeat(86) };
    const memory = { id: `mem_${'0'.repeat(26)}`, category: 'goal.x', content: 'x', source: { kind: 'user', name: 'User' }, sensitivity: 'low', confirmed: true, updated_at: '2026-12-01T00:00:00Z' };
    // The message, its body, the list and the memory are four levels.
    assert.equal(matches('inbox', { ...base, body: { memories: [{ ...memory, value: nested(28) }] } }), true);
    assert.equal(matches('inbox', { ...base, body: { memories: [{ ...memory, value: nested(29) }] } }), false);
  });

  it('knows checkpoint, and a seq is below 2^53', () => {
    const base = { type: 'checkpoint', v: '0.1', from: 'node', to: `dev_${'0'.repeat(26)}`, id: `msg_${'0'.repeat(26)}`, seq: 1, sent_at: '2026-12-01T00:00:00Z', sig: 'A'.repeat(86), body: {} };
    assert.equal(matches('inbox', base), true);
    assert.equal(matches('inbox', { ...base, body: { x: 1 } }), false);
    assert.equal(matches('inbox', { ...base, seq: 2 ** 53 - 1 }), true);
    assert.equal(matches('inbox', { ...base, seq: 2 ** 53 }), false);
  });
});
