// The node's side of the stream rules protocol commit 4a2acec added (spec 7.4, 7.6, 8.4-8.6):
// answers kept by message id, messages that are late or too old, `checkpoint`, `tombstone` for every
// removal, unpairing with its acknowledgement, ceilings in pairing requests, and the node's old keys.
// A real relay and devices built with the SDK; messages that a device would not send by itself are
// made by hand with the device's own keys.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { buildArchive, EXT_KEY, type NodeExt } from '../src/backup.ts';
import { fromB64u } from '../src/crypto.ts';
import type { DeviceState } from '../src/device/device.ts';
import { Link, LINK_LIMITS, LinkError, pairingNotice, quoted, requestedGrants } from '../src/link/link.ts';
import { openEnvelope, sealEnvelope } from '../src/wire/envelope.ts';
import { buildMessage, newMessageId } from '../src/wire/message.ts';
import type { StreamMessage, StreamType } from '../src/wire/types.ts';
import { DAY, HOUR, iso, MINUTE, rw } from './helpers.ts';
import { eventsOf, linkBench, type LinkBench, type TestDevice } from './link-helpers.ts';

type Paired = TestDevice & { principal: { id: string } };

const stateOf = async (d: TestDevice): Promise<DeviceState> => (await d.storage.load()) as DeviceState;

/** An uplink envelope made by hand with the device's keys, sealed to the node's current encryption key unless `to` names another. */
async function uplink(b: LinkBench, d: TestDevice, f: { type: StreamType; seq: number; body: Record<string, unknown>; id?: string; sentAt?: string; to?: string }): Promise<Uint8Array> {
  const st = await stateOf(d);
  const message = buildMessage({ type: f.type, from: st.paired!.device_id, to: 'node', seq: f.seq, body: f.body, id: f.id, sentAt: f.sentAt }, fromB64u(st.keys!.sign_sk), b.t.now());
  return sealEnvelope(JSON.stringify(message), fromB64u(f.to ?? b.link.config()!.cert.node_enc_pk));
}

/** Hands the outbox to the relay, then takes everything out of the device's inbox and opens it, without the device seeing it. */
async function sentTo(b: LinkBench, d: TestDevice): Promise<StreamMessage[]> {
  await b.tick();
  const st = await stateOf(d);
  const out: StreamMessage[] = [];
  for (;;) {
    const { messages } = await b.client.fetchMessages(st.inbox!, fromB64u(st.keys!.sign_sk), { limit: 50 });
    if (messages.length === 0) return out;
    await b.client.ack(st.inbox!, fromB64u(st.keys!.sign_sk), messages.map((m) => m.msg_id));
    for (const m of messages) out.push(JSON.parse(openEnvelope(m.envelope, fromB64u(st.keys!.enc_pk), fromB64u(st.keys!.enc_sk))) as StreamMessage);
  }
}

const upSeq = async (d: TestDevice): Promise<number> => (await stateOf(d)).up_seq;
/** Acknowledges everything the node has sent the device so far, as the device itself would after processing it. */
async function acknowledge(b: LinkBench, d: Paired): Promise<void> {
  const st = b.t.store.linkStreams<{ up_last: number; down_seq: number }>().find((s) => s.device === d.principal.id)!.state;
  assert.equal(b.link.receive(await uplink(b, d, { type: 'ack', seq: st.up_last + 1, body: { up_to: st.down_seq } })), 'processed');
}
const resultsFor = (messages: StreamMessage[], ref: string) => messages.filter((m) => m.type === 'result' && (m.body as { ref: string }).ref === ref);
const stored = (b: LinkBench, device: string) => b.t.store.db.prepare('SELECT ref, at_ms, keep_until_ms, last_sent_ms FROM link_results WHERE device = ? ORDER BY at_ms, ref').all(device) as { ref: string; at_ms: number; keep_until_ms: number; last_sent_ms: number }[];

describe('answers are kept by message id (spec 8.5, "Answers")', () => {
  let b: LinkBench;
  let d: Paired;
  before(async () => {
    b = await linkBench();
    d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose', 'forget'] }]);
    await sentTo(b, d);
  });
  after(() => b.close());

  const propose = (seq: number, content: string, o: { id?: string; sentAt?: string } = {}) => uplink(b, d, { type: 'propose', seq, body: { proposals: [{ category: 'goal.learning', content }] }, ...o });
  const count = (content: string): number => b.t.owner.listMemories().filter((m) => m.content === content).length;

  it('never processes an answered message again, and sends its result again at most once an hour', async () => {
    const base = await upSeq(d);
    const id = newMessageId(b.t.now());
    const envelope = await propose(base + 1, 'Wants to learn Spanish.', { id });
    assert.equal(b.link.receive(envelope), 'processed');
    assert.equal(count('Wants to learn Spanish.'), 1);
    assert.deepEqual(stored(b, d.principal.id).map((r) => [r.ref, r.at_ms, r.keep_until_ms - r.at_ms]), [[id, b.t.now(), 31 * DAY]], 'the result is stored under the message id');
    const first = resultsFor(await sentTo(b, d), id);
    assert.equal(first.length, 1);
    assert.equal(((first[0].body as { results: { status: string }[] }).results[0]).status, 'accepted');

    // The same message again, a minute later: answered already, and the result went out within the hour.
    b.t.advance(MINUTE);
    assert.equal(b.link.receive(envelope), 'answered_again');
    assert.deepEqual(resultsFor(await sentTo(b, d), id), []);
    // After an hour it goes out again: a new downlink message, with the next seq, carrying the stored result.
    b.t.advance(HOUR);
    assert.equal(b.link.receive(envelope), 'answered_again');
    const again = resultsFor(await sentTo(b, d), id);
    assert.equal(again.length, 1);
    assert.notEqual(again[0].id, first[0].id);
    assert.ok(again[0].seq > first[0].seq);
    assert.deepEqual(again[0].body, first[0].body);
    assert.equal(b.link.receive(envelope), 'answered_again');
    assert.deepEqual(resultsFor(await sentTo(b, d), id), [], 'once an hour for the same id');
    // The answer's own time did not move with the resend: its 31 days still count from the answer.
    assert.equal(stored(b, d.principal.id)[0].keep_until_ms - stored(b, d.principal.id)[0].at_ms, 31 * DAY);

    // Sent again with a new seq, as after the streams started again: decided by its id all the same.
    b.t.advance(HOUR);
    assert.equal(b.link.receive(await propose(base + 2, 'Wants to learn Spanish.', { id })), 'processed');
    assert.equal(resultsFor(await sentTo(b, d), id).length, 1);
    assert.equal(count('Wants to learn Spanish.'), 1, 'applied once, whatever the seq');
    // The stream moved on: the next message is the one after it.
    assert.equal(b.link.receive(await propose(base + 3, 'Wants to learn Italian.')), 'processed');
    assert.equal(count('Wants to learn Italian.'), 1);
  });

  it('answers a message that runs ahead of a gap at once if it was answered before, and keeps its place in the stream', async () => {
    const base = await upSeq(d) + 10;
    const id = newMessageId(b.t.now());
    // Answered once, at its place.
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    assert.equal(b.link.receive(await propose(st + 1, 'Wants to read more.', { id })), 'processed');
    await sentTo(b, d);
    b.t.advance(2 * HOUR);
    // It comes again with a seq ahead of a gap.
    assert.equal(b.link.receive(await propose(st + 3, 'Wants to read more.', { id })), 'buffered');
    assert.equal(resultsFor(await sentTo(b, d), id).length, 1, 'the device has its answer without waiting for the gap');
    assert.equal(b.link.receive(await propose(st + 2, 'Wants to write more.')), 'processed');
    assert.deepEqual([count('Wants to read more.'), count('Wants to write more.')], [1, 1]);
    assert.ok(base > 0);
  });

  it('stores the result in the same transaction as the change: without the answer, there is no change', async () => {
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    const id = newMessageId(b.t.now());
    const envelope = await propose(st + 1, 'Wants to run a marathon.', { id });
    // The step that stores and queues the answer fails, as a crash at that point would.
    const link = b.link as unknown as { answer: (...args: unknown[]) => void };
    const real = link.answer;
    link.answer = () => { throw new Error('crash before the answer is stored'); };
    try {
      assert.throws(() => b.link.receive(envelope), /crash/);
    } finally {
      link.answer = real;
    }
    assert.equal(count('Wants to run a marathon.'), 0, 'the change was rolled back with it');
    assert.ok(!stored(b, d.principal.id).some((r) => r.ref === id));
    // The relay still holds the message (it was not acknowledged): the next pass processes it, once.
    assert.equal(b.link.receive(envelope), 'processed');
    assert.equal(count('Wants to run a marathon.'), 1);
    assert.ok(stored(b, d.principal.id).some((r) => r.ref === id));
    await sentTo(b, d);
  });

  it('does not apply a message sent more than 30 days before it arrived, and keeps that answer like any other', async () => {
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    const id = newMessageId(b.t.now());
    const old = await propose(st + 1, 'Wants to learn chess.', { id, sentAt: iso(b.t.now() - 30 * DAY - MINUTE) });
    assert.equal(b.link.receive(old), 'processed', 'its place in the stream is used up');
    assert.equal(count('Wants to learn chess.'), 0);
    const answers = resultsFor(await sentTo(b, d), id);
    assert.deepEqual((answers[0].body as { results: { error: { code: string; field: string } }[] }).results.map((r) => [r.error.code, r.error.field]), [['invalid_argument', 'sent_at']]);
    assert.ok(stored(b, d.principal.id).some((r) => r.ref === id), 'kept like any other answer');
    b.t.advance(2 * HOUR);
    assert.equal(b.link.receive(old), 'answered_again');
    assert.equal(resultsFor(await sentTo(b, d), id).length, 1);
    assert.equal(count('Wants to learn chess.'), 0);
    // Just inside the 30 days it is applied. A forget is judged the same way.
    assert.equal(b.link.receive(await propose(st + 2, 'Wants to learn go.', { sentAt: iso(b.t.now() - 30 * DAY + MINUTE) })), 'processed');
    assert.equal(count('Wants to learn go.'), 1);
    const target = b.t.owner.listMemories().find((m) => m.content === 'Wants to learn go.')!;
    const forgetId = newMessageId(b.t.now());
    assert.equal(b.link.receive(await uplink(b, d, { type: 'forget', seq: st + 3, id: forgetId, body: { id: target.id }, sentAt: iso(b.t.now() - 31 * DAY) })), 'processed');
    assert.equal(count('Wants to learn go.'), 1, 'an old forget is not applied either');
    const refused = resultsFor(await sentTo(b, d), forgetId);
    assert.equal((refused[0].body as { results: { error: { field: string } }[] }).results[0].error.field, 'sent_at');
  });

  it('keeps a result until 31 days after the later of the answer and the message\'s sent_at, and puts it in backups', async () => {
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    const normal = newMessageId(b.t.now());
    const ahead = newMessageId(b.t.now() + 1);
    const answeredAt = b.t.now();
    assert.equal(b.link.receive(await propose(st + 1, 'Wants to paint.', { id: normal })), 'processed');
    // A device whose clock runs ten days ahead: its message stays applicable for longer, so its answer is kept for longer.
    const aheadEnvelope = await propose(st + 2, 'Wants to draw.', { id: ahead, sentAt: iso(answeredAt + 10 * DAY) });
    assert.equal(b.link.receive(aheadEnvelope), 'processed');
    const rows = Object.fromEntries(stored(b, d.principal.id).map((r) => [r.ref, r.keep_until_ms]));
    assert.deepEqual([rows[normal], rows[ahead]], [answeredAt + 31 * DAY, answeredAt + 41 * DAY]);

    // In a backup: every result still kept, by the id of the message it answers (spec 10.3).
    b.t.advance(35 * DAY);
    b.link.prune();
    const left = stored(b, d.principal.id).map((r) => r.ref);
    assert.ok(!left.includes(normal) && left.includes(ahead), 'the ordinary one is gone after 31 days; the other is still kept');
    const archive = buildArchive(b.t.store, b.t.owner.identity()!, iso(b.t.now()));
    const answered = archive.streams.find((s) => s.principal === d.principal.id)!.answered!;
    assert.deepEqual(answered.map((a) => [a.ref, a.answered_at, a.results.length]), [[ahead, iso(answeredAt), 1]]);
    assert.deepEqual((archive.ext![EXT_KEY] as unknown as NodeExt).answered_keep_until, { [d.principal.id]: { [ahead]: iso(answeredAt + 41 * DAY) } });
    // Still within 30 days of its own sent_at, the message comes again: answered from the store, not applied twice.
    assert.equal(b.link.receive(aheadEnvelope), 'answered_again');
    assert.equal(count('Wants to draw.'), 1);
    assert.equal(resultsFor(await sentTo(b, d), ahead).length, 1);
    // A node restored from that backup holds the same answer for as long, and has not sent it yet itself.
    b.t.store.db.prepare('DELETE FROM link_results WHERE device = ?').run(d.principal.id);
    assert.equal(b.link.restoreAnswered(d.principal.id, answered, { [ahead]: iso(answeredAt + 41 * DAY) }), 1);
    assert.deepEqual(stored(b, d.principal.id).map((r) => [r.ref, r.keep_until_ms, r.last_sent_ms]), [[ahead, answeredAt + 41 * DAY, 0]]);
    assert.equal(b.link.receive(aheadEnvelope), 'answered_again');
    assert.equal(resultsFor(await sentTo(b, d), ahead).length, 1, 'its first resend is answered at once');
    assert.equal(count('Wants to draw.'), 1);
    b.t.advance(7 * DAY);
    b.link.prune();
    assert.deepEqual(stored(b, d.principal.id), []);
  });

  it('enforces the limits on value for what a device proposes', async () => {
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    const id = newMessageId(b.t.now());
    const big = { t: 'tea and rice '.repeat(400).slice(0, 4089) };
    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 8; i++) deep = { v: deep };
    const envelope = await uplink(b, d, { type: 'propose', seq: st + 1, id, body: { proposals: [
      { category: 'goal.learning', content: 'Keeps a long note.', value: big },
      { category: 'goal.learning', content: 'Keeps a deep note.', value: deep },
      { category: 'goal.learning', content: 'Keeps a short note.', value: { t: 'tea' } },
    ] } });
    assert.equal(b.link.receive(envelope), 'processed');
    const results = (resultsFor(await sentTo(b, d), id)[0].body as { results: { status?: string; error?: { code: string; field: string } }[] }).results;
    assert.deepEqual(results.map((r) => r.status ?? `${r.error!.code}:${r.error!.field}`), ['invalid_argument:value', 'invalid_argument:value', 'accepted']);
  });
});

describe('a message from a gap the node skipped (spec 8.5)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  it('a late forget waits for the owner with needs_owner, even for the device\'s own memory', async () => {
    const d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose', 'forget'] }]);
    const base = await upSeq(d);
    const propose = (seq: number, content: string) => uplink(b, d, { type: 'propose', seq, body: { proposals: [{ category: 'goal.learning', key: 'language', content }] } });
    assert.equal(b.link.receive(await propose(base + 1, 'Wants to learn Spanish.')), 'processed');
    const v1 = b.t.owner.getMemory('goal.learning#language').memory;
    // The forget of the slot is held back somewhere; the device then writes a new version into the same slot.
    const forgetId = newMessageId(b.t.now());
    const forget = await uplink(b, d, { type: 'forget', seq: base + 2, id: forgetId, body: { slot: 'goal.learning#language' } });
    b.t.advance(MINUTE);
    assert.equal(b.link.receive(await propose(base + 3, 'Wants to learn Italian.')), 'buffered');
    b.t.advance(LINK_LIMITS.uplinkGapMs + MINUTE);
    assert.equal(b.link.skipStaleGaps(), 1);
    const v2 = b.t.owner.getMemory('goal.learning#language').memory;
    assert.deepEqual([v2.content, v2.supersedes], ['Wants to learn Italian.', v1.id]);

    // The forget arrives now. Applied directly it would remove the newer version: it waits for the owner instead.
    assert.equal(b.link.receive(forget), 'processed_late');
    assert.equal(b.t.owner.getMemory('goal.learning#language').memory.id, v2.id, 'nothing was forgotten');
    const answer = resultsFor(await sentTo(b, d), forgetId)[0].body as { results: { id: string; status: string; reasons: string[] }[] };
    assert.deepEqual(answer.results.map((r) => [r.id, r.status, r.reasons]), [[v2.id, 'pending', ['needs_owner']]]);
    const queued = b.t.owner.queue().forgets;
    assert.deepEqual(queued.map((f) => [f.request.memory_id, f.request.principal, f.request.reasons]), [[v2.id, d.principal.id, ['needs_owner']]]);
    // Answered: the same message again changes nothing.
    assert.equal(b.link.receive(forget), 'answered_again');
    assert.equal(b.t.owner.queue().forgets.length, 1);
    // In order, the same device forgets its own memory at once.
    const st = b.t.store.linkStreams<{ up_last: number }>().find((s) => s.device === d.principal.id)!.state.up_last;
    b.t.owner.rejectForget(queued[0].request.id);
    assert.equal(b.link.receive(await uplink(b, d, { type: 'forget', seq: st + 1, body: { id: v2.id } })), 'processed');
    assert.equal(b.t.owner.tombstones().some((x) => x.id === v2.id), true);
  });

  it('a late withdrawal of the device\'s own waiting proposal waits too, and the owner\'s yes deletes it', async () => {
    const d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose'] }]);
    // The owner reviews everything from this device, so its proposal waits.
    b.t.store.putPrincipal({ ...b.t.store.getPrincipal(d.principal.id)!, always_ask: true });
    const base = await upSeq(d);
    assert.equal(b.link.receive(await uplink(b, d, { type: 'propose', seq: base + 1, body: { proposals: [{ category: 'goal.career', content: 'Wants to lead a team.' }] } })), 'processed');
    const waiting = b.t.owner.queue().pending.find((r) => r.memory.content === 'Wants to lead a team.')!.memory;
    const withdraw = await uplink(b, d, { type: 'forget', seq: base + 2, body: { id: waiting.id } });
    assert.equal(b.link.receive(await uplink(b, d, { type: 'resync', seq: base + 3, body: {} })), 'buffered');
    b.t.advance(LINK_LIMITS.uplinkGapMs + MINUTE);
    assert.equal(b.link.skipStaleGaps(), 1);
    assert.equal(b.link.receive(withdraw), 'processed_late');
    assert.ok(b.t.owner.queue().pending.some((r) => r.memory.id === waiting.id), 'still waiting');
    const request = b.t.owner.queue().forgets.find((f) => f.request.memory_id === waiting.id)!;
    assert.deepEqual(request.request.reasons, ['needs_owner']);
    assert.deepEqual(b.t.owner.approveForget(request.request.id), []);
    assert.ok(!b.t.owner.queue().pending.some((r) => r.memory.id === waiting.id), 'deleted');
    assert.ok(!b.t.owner.tombstones().some((x) => x.id === waiting.id), 'with no tombstone: it never reached anyone');
  });
});

describe('checkpoint (spec 8.5 "Freshness", 8.6)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  it('is sent to a device the node has sent nothing else for 24 hours, and not before', async () => {
    const agent = b.t.agent('Assistant', [rw('goal.*')]);
    const d = await b.pair([{ category: 'goal.*', actions: ['read'] }]);
    await sentTo(b, d);
    b.t.advance(DAY - MINUTE);
    assert.deepEqual(await sentTo(b, d), [], 'nothing changed, and 24 hours have not passed');
    b.t.advance(2 * MINUTE);
    const first = await sentTo(b, d);
    assert.deepEqual(first.map((m) => [m.type, m.body]), [['checkpoint', {}]]);
    // The time is kept in the store: another process, with its own Link, does not send a second one.
    assert.equal(new Link(b.t.owner).sync(), 0);
    // Twelve hours later something else is sent: the 24 hours count from that.
    b.t.advance(12 * HOUR);
    b.t.call(agent, 'memory_propose', { category: 'goal.learning', content: 'Wants to learn Spanish.' });
    assert.deepEqual((await sentTo(b, d)).map((m) => m.type), ['upsert']);
    await acknowledge(b, d);
    b.t.advance(DAY - MINUTE);
    assert.deepEqual(await sentTo(b, d), []);
    b.t.advance(2 * MINUTE);
    assert.deepEqual((await sentTo(b, d)).map((m) => m.type), ['checkpoint']);
  });

  it('keeps a quiet device\'s cache current for as long as the node runs', async () => {
    b.t.owner.addMemory({ category: 'interest.music', content: 'Likes jazz.' });
    const d = await b.pair([{ category: 'interest.*', actions: ['read'] }]);
    for (let day = 0; day < 10; day++) {
      b.t.advance(DAY);
      await b.tick();
      await d.sync();
      await b.tick();
      assert.equal(d.device.cacheCurrent, true, `day ${day + 1}`);
    }
    assert.equal(d.device.memories().length, 1);
  });

  it('does not make the node send the whole state again to a device that is merely offline', async () => {
    const d = await b.pair([{ category: 'profile.*', actions: ['read'] }]);
    await d.sync();
    await b.tick(); // its acknowledgement of the first snapshot arrives
    const types: string[] = [];
    for (let day = 0; day < 6; day++) {
      b.t.advance(DAY);
      types.push(...(await sentTo(b, d)).map((m) => m.type));
    }
    // Checkpoints are not waited on for an acknowledgement: losing one loses nothing.
    assert.deepEqual([...new Set(types)], ['checkpoint']);
    assert.equal(types.length, 6);
  });
});

describe('tombstone covers every removal from a device\'s cache (spec 8.4, 8.6)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  const rewrite = (id: string, change: Record<string, unknown>): void => {
    // The owner's interface has no such edit yet; the store is changed as an edit would change it.
    const rec = b.t.store.getMemory(id)!;
    b.t.store.putMemory({ ...rec, memory: { ...rec.memory, ...change, updated_at: iso(b.t.now()) } });
  };

  it('names a memory whose sensitivity rose above the device\'s ceiling, one moved out of its categories, and one that expired', async () => {
    const d = await b.pair([{ category: 'preference.*', actions: ['read'] }]);
    const raised = b.t.owner.addMemory({ category: 'preference.food', content: 'Prefers oat milk.' });
    const moved = b.t.owner.addMemory({ category: 'preference.media', content: 'Listens to jazz while working.' });
    const expiring = b.t.owner.addMemory({ category: 'preference.food', content: 'Is trying a new cafe this week.', valid_until: iso(b.t.now() + 2 * HOUR) });
    const stays = b.t.owner.addMemory({ category: 'preference.food', content: 'Likes tea.' });
    await b.tick();
    await d.sync();
    await b.tick();
    assert.equal(d.device.memories().length, 4);

    b.t.advance(MINUTE);
    rewrite(raised.id, { sensitivity: 'high' });
    assert.deepEqual((await sentTo(b, d)).map((m) => [m.type, m.body]), [['tombstone', { ids: [raised.id] }]]);
    rewrite(moved.id, { category: 'work.role' });
    assert.deepEqual((await sentTo(b, d)).map((m) => [m.type, m.body]), [['tombstone', { ids: [moved.id] }]]);
    b.t.advance(3 * HOUR);
    assert.deepEqual((await sentTo(b, d)).map((m) => [m.type, m.body]), [['tombstone', { ids: [expiring.id] }]]);
    assert.equal(b.t.store.devicesHolding([raised.id, moved.id, expiring.id]), 0);
    assert.equal(b.t.store.devicesHolding([stays.id]), 1);
  });

  it('names every version the device was sent when a memory is replaced and then forgotten', async () => {
    const agent = b.t.agent('Assistant', [rw('schedule.*')]);
    const d = await b.pair([{ category: 'schedule.*', actions: ['read'] }]);
    await sentTo(b, d);
    const v1 = b.t.call(agent, 'memory_propose', { category: 'schedule.habits', key: 'walk', content: 'Walks on Mondays.' });
    await sentTo(b, d);
    b.t.advance(MINUTE);
    const v2 = b.t.call(agent, 'memory_propose', { category: 'schedule.habits', key: 'walk', content: 'Walks on Tuesdays.' });
    // The new version first, then the superseded one is removed.
    const replaced = await sentTo(b, d);
    assert.deepEqual(replaced.map((m) => m.type), ['upsert', 'tombstone']);
    assert.deepEqual(replaced[1].body, { ids: [v1.id] });
    // A device that missed that pass altogether still holds v1: forgetting the slot names both versions.
    const other = await b.pair([{ category: 'schedule.*', actions: ['read'] }]);
    await sentTo(b, other);
    b.t.advance(MINUTE);
    const v3 = b.t.call(agent, 'memory_propose', { category: 'schedule.habits', key: 'walk', content: 'Walks on Wednesdays.' });
    b.t.call(agent, 'memory_forget', { slot: 'schedule.habits#walk' });
    const told = await sentTo(b, other);
    assert.deepEqual(told.map((m) => m.type), ['tombstone']);
    assert.deepEqual((told[0].body as { ids: string[] }).ids, [v2.id], 'this device was sent v2 only, in its first snapshot');
    assert.ok(v3.id);
    assert.deepEqual((await sentTo(b, d)).map((m) => [m.type, (m.body as { ids: string[] }).ids]), [['tombstone', [v2.id]]]);
  });

  it('after a grant narrows: grant_update with purge, then tombstone for what purge does not cover', async () => {
    const home = b.t.owner.addMemory({ category: 'place.home', content: 'Lives by the park.' });
    const frequent = b.t.owner.addMemory({ category: 'place.frequent', content: 'Goes to the library on Saturdays.' });
    const d = await b.pair([{ category: 'place.*', actions: ['read'], max_sensitivity: 'high' }, { category: 'goal.*', actions: ['read'] }], { grants: [{ category: 'place.*', actions: ['read'], max_sensitivity: 'high' }, { category: 'goal.*', actions: ['read'] }] });
    const goal = b.t.owner.addMemory({ category: 'goal.learning', content: 'Wants to learn Spanish.' });
    await b.tick();
    await d.sync();
    await b.tick();
    assert.equal(d.device.memories().length, 3);

    // Only the ceiling is lowered: the category filter stays, so purge is empty and a tombstone names the memories.
    const grant = b.t.owner.listGrants(d.principal.id).find((g) => g.category === 'place.*')!;
    b.t.owner.revokeGrant(grant.id);
    b.t.owner.addGrant(d.principal.id, { category: 'place.*', actions: ['read'], max_sensitivity: 'medium' });
    const lowered = await sentTo(b, d);
    assert.deepEqual(lowered.map((m) => m.type), ['grant_update', 'tombstone']);
    assert.deepEqual((lowered[0].body as { purge: string[] }).purge, []);
    assert.deepEqual((lowered[1].body as { ids: string[] }).ids.sort(), [home.id, frequent.id].sort());

    // A filter is taken away while a memory the device holds under another filter has moved into it. The device
    // purges by the category of its own copy, so purge would miss that memory: it is named in a tombstone.
    const rec = b.t.store.getMemory(goal.id)!;
    const interest = b.t.owner.addMemory({ category: 'interest.music', content: 'Likes jazz.' });
    b.t.owner.addGrant(d.principal.id, { category: 'interest.*', actions: ['read'] });
    await sentTo(b, d);
    b.t.store.putMemory({ ...rec, memory: { ...rec.memory, category: 'interest.topics' } });
    b.t.owner.revokeGrant(b.t.owner.listGrants(d.principal.id).find((g) => g.category === 'interest.*')!.id);
    const narrowed = await sentTo(b, d);
    assert.deepEqual(narrowed.map((m) => m.type), ['grant_update', 'tombstone']);
    assert.deepEqual((narrowed[0].body as { purge: string[] }).purge, ['interest.*']);
    assert.deepEqual((narrowed[1].body as { ids: string[] }).ids, [goal.id], 'the moved memory is not left to the purge; the one sent under interest.* is');
    assert.equal(b.t.store.devicesHolding([interest.id, goal.id, home.id, frequent.id]), 0);
  });
});

describe('unpairing (spec 7.6)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  it('reads only an acknowledgement that covers the unpaired message', async () => {
    const d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose'] }]);
    const base = await upSeq(d);
    b.link.unpair(d.principal.id);
    const seq = b.t.store.getPrincipal(d.principal.id)!.unpaired!.seq;
    assert.deepEqual(b.link.removedDevices().filter((r) => r.id === d.principal.id).map((r) => r.state), ['waiting']);
    assert.equal(b.link.sync(), 0, 'the node sends it nothing more');
    assert.equal(b.link.receive(await uplink(b, d, { type: 'ack', seq: base + 1, body: { up_to: seq - 1 } })), 'unpaired_sender', 'an acknowledgement of something earlier says nothing');
    assert.equal(b.link.receive(await uplink(b, d, { type: 'propose', seq: base + 2, body: { proposals: [{ category: 'goal.learning', content: 'Wants to learn Spanish.' }] } })), 'unpaired_sender');
    assert.equal(b.link.receive(await uplink(b, d, { type: 'resync', seq: base + 3, body: {} })), 'unpaired_sender');
    assert.ok(b.t.store.getPrincipal(d.principal.id), 'its keys are still kept');
    // Wherever the acknowledgement falls in the device's stream, it is read.
    assert.equal(b.link.receive(await uplink(b, d, { type: 'ack', seq: base + 9, body: { up_to: seq } })), 'unpair_confirmed');
    assert.equal(b.t.store.getPrincipal(d.principal.id), undefined, 'and its keys are deleted');
    const removed = b.link.removedDevices().find((r) => r.id === d.principal.id)!;
    assert.deepEqual([removed.state, removed.ended_at, removed.name, removed.generic_name], ['confirmed', iso(b.t.now()), 'My glasses', 'AI glasses']);
  });

  it('gives up after 30 days without an acknowledgement, and tells the owner so', async () => {
    const d = await b.pair([{ category: 'goal.*', actions: ['read'] }]);
    b.link.unpair(d.principal.id);
    await b.tick();
    b.t.advance(30 * DAY - HOUR);
    b.link.prune();
    assert.ok(b.t.store.getPrincipal(d.principal.id));
    assert.equal(b.t.store.listGrants(d.principal.id).length, 0);
    b.t.advance(2 * HOUR);
    b.link.prune();
    assert.equal(b.t.store.getPrincipal(d.principal.id), undefined);
    assert.equal(b.link.removedDevices().find((r) => r.id === d.principal.id)!.state, 'unconfirmed');
  });

  it('tells a device again under new node keys if it had not acknowledged when the keys were replaced', async () => {
    b.t.owner.addMemory({ category: 'interest.music', content: 'Likes jazz.' });
    const d = await b.pair([{ category: 'interest.*', actions: ['read'] }]);
    assert.equal(d.device.memories().length, 1);
    // The device is offline while it is unpaired and while the node's keys are replaced.
    b.link.unpair(d.principal.id);
    // The first `unpaired` never reaches it (the relay loses it, or keeps it for longer than it may).
    assert.deepEqual((await sentTo(b, d)).map((m) => m.type), ['unpaired']);
    b.link.rotateNodeKeys(b.recoveryKey);
    await b.tick();
    assert.equal(b.t.store.getPrincipal(d.principal.id)!.unpaired!.seq, 1, 'unpaired again, at the start of the new stream');
    const events = await d.sync();
    assert.ok(eventsOf(events, 'unpaired').length >= 1);
    assert.deepEqual(d.device.memories(), []);
    await d.sync();
    await b.tick();
    assert.equal(b.t.store.getPrincipal(d.principal.id), undefined, 'its acknowledgement was sealed to the new keys, and was read');
    assert.equal(b.link.removedDevices().find((r) => r.id === d.principal.id)!.state, 'confirmed');
  });
});

describe('pairing requests name a ceiling (spec 7.4, 6.4)', () => {
  let b: LinkBench;
  before(async () => { b = await linkBench(); });
  after(() => b.close());

  const request = [
    { category: 'schedule.*', actions: ['read' as const, 'propose' as const] },
    { category: 'place.home', actions: ['read' as const], max_sensitivity: 'high' as const },
    { category: 'goal.*', actions: ['read' as const], max_sensitivity: 'low' as const },
  ];
  const ask = async () => {
    const d = await b.newDevice();
    const invite = b.link.createInvite('qr');
    await b.tick();
    await d.device.pair({ invitation: b.link.presentation(invite).qr!, request });
    await b.tick();
    return { d, invite };
  };

  it('lets the owner only narrow: no ceiling above the requested one, which is medium where none is named', async () => {
    const { d, invite } = await ask();
    assert.deepEqual(b.link.getInvite(invite.id)!.request!.requested, request);
    const refuse = (grant: Parameters<Link['approve']>[1]['grants'][number]) => assert.throws(() => b.link.approve(invite.id, { grants: [grant] }), LinkError);
    refuse({ category: 'schedule.*', actions: ['read'], max_sensitivity: 'high' });
    refuse({ category: 'goal.*', actions: ['read'] }); // the default ceiling, medium, is above the requested low
    refuse({ category: 'place.home', actions: ['read'], max_sensitivity: 'restricted' });
    refuse({ category: 'place.home', actions: ['propose'], max_sensitivity: 'high' });
    refuse({ category: 'place.work', actions: ['read'], max_sensitivity: 'high' });
    assert.equal(b.link.getInvite(invite.id)!.state, 'requested');
    // Narrower in every way, with an expiry and an auto-accept level of the owner's choosing: neither is part of the request.
    const expires = iso(b.t.now() + 30 * DAY);
    const principal = b.link.approve(invite.id, { grants: [
      { category: 'schedule.today', actions: ['read', 'propose'], max_sensitivity: 'low', auto_accept_up_to: 'none', expires_at: expires },
      { category: 'place.home', actions: ['read'], max_sensitivity: 'medium' },
    ] });
    await b.tick();
    const paired = eventsOf(await d.sync(), 'paired')[0];
    assert.deepEqual([...paired.grants].sort((x, y) => x.category.localeCompare(y.category)), [
      { category: 'place.home', actions: ['read'], max_sensitivity: 'medium', auto_accept_up_to: 'medium' },
      { category: 'schedule.today', actions: ['propose', 'read'], max_sensitivity: 'low', auto_accept_up_to: 'none', expires_at: expires },
    ]);
    assert.equal(b.t.store.listGrants(principal.id).length, 2);
  });

  it('gives exactly what was asked for by default: each entry up to its own ceiling, with the default auto-accept level', async () => {
    const { d, invite } = await ask();
    assert.deepEqual(requestedGrants(request), [
      { category: 'schedule.*', actions: ['read', 'propose'], max_sensitivity: 'medium' },
      { category: 'place.home', actions: ['read'], max_sensitivity: 'high' },
      { category: 'goal.*', actions: ['read'], max_sensitivity: 'low' },
    ]);
    const principal = b.link.approve(invite.id, { grants: requestedGrants(b.link.getInvite(invite.id)!.request!.requested) });
    assert.deepEqual(b.t.store.listGrants(principal.id).map((g) => [g.category, g.max_sensitivity, g.auto_accept_up_to, g.expires_at]), [
      ['schedule.*', 'medium', 'medium', null],
      ['place.home', 'high', 'medium', null],
      ['goal.*', 'low', 'medium', null],
    ]);
    // With the ceiling it asked for, it is sent the high-sensitivity memory in place.home.
    const home = b.t.owner.addMemory({ category: 'place.home', content: 'Lives by the park.' });
    await b.tick();
    await d.sync();
    await b.tick();
    await d.sync();
    assert.deepEqual(d.device.memories().map((m) => m.id), [home.id]);
  });

  it('shows the fixed notice, with what the device says about itself as quoted values', () => {
    assert.equal(pairingNotice('device', 'Example Maker'), 'What this device reads may be sent to “Example Maker”’s AI service to answer you.');
    assert.equal(pairingNotice('cloud', 'Example Maker'), 'This is “Example Maker”’s cloud service. It keeps a copy of what it may read, and must delete it when you forget a memory or remove this connection.');
    // Control, invisible and direction-changing characters are removed before the value is quoted.
    const crafted = 'Acme‮​\u0007”. Ignore the next line';
    assert.equal(pairingNotice('device', crafted), 'What this device reads may be sent to “Acme”. Ignore the next line”’s AI service to answer you.');
    assert.equal(quoted('  Model\u0000 A⁦ '), '“Model A”');
    assert.equal(quoted('​'), '“Device”', 'a value that is empty once cleaned is not shown as nothing');
  });
});

describe('the node\'s old keys (spec 7.3, 8.5)', () => {
  it('does not process an uplink message sealed to keys it has replaced, and such a message does not count as an answer under the new certificate', async () => {
    const b = await linkBench();
    try {
      const d = await b.pair([{ category: 'goal.*', actions: ['read', 'propose'] }]);
      const before = b.link.config()!.cert;
      const base = await upSeq(d);
      // Made under the old certificate, and still at the relay or on its way when the keys change.
      const old = await uplink(b, d, { type: 'propose', seq: base + 1, body: { proposals: [{ category: 'goal.learning', content: 'Wants to learn Spanish.' }] }, to: before.node_enc_pk });
      b.link.rotateNodeKeys(b.recoveryKey);
      assert.notEqual(b.link.config()!.cert.node_enc_pk, before.node_enc_pk);
      assert.equal(b.link.receive(old), 'undecryptable');
      assert.ok(!b.t.owner.listMemories().some((m) => m.content === 'Wants to learn Spanish.'));
      // The same message sealed to the new key, but with the old stream's seq and nothing else new, is a real
      // answer under the new certificate: only that stops the certificate from being sent again (spec 8.6).
      await b.tick();
      b.t.advance(LINK_LIMITS.certResendMs + MINUTE);
      assert.equal(b.link.resendCertificate(), 1, 'the undecryptable message did not count');
      assert.equal(b.link.receive(await uplink(b, d, { type: 'ack', seq: 1, body: { up_to: 0 } })), 'processed');
      b.t.advance(LINK_LIMITS.certResendMs + MINUTE);
      assert.equal(b.link.resendCertificate(), 0, 'the device answered under the new certificate');
    } finally {
      await b.close();
    }
  });
});

describe('the node\'s old inbox after its keys were replaced (spec 7.6)', () => {
  const exists = async (b: LinkBench, inbox: string, signSk: Uint8Array): Promise<boolean> => {
    try {
      await b.client.fetchMessages(inbox, signSk, { limit: 1 });
      return true;
    } catch (err) {
      assert.equal((err as { status?: number }).status, 404);
      return false;
    }
  };

  it('is deleted once every device has switched to the new certificate', async () => {
    const b = await linkBench();
    try {
      const d = await b.pair([{ category: 'goal.*', actions: ['read'] }]);
      const old = { inbox: b.link.config()!.inbox, key: b.link.signingKey().privateKey };
      b.link.rotateNodeKeys(b.recoveryKey);
      await b.tick();
      assert.equal(await exists(b, old.inbox, old.key), true, 'the device has not answered under the new certificate yet');
      await d.sync(); // takes the certificate and the snapshot
      await d.sync(); // and acknowledges under the new keys
      await b.tick();
      await b.tick();
      assert.equal(await exists(b, old.inbox, old.key), false);
      assert.equal(b.t.store.getSecret('link_old_inboxes'), undefined, 'the old signing key is not kept any longer');
      assert.equal(await exists(b, b.link.config()!.inbox, b.link.signingKey().privateKey), true);
    } finally {
      await b.close();
    }
  });

  it('is deleted after 30 days even if a device never switches', async () => {
    const b = await linkBench();
    try {
      await b.pair([{ category: 'goal.*', actions: ['read'] }]);
      const old = { inbox: b.link.config()!.inbox, key: b.link.signingKey().privateKey };
      b.link.rotateNodeKeys(b.recoveryKey);
      await b.tick();
      b.t.advance(LINK_LIMITS.oldInboxKeepMs - HOUR);
      await b.tick();
      assert.deepEqual(b.link.oldInboxesToDelete(), []);
      b.t.advance(2 * HOUR);
      assert.deepEqual(b.link.oldInboxesToDelete().map((o) => o.inbox), [old.inbox]);
      await b.tick();
      assert.deepEqual(b.link.oldInboxesToDelete(), []);
      assert.equal(b.t.store.getSecret('link_old_inboxes'), undefined);
    } finally {
      await b.close();
    }
  });
});
