// Access control (spec chapter 6, conformance area "Access" in 12.2).
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { filterMatches, filtersOverlap } from '../src/taxonomy.ts';
import { DAY, iso, makeNode, rw, T0 } from './helpers.ts';

const MISSING = 'mem_01JD8K2Q7XG5VN3M4T6WZ9RB0C';
const READ_TOOLS: [string, object][] = [['memory_profile', {}], ['memory_search', { query: 'tea' }], ['memory_get', { id: MISSING }]];

describe('tools are listed per credential', () => {
  const names = (t: ReturnType<typeof makeNode>, key?: string) => t.node.listTools(t.node.authenticate(key)).map((d) => d.name);

  it('lists each tool only to a credential that may use it', () => {
    const t = makeNode();
    const reader = t.agent('Reader', [{ category: 'preference.*', actions: ['read'] }]);
    const writer = t.agent('Writer', [{ category: 'preference.*', actions: ['propose'] }]);
    const cleaner = t.agent('Cleaner', [{ category: 'preference.*', actions: ['forget'] }]);
    const nothing = t.agent('Nothing', []);
    assert.deepEqual(names(t, reader.key), ['memory_profile', 'memory_search', 'memory_get', 'memory_forget', 'memory_categories']);
    // memory_get is listed to any read or propose grant (spec 5.1): a writer asks it about its own proposals.
    assert.deepEqual(names(t, writer.key), ['memory_get', 'memory_propose', 'memory_forget', 'memory_categories']);
    assert.deepEqual(names(t, cleaner.key), ['memory_forget', 'memory_categories']);
    assert.deepEqual(names(t, nothing.key), ['memory_categories']);
    assert.deepEqual(names(t, undefined), ['memory_categories'], 'no credential');
    assert.deepEqual(names(t, `paik_${'A'.repeat(43)}`), ['memory_categories'], 'an unknown key');
  });

  it('serves the tool definitions exactly as the protocol repo gives them', async () => {
    const { readFileSync } = await import('node:fs');
    const { fileURLToPath } = await import('node:url');
    const t = makeNode();
    const all = t.agent('All', [{ category: '*', actions: ['read', 'propose', 'forget'] }]);
    for (const def of t.node.listTools(t.node.authenticate(all.key))) {
      const source = JSON.parse(readFileSync(fileURLToPath(new URL(`../protocol/schemas/tools/${def.name}.json`, import.meta.url)), 'utf8'));
      assert.deepEqual(def, source);
    }
  });
});

describe('calls without a grant fail', () => {
  it('denies every tool that is not listed for the caller', () => {
    const t = makeNode();
    const nothing = t.agent('Nothing', []);
    for (const who of [nothing, null, { key: `paik_${'A'.repeat(43)}` }]) {
      for (const [tool, args] of READ_TOOLS) {
        const e = t.fail(who, tool, args);
        assert.deepEqual([e.code, e.action], ['permission_denied', 'read'], tool);
      }
      assert.deepEqual([t.fail(who, 'memory_propose', { category: 'preference.food', content: 'The user likes tea.' }).code, t.fail(who, 'memory_propose', { category: 'preference.food', content: 'x' }).action], ['permission_denied', 'propose']);
      assert.equal(t.fail(who, 'memory_forget', { id: MISSING }).code, 'permission_denied');
    }
    const writer = t.agent('Writer', [{ category: 'preference.*', actions: ['propose'] }]);
    // A propose grant lists memory_get (spec 5.1), which then answers not_found for a memory that is not the caller's own.
    for (const [tool, args] of READ_TOOLS) assert.equal(t.fail(writer, tool, args).code, tool === 'memory_get' ? 'not_found' : 'permission_denied', `${tool} needs a read grant`);
    const cleaner = t.agent('Cleaner', [{ category: 'preference.*', actions: ['forget'] }]);
    for (const [tool, args] of READ_TOOLS) assert.equal(t.fail(cleaner, tool, args).code, 'permission_denied', `${tool} needs a read or propose grant`);
    const reader = t.agent('Reader', [{ category: 'preference.*', actions: ['read'] }]);
    assert.equal(t.fail(reader, 'memory_propose', { category: 'preference.food', content: 'The user likes tea.' }).code, 'permission_denied');
  });

  it('limits reads to granted categories and to the sensitivity ceiling', () => {
    const t = makeNode();
    const work = t.owner.addMemory({ category: 'work.role', content: 'The user is a designer who likes tea.' });
    const pref = t.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    const home = t.owner.addMemory({ category: 'place.home', content: 'The user lives near the tea market.' });
    const reader = t.agent('Reader', [{ category: 'preference.*', actions: ['read'] }, { category: 'place.*', actions: ['read'] }]);
    assert.deepEqual(t.call(reader, 'memory_search', { query: 'tea' }).items.map((h: any) => h.memory.id), [pref.id]);
    assert.equal(t.fail(reader, 'memory_get', { id: work.id }).code, 'not_found', 'no grant for the category');
    assert.equal(t.fail(reader, 'memory_get', { id: home.id }).code, 'not_found', 'place.* is high, above the default ceiling of medium');
    const trusted = t.agent('Trusted', [{ category: 'place.*', actions: ['read'], max_sensitivity: 'high' }]);
    assert.equal(t.call(trusted, 'memory_get', { id: home.id }).memory.id, home.id);
  });

  it('matches a bare path exactly, and a ".*" path at and below it', () => {
    assert.equal(filterMatches('preference.*', 'preference'), true);
    assert.equal(filterMatches('preference.*', 'preference.food.tea'), true);
    assert.equal(filterMatches('preference.*', 'preferences'), false);
    assert.equal(filterMatches('schedule.today', 'schedule.today'), true);
    assert.equal(filterMatches('schedule.today', 'schedule.today.morning'), false);
    assert.equal(filterMatches('*', 'x.acme.thing'), true);
    assert.equal(filtersOverlap('preference.food', 'preference.*'), true);
    assert.equal(filtersOverlap('work.*', 'preference.*'), false);
    assert.equal(filtersOverlap('*', 'health.*'), false);
  });

  it('lets a principal read back what it wrote while it still holds the propose grant', () => {
    const t = makeNode();
    const glasses = t.agent('Glasses', [{ category: 'schedule.*', actions: ['read'] }, { category: 'device.context', actions: ['propose'] }]);
    const own = t.call(glasses, 'memory_propose', { category: 'device.context', content: 'The user wears the glasses mostly outdoors.' });
    assert.equal(t.call(glasses, 'memory_get', { id: own.id }).memory.id, own.id, 'no read grant for device.context, but it is the caller\'s own write');
    const other = t.agent('Other', [{ category: 'schedule.*', actions: ['read'] }]);
    assert.equal(t.fail(other, 'memory_get', { id: own.id }).code, 'not_found');
    t.owner.revokeGrant(t.owner.listGrants(glasses.principal.id).find((g) => g.category === 'device.context')!.id);
    assert.equal(t.fail(glasses, 'memory_get', { id: own.id }).code, 'not_found', 'the propose grant is gone');
  });
});

describe('not_found never reveals that a memory exists', () => {
  it('gives the same error for a missing memory and for one the caller may not read', () => {
    const t = makeNode();
    const reader = t.agent('Reader', [rw('preference.*')]);
    const secretive = t.agent('Secretive', [rw('work.*'), rw('preference.*')]);
    const hidden = t.call(secretive, 'memory_propose', { category: 'work.role', key: 'title', content: 'The user is a designer.' });
    const restricted = t.owner.addMemory({ category: 'health.medical', key: 'condition', content: 'The user has asthma.' });
    const waiting = t.call(secretive, 'memory_propose', { category: 'preference.food', content: 'The user has type 2 diabetes and avoids sugar.' });
    const forgotten = t.call(secretive, 'memory_propose', { category: 'preference.food', content: 'The user likes tea.' });
    t.call(secretive, 'memory_forget', { id: forgotten.id });

    const missing = t.fail(reader, 'memory_get', { id: MISSING });
    assert.deepEqual(missing, { code: 'not_found', message: missing.message });
    for (const id of [hidden.id, restricted.id, waiting.id, forgotten.id]) {
      assert.deepEqual(t.fail(reader, 'memory_get', { id }), missing, 'memory_get by id');
      assert.deepEqual(t.fail(reader, 'memory_forget', { id }), missing, 'memory_forget by id');
      assert.deepEqual(t.fail(reader, 'memory_propose', { category: 'preference.food', content: 'The user likes coffee.', replaces: id }), missing, 'memory_propose with replaces');
    }
    // By slot: a held slot in an unreadable category looks exactly like an empty slot.
    assert.deepEqual(t.fail(reader, 'memory_get', { slot: 'work.role#title' }), t.fail(reader, 'memory_get', { slot: 'work.role#nothing_here' }));
    assert.deepEqual(t.fail(reader, 'memory_get', { slot: 'health.medical#condition' }), missing);
    assert.deepEqual(t.fail(reader, 'memory_forget', { slot: 'work.role#title' }), missing);
    // An id in derived_from that the caller cannot read makes the proposal wait (spec 3.2), and the answer
    // is the same whether the id never existed, was forgotten, waits, or is outside the caller's grants.
    const outcomes = [MISSING, hidden.id, restricted.id, waiting.id, forgotten.id].map((id, i) => {
      const r = t.call(reader, 'memory_propose', { category: 'preference.food', content: `The user likes oolong number ${i}.`, derived_from: [id] });
      const { id: _own, ...rest } = r;
      return rest;
    });
    assert.deepEqual([outcomes[0].status, outcomes[0].reasons, outcomes[0].sensitivity], ['pending', ['derived'], 'low'], 'no sensitivity is inherited from a memory the caller cannot read');
    for (const o of outcomes) assert.deepEqual(o, outcomes[0]);
    // Search and the profile simply do not contain them.
    assert.deepEqual(t.call(reader, 'memory_search', { query: 'designer asthma diabetes' }).items, []);
  });
});

describe('revocation takes effect on the next call', () => {
  it('stops serving under a revoked grant', () => {
    const t = makeNode();
    const a = t.agent('A', [rw('preference.*')]);
    const m = t.call(a, 'memory_propose', { category: 'preference.food', content: 'The user likes tea.' });
    assert.equal(t.call(a, 'memory_search', { query: 'tea' }).items.length, 1);
    t.owner.revokeGrant(t.owner.listGrants(a.principal.id)[0].id);
    assert.equal(t.fail(a, 'memory_search', { query: 'tea' }).code, 'permission_denied');
    assert.equal(t.fail(a, 'memory_get', { id: m.id }).code, 'permission_denied');
    assert.equal(t.fail(a, 'memory_propose', { category: 'preference.food', content: 'The user likes coffee.' }).code, 'permission_denied');
    assert.deepEqual(t.node.listTools(t.node.authenticate(a.key)).map((d) => d.name), ['memory_categories']);
    assert.deepEqual(t.call(a, 'memory_categories').grants, []);
  });

  it('stops serving under an expired grant', () => {
    const t = makeNode();
    const a = t.agent('A', [rw('preference.*', { expires_at: iso(T0 + DAY) })]);
    t.call(a, 'memory_propose', { category: 'preference.food', content: 'The user likes tea.' });
    t.advance(DAY - 1);
    assert.equal(t.call(a, 'memory_search', { query: 'tea' }).items.length, 1);
    t.advance(1);
    assert.equal(t.fail(a, 'memory_search', { query: 'tea' }).code, 'permission_denied');
  });

  it('stops accepting a revoked, rotated or removed client key', () => {
    const t = makeNode();
    const a = t.agent('A', [rw('preference.*')]);
    t.call(a, 'memory_profile');
    const rotated = t.owner.rotateKey(a.principal.id);
    assert.equal(t.fail(a, 'memory_profile').code, 'permission_denied', 'the old key');
    t.call({ key: rotated.clientKey }, 'memory_profile');
    t.owner.revokeKey(a.principal.id);
    assert.equal(t.fail({ key: rotated.clientKey }, 'memory_profile').code, 'permission_denied');
    const b = t.agent('B', [rw('preference.*')]);
    t.owner.removeAgent(b.principal.id);
    assert.equal(t.fail(b, 'memory_profile').code, 'permission_denied');
    assert.equal(t.owner.listGrants().filter((g) => g.principal === b.principal.id).length, 0);
  });

  it('narrows access when a grant is replaced by a narrower one', () => {
    const t = makeNode();
    const a = t.agent('A', [{ category: '*', actions: ['read'] }]);
    const work = t.owner.addMemory({ category: 'work.role', content: 'The user is a designer.' });
    assert.equal(t.call(a, 'memory_get', { id: work.id }).memory.id, work.id);
    t.owner.revokeGrant(t.owner.listGrants(a.principal.id)[0].id);
    t.owner.addGrant(a.principal.id, { category: 'preference.*', actions: ['read'] });
    assert.equal(t.fail(a, 'memory_get', { id: work.id }).code, 'not_found');
  });
});

describe('restricted categories', () => {
  function seeded() {
    const t = makeNode();
    const sleep = t.owner.addMemory({ category: 'health.sleep', content: 'The user sleeps six hours a night.' });
    const money = t.owner.addMemory({ category: 'finance.spending', content: 'The user spends little on sleep gadgets.' });
    const pref = t.owner.addMemory({ category: 'preference.home', content: 'The user likes to sleep with the window open.' });
    return { t, sleep, money, pref };
  }

  it('are never matched by a wildcard, not even "*"', () => {
    const { t, sleep, pref } = seeded();
    const everything = t.agent('Everything', [{ category: '*', actions: ['read', 'propose', 'forget'], max_sensitivity: 'restricted' }]);
    assert.deepEqual(t.call(everything, 'memory_search', { query: 'sleep' }).items.map((h: any) => h.memory.id), [pref.id]);
    assert.equal(t.fail(everything, 'memory_get', { id: sleep.id }).code, 'not_found');
    assert.equal(t.fail(everything, 'memory_propose', { category: 'health.sleep', content: 'The user slept well.' }).code, 'permission_denied');
    assert.equal(t.fail(everything, 'memory_search', { query: 'sleep', categories: ['health.*'] }).code, 'permission_denied');
    assert.equal(filterMatches('*', 'health.sleep'), false);
    assert.equal(filterMatches('health.*', 'health.sleep'), true);
  });

  it('never appear in the profile, even with a grant for them', () => {
    const { t, sleep, money, pref } = seeded();
    const doctor = t.agent('Doctor', [{ category: 'health.*', actions: ['read'], max_sensitivity: 'restricted' }, { category: 'finance.*', actions: ['read'], max_sensitivity: 'restricted' }, { category: 'preference.*', actions: ['read'], max_sensitivity: 'restricted' }]);
    // A memory whose content was classified restricted, approved by the owner in a non-restricted category.
    const misfiled = t.owner.addMemory({ category: 'preference.food', content: 'The user has type 2 diabetes and avoids sugar.' });
    assert.equal(t.owner.getMemory(misfiled.id).memory.sensitivity, 'restricted');
    const profile = t.call(doctor, 'memory_profile', { limit: 50 });
    assert.deepEqual(profile.items.map((m: any) => m.id), [pref.id]);
    for (const text of ['six hours', 'gadgets', 'diabetes']) assert.ok(!profile.summary.includes(text));
    // Nor does it turn up in a search that names no category; it does when its category is named.
    assert.deepEqual(t.call(doctor, 'memory_search', { query: 'diabetes sugar' }).items, []);
    assert.deepEqual(t.call(doctor, 'memory_search', { query: 'diabetes sugar', categories: ['preference.food'] }).items.map((h: any) => h.memory.id), [misfiled.id]);
    assert.equal(t.call(doctor, 'memory_get', { id: sleep.id }).memory.id, sleep.id, 'still reachable by id');
    assert.equal(t.call(doctor, 'memory_get', { id: money.id }).memory.id, money.id);
  });

  it('are searched only when a filter names them and the caller holds a grant', () => {
    const { t, sleep, money, pref } = seeded();
    const doctor = t.agent('Doctor', [{ category: 'health.*', actions: ['read'], max_sensitivity: 'restricted' }, { category: 'preference.*', actions: ['read'] }]);
    const ids = (r: any) => r.items.map((h: any) => h.memory.id);
    assert.deepEqual(ids(t.call(doctor, 'memory_search', { query: 'sleep' })), [pref.id], 'not searched without a filter');
    assert.deepEqual(ids(t.call(doctor, 'memory_search', { query: 'sleep', categories: ['*'] })), [pref.id], '"*" never includes them');
    assert.deepEqual(ids(t.call(doctor, 'memory_search', { query: 'sleep', categories: ['health.sleep'] })), [sleep.id]);
    assert.deepEqual(ids(t.call(doctor, 'memory_search', { query: 'sleep', categories: ['health.*'] })), [sleep.id]);
    assert.deepEqual(new Set(ids(t.call(doctor, 'memory_search', { query: 'sleep', categories: ['health.*', '*'] }))), new Set([sleep.id, pref.id]));
    assert.equal(t.fail(doctor, 'memory_search', { query: 'sleep', categories: ['finance.*'] }).code, 'permission_denied', 'no grant for finance');
    assert.ok(!ids(t.call(doctor, 'memory_search', { query: 'sleep', categories: ['finance.*', 'health.*'] })).includes(money.id));
  });

  it('need a restricted ceiling before their memories can be read', () => {
    const { t, sleep } = seeded();
    const low = t.agent('Low ceiling', [{ category: 'health.*', actions: ['read'] }]);
    assert.equal(t.fail(low, 'memory_get', { id: sleep.id }).code, 'not_found');
    assert.deepEqual(t.call(low, 'memory_search', { query: 'sleep', categories: ['health.*'] }).items, []);
  });

  it('are not auto-accepted by default', () => {
    const { t } = seeded();
    const band = t.agent('Band', [{ category: 'health.*', actions: ['propose'], max_sensitivity: 'restricted' }]);
    assert.deepEqual(t.call(band, 'memory_propose', { category: 'health.sleep', content: 'The user slept seven hours.' }).reasons, ['restricted_category']);
  });
});
