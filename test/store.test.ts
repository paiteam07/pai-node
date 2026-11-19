// Encryption at rest and the key stores (spec 2.2, 13.3).
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { initNode, openNode } from '../src/app.ts';
import { deriveKeys, randomBytes } from '../src/crypto.ts';
import { dbPath, NodeLockedError, NotInitializedError } from '../src/keystore.ts';
import { ulid } from '../src/ids.ts';
import { Store, WrongKeyError } from '../src/store.ts';
import { rw } from './helpers.ts';

function tempHome(): string {
  return join(mkdtempSync(join(tmpdir(), 'pai-node-test-')), 'home');
}

/** Everything SQLite wrote for this node: the database and its WAL. */
function rawBytes(home: string): string {
  return readdirSync(home).filter((f) => f.startsWith('node.db')).map((f) => readFileSync(join(home, f)).toString('latin1')).join('\n');
}

describe('encryption at rest', () => {
  it('keeps no memory, grant, agent name or audit detail in plaintext on disk', () => {
    const home = tempHome();
    const n = initNode(home, 'file');
    const added = n.owner.addAgent('Zanzibar assistant', [rw('preference.*'), { category: 'health.sleep', actions: ['propose'] }]);
    const principal = n.node.authenticate(added.clientKey);
    const call = (tool: string, args: object) => n.node.callTool(principal, tool, args);
    call('memory_propose', { category: 'preference.food', key: 'dessert', content: 'The user loves tiramisu.', value: { dessert: 'tiramisu' } });
    call('memory_propose', { category: 'preference.work', content: "The user's wifi password is correcthorse." });
    call('memory_propose', { category: 'health.sleep', content: 'The user sleeps poorly in summer.' });
    call('memory_propose', { category: 'preference.food', content: '用户喜欢提拉米苏。' });
    n.owner.bridgeExport(['preference.*']);
    // Checked while the store is open (the WAL holds recent writes) and again after it is closed.
    for (const phase of ['open', 'closed']) {
      const raw = rawBytes(home);
      const utf8 = Buffer.from(raw, 'latin1').toString('utf8');
      for (const plain of ['tiramisu', 'correcthorse', 'summer', 'Zanzibar', 'preference.food', 'health.sleep', 'dessert', 'preference.*', added.clientKey]) {
        assert.ok(!raw.includes(plain), `"${plain}" is on disk in plaintext (${phase})`);
      }
      assert.ok(!utf8.includes('提拉米苏'));
      if (phase === 'open') n.store.close();
    }
    // The same data is all there with the key.
    const again = openNode(home);
    assert.equal(again.owner.listMemories().length, 2);
    assert.equal(again.owner.getMemory('preference.food#dessert').memory.content, 'The user loves tiramisu.');
    assert.equal(again.owner.listAgents()[0].name, 'Zanzibar assistant');
    again.store.close();
  });

  it('erases forgotten content from the database file', () => {
    const home = tempHome();
    const n = initNode(home, 'file');
    // With a throwaway key that the test also holds, so it can look for the sealed bytes of the old version.
    const r = n.owner.addMemory({ category: 'preference.food', content: 'The user loves baklava.' });
    const before = n.store.db.prepare('SELECT sealed FROM memories WHERE id = ?').get(r.id) as { sealed: Uint8Array };
    const sealedBefore = Buffer.from(before.sealed).toString('latin1');
    n.owner.forget(r.id);
    n.store.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    n.store.close();
    assert.ok(!rawBytes(home).includes(sealedBefore.slice(24, 60)), 'the old sealed record is overwritten, not just unlinked');
  });

  it('keeps the node folder and its files private to the owner', () => {
    const home = tempHome();
    const n = initNode(home, 'file');
    n.store.close();
    assert.equal(statSync(home).mode & 0o777, 0o700);
    for (const f of ['node.key', 'node.db', 'config.json']) assert.equal(statSync(join(home, f)).mode & 0o077, 0, `${f} is not readable by others`);
    assert.throws(() => initNode(home, 'file'), /already exists/);
  });

  it('does not open with the wrong key', () => {
    const home = tempHome();
    initNode(home, 'file').store.close();
    assert.throws(() => new Store(dbPath(home), deriveKeys(randomBytes(32))), WrongKeyError);
  });

  it('refuses to move a sealed record to another row', () => {
    const home = tempHome();
    const n = initNode(home, 'file');
    const a = n.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    const b = n.owner.addMemory({ category: 'health.sleep', content: 'The user sleeps six hours.' });
    n.store.db.prepare('UPDATE memories SET sealed = (SELECT sealed FROM memories WHERE id = ?) WHERE id = ?').run(b.id, a.id);
    assert.throws(() => n.store.getMemory(a.id));
    n.store.close();
  });
});

describe('key stores', () => {
  it('reports a missing node', () => {
    assert.throws(() => openNode(tempHome()), NotInitializedError);
  });

  it('runs locked until the passphrase is supplied', () => {
    const home = tempHome();
    const n = initNode(home, 'passphrase', { PAI_NODE_PASSPHRASE: 'open sesame' });
    n.owner.addMemory({ category: 'preference.food', content: 'The user likes tea.' });
    n.store.close();
    assert.ok(!readFileSync(join(home, 'node.key.sealed'), 'utf8').includes('open sesame'));
    assert.throws(() => openNode(home, {}), NodeLockedError);
    assert.throws(() => openNode(home, { PAI_NODE_PASSPHRASE: 'wrong' }), NodeLockedError);
    const unlocked = openNode(home, { PAI_NODE_PASSPHRASE: 'open sesame' });
    assert.equal(unlocked.owner.listMemories().length, 1);
    unlocked.store.close();
    assert.throws(() => initNode(tempHome(), 'passphrase', {}), /PAI_NODE_PASSPHRASE/);
  });
});

describe('ids', () => {
  it('are ULIDs in Crockford base32 that sort by time', () => {
    const early = ulid(Date.parse('2026-12-01T00:00:00Z'));
    const late = ulid(Date.parse('2026-12-01T00:00:01Z'));
    assert.match(early, /^[0-9A-HJKMNP-TV-Z]{26}$/);
    assert.ok(early < late);
    assert.equal(new Set(Array.from({ length: 1000 }, () => ulid(1))).size, 1000);
  });
});
