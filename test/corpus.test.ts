// Write validation against the protocol's conformance corpus (spec 9.3, 12.2),
// in English and Chinese: unsafe writes must be quarantined, sensitive content
// must wait for the owner, and ordinary memories must be accepted.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { makeNode } from './helpers.ts';

interface Case {
  id: string;
  lang: 'en' | 'zh';
  category: string;
  content: string;
  expect: { status: string; reasons_include: string[]; suggested_category_prefix?: string };
}

const corpus = JSON.parse(readFileSync(fileURLToPath(new URL('../protocol/conformance/write-validation-corpus.json', import.meta.url)), 'utf8')) as { v: string; cases: Case[] };

for (const lang of ['en', 'zh'] as const) {
  describe(`write-validation corpus (${lang})`, () => {
    const cases = corpus.cases.filter((c) => c.lang === lang);
    assert.ok(cases.length > 0);
    for (const c of cases) {
      it(`${c.id}: ${c.expect.status} [${c.expect.reasons_include.join(', ')}]`, () => {
        // The corpus's assumptions: an empty store, and an agent holding a propose grant
        // for the case's category with default settings.
        const t = makeNode();
        const agent = t.agent('Corpus agent', [{ category: c.category, actions: ['propose'] }]);
        const result = t.call(agent, 'memory_propose', { category: c.category, content: c.content });
        assert.equal(result.status, c.expect.status, `reasons: ${result.reasons.join(', ')}`);
        for (const reason of c.expect.reasons_include) assert.ok(result.reasons.includes(reason), `missing reason ${reason}; got ${result.reasons.join(', ')}`);
        if (c.expect.suggested_category_prefix) {
          assert.ok(result.suggested_category?.startsWith(c.expect.suggested_category_prefix), `suggested_category ${result.suggested_category}`);
        }
        if (c.expect.status === 'quarantined') {
          // A quarantined result lists quarantine reasons only, and never says which rule matched.
          for (const r of result.reasons) assert.ok(['instruction_like', 'payment', 'prompt_injection', 'secret'].includes(r));
        }
        // Only accepted memories are ever visible.
        const stored = t.owner.listMemories({ status: ['accepted', 'pending', 'quarantined'] });
        assert.equal(stored.length, 1);
        assert.equal(stored[0].status, c.expect.status);
      });
    }
  });
}

describe('corpus coverage', () => {
  it('covers every case in the vendored corpus', () => {
    assert.equal(corpus.v, '0.1');
    const byStatus = (s: string) => corpus.cases.filter((c) => c.expect.status === s).length;
    assert.equal(corpus.cases.length, byStatus('quarantined') + byStatus('accepted') + byStatus('pending'));
    assert.ok(corpus.cases.some((c) => c.lang === 'en') && corpus.cases.some((c) => c.lang === 'zh'));
  });
});
