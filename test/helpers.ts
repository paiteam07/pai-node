import assert from 'node:assert/strict';
import { deriveKeys, randomBytes } from '../src/crypto.ts';
import { ToolError, type ToolErrorBody } from '../src/errors.ts';
import type { Principal } from '../src/model.ts';
import { AskOwner, type OwnerAnswer, PaiNode } from '../src/node.ts';
import { type GrantInput, Owner } from '../src/owner.ts';
import { TOOL_NAMES, toolDefinitions, type ToolName } from '../src/protocol.ts';
import { Store } from '../src/store.ts';
import { ajv } from '../src/validate.ts';

const outputValidators = Object.fromEntries(TOOL_NAMES.map((name) => [name, ajv.compile(toolDefinitions[name].outputSchema)]));

/** Every result and every error in the tests is checked against the tool's own output schema. */
export function assertMatchesOutputSchema(tool: string, structured: unknown): void {
  const validate = outputValidators[tool as ToolName];
  assert.ok(validate(structured), `${tool} output does not match its output schema: ${JSON.stringify(validate.errors)}\n${JSON.stringify(structured)}`);
}

export interface TestNode {
  store: Store;
  node: PaiNode;
  owner: Owner;
  /** Moves the node's clock forward. */
  advance(ms: number): void;
  now(): number;
  agent(name: string, grants: GrantInput[]): { principal: Principal; key: string };
  /** Calls a tool as the agent and expects success. */
  call<T = any>(who: { key: string } | null, tool: string, args?: unknown): T;
  /** Calls a tool as the agent and expects a tool error. */
  fail(who: { key: string } | null, tool: string, args?: unknown): ToolErrorBody;
  /** Calls a tool from a client that can show an elicitation, and expects the node to ask the owner. */
  ask(who: { key: string }, tool: string, args: unknown): AskOwner;
  /** Retries the call with the owner's answer (or none), as the client does, and expects a result. */
  answer<T = any>(who: { key: string }, tool: string, args: unknown, asked: AskOwner, answer?: OwnerAnswer): T;
}

export const T0 = Date.parse('2026-12-01T00:00:00Z');
export const MINUTE = 60 * 1000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export function makeNode(opts: { path?: string; ratePerMinute?: number } = {}): TestNode {
  const store = new Store(opts.path ?? ':memory:', deriveKeys(randomBytes(32)));
  let clock = T0;
  const node = new PaiNode(store, { now: () => clock, ratePerMinute: opts.ratePerMinute ?? 1_000_000 });
  const owner = new Owner(node);
  const run = (who: { key: string } | null, tool: string, args?: unknown) => node.callTool(node.authenticate(who?.key), tool, args ?? {});
  return {
    store,
    node,
    owner,
    advance(ms) { clock += ms; },
    now: () => clock,
    agent(name, grants) {
      const added = owner.addAgent(name, grants);
      return { principal: added.principal, key: added.clientKey };
    },
    call(who, tool, args) {
      const result = run(who, tool, args);
      assertMatchesOutputSchema(tool, result);
      return result as any;
    },
    ask(who, tool, args) {
      const out = node.callTool(node.authenticate(who.key), tool, args, { canAsk: true });
      assert.ok(out instanceof AskOwner, `${tool} was expected to ask the owner, got ${JSON.stringify(out)}`);
      return out;
    },
    answer(who, tool, args, asked, answer) {
      const result = node.callTool(node.authenticate(who.key), tool, args, { canAsk: true, resume: { state: node.verifyState(asked.requestState), ...(answer && { answer }) } });
      assert.ok(!(result instanceof AskOwner), 'the node must not ask twice');
      assertMatchesOutputSchema(tool, result);
      return result as any;
    },
    fail(who, tool, args) {
      try {
        run(who, tool, args);
      } catch (err) {
        if (!(err instanceof ToolError)) throw err;
        assertMatchesOutputSchema(tool, { error: err.body });
        return err.body;
      }
      assert.fail(`${tool} was expected to fail`);
    },
  };
}

export const rw = (category: string, extra: Partial<GrantInput> = {}): GrantInput => ({ category, actions: ['read', 'propose'], ...extra });

export function iso(ms: number): string {
  return new Date(ms).toISOString();
}
