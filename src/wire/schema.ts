// Checks inbox objects against the protocol's own schemas. Nothing that
// arrives through an inbox is used before it has passed here.
import type { ValidateFunction } from 'ajv/dist/2020.js';
import { ajv } from '../validate.ts';

function compiled(ref: string): ValidateFunction {
  const validate = ajv.getSchema(ref);
  if (!validate) throw new Error(`Schema ${ref} did not compile`);
  return validate;
}

const validators = {
  inbox: compiled('inbox.schema.json'),
  pairInvite: compiled('identity.schema.json#/$defs/pairInvite'),
  pairRequest: compiled('identity.schema.json#/$defs/pairRequest'),
  pairConfirm: compiled('identity.schema.json#/$defs/pairConfirm'),
  pairDecline: compiled('identity.schema.json#/$defs/pairDecline'),
  nodeCert: compiled('identity.schema.json#/$defs/nodeCert'),
};

export type WireSchema = keyof typeof validators;

/** The deepest nesting accepted in an inbox object (spec 8.4, "Parsing"). Real ones are a handful of levels deep. */
export const MAX_DEPTH = 32;

function tooDeep(value: unknown, left: number): boolean {
  if (value === null || typeof value !== 'object') return false;
  if (left === 0) return true;
  return (Array.isArray(value) ? value : Object.values(value)).some((v) => tooDeep(v, left - 1));
}

export function matches(schema: WireSchema, value: unknown): boolean {
  // Refused before validation: every implementation must agree on what is too deep, whatever its own limits.
  return !tooDeep(value, MAX_DEPTH) && validators[schema](value) === true;
}

export class WireFormatError extends Error {}

/** Parses JSON text and checks it against a schema. Throws WireFormatError; the message never quotes the input. */
export function parseAs<T>(schema: WireSchema, text: string): T {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new WireFormatError('Not JSON');
  }
  if (!matches(schema, value)) throw new WireFormatError(`Does not match the ${schema} schema`);
  return value as T;
}
