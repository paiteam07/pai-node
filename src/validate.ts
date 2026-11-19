// JSON Schema validation against the protocol's own schemas (spec 5.2.2).
import { Ajv2020, type ErrorObject, type ValidateFunction } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';
import { ToolError } from './errors.ts';
import { type JsonSchema, schemas, taxonomyFile, TOOL_NAMES, toolDefinitions, type ToolName } from './protocol.ts';

const addFormats = ((addFormatsModule as any).default ?? addFormatsModule) as (ajv: Ajv2020) => void;

// The protocol schemas carry x-pai-* annotations, so unknown keywords are allowed.
// Ajv counts string length in Unicode code points, as the spec requires (1.3).
export const ajv = new Ajv2020({ strict: false, allErrors: false });
addFormats(ajv);
for (const schema of Object.values(schemas)) ajv.addSchema(schema);

const inputValidators = Object.fromEntries(
  TOOL_NAMES.map((name) => [name, ajv.compile(toolDefinitions[name].inputSchema)]),
) as Record<ToolName, ValidateFunction>;

function fieldOf(err: ErrorObject): string {
  if (err.keyword === 'additionalProperties') return String((err.params as { additionalProperty: string }).additionalProperty);
  if (err.keyword === 'required') return String((err.params as { missingProperty: string }).missingProperty);
  const first = err.instancePath.split('/')[1];
  return first ?? 'arguments';
}

function describe(err: ErrorObject): string {
  // Messages never echo the offending value: memory content must not appear in errors (spec 9.7).
  switch (err.keyword) {
    case 'additionalProperties': return 'is not an argument of this tool';
    case 'required': return 'is required';
    case 'pattern': return 'has the wrong format';
    case 'format': return 'is not a valid RFC 3339 date-time with an offset';
    case 'type': return `must be of type ${(err.params as { type: string }).type}`;
    default: return err.message ?? 'is invalid';
  }
}

/** Checks tool arguments against the tool's input schema. Throws invalid_argument naming the field. */
export function checkArguments(tool: ToolName, args: unknown): Record<string, any> {
  const value = args === undefined || args === null ? {} : args;
  const validate = inputValidators[tool];
  if (!validate(value)) {
    const err = validate.errors![0];
    const field = fieldOf(err).slice(0, 64);
    throw ToolError.invalid(field, `Argument "${field}" ${describe(err)}.`);
  }
  return value as Record<string, any>;
}

// ---- registered slots (spec 4.6) -------------------------------------------

interface RegisteredSlot {
  slot: string;
  validate: ValidateFunction;
  /** The value schema with its references inlined, as memory_categories serves it. */
  value_schema: JsonSchema;
  example?: string;
}

function resolveRef(ref: string, base: JsonSchema): JsonSchema {
  const [file, pointer] = ref.split('#');
  const doc = file === '' ? base : Object.values(schemas).find((s) => s.$id === file);
  if (!doc) throw new Error(`Cannot resolve schema reference ${ref}`);
  let node: any = doc;
  for (const part of pointer.split('/').filter(Boolean)) node = node[part];
  if (node === undefined) throw new Error(`Cannot resolve schema reference ${ref}`);
  return inline(node, doc);
}

/** Returns a self-contained copy of a schema: every $ref replaced by its target, x-pai-* annotations dropped. */
function inline(node: any, base: JsonSchema): any {
  if (Array.isArray(node)) return node.map((n) => inline(n, base));
  if (node === null || typeof node !== 'object') return node;
  if (typeof node.$ref === 'string') {
    const { $ref, ...rest } = node;
    return { ...resolveRef($ref, base), ...inline(rest, base) };
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node)) if (!k.startsWith('x-pai-')) out[k] = inline(v, base);
  return out;
}

const examples = new Map(taxonomyFile.slots.map((s) => [s.slot, s.example]));

export const registeredSlots = new Map<string, RegisteredSlot>();
for (const [name, def] of Object.entries<JsonSchema>(schemas.slots.$defs)) {
  const marker = def['x-pai-slot'];
  if (marker === undefined) continue;
  const validate = ajv.getSchema(`slots.schema.json#/$defs/${name}`);
  if (!validate) throw new Error(`Slot schema ${name} did not compile`);
  for (const slot of Array.isArray(marker) ? marker : [marker]) {
    registeredSlots.set(slot, { slot, validate, value_schema: inline(def, schemas.slots), example: examples.get(slot) });
  }
}
for (const slot of examples.keys()) {
  if (!registeredSlots.has(slot)) throw new Error(`Spec 4.6 lists slot ${slot}, but slots.schema.json has no schema for it`);
}

export function validateWith(schemaRef: string, value: unknown): string | undefined {
  const validate = ajv.getSchema(schemaRef);
  if (!validate) throw new Error(`Unknown schema ${schemaRef}`);
  if (validate(value)) return undefined;
  const err = validate.errors![0];
  return `${err.instancePath || '/'} ${err.message ?? 'is invalid'}`;
}
