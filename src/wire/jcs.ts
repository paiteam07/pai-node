// JSON Canonicalization Scheme (RFC 8785). Every signature and MAC in the
// protocol covers an object in this form (spec 7.1).
//
// ECMAScript's own serialization of numbers and strings is what RFC 8785
// specifies, so JSON.stringify is used for primitives. What is added here:
// members sorted by UTF-16 code units, no whitespace, and refusing every value
// that has no canonical form.

export class CanonicalizationError extends Error {}

function wellFormed(text: string): boolean {
  return (text as unknown as { isWellFormed(): boolean }).isWellFormed();
}

export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalizationError('A number that is not finite has no canonical form');
      return JSON.stringify(value);
    case 'string':
      if (!wellFormed(value)) throw new CanonicalizationError('A string with a lone surrogate has no canonical form');
      return JSON.stringify(value);
    case 'object':
      break;
    default:
      throw new CanonicalizationError(`A value of type ${typeof value} has no canonical form`);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) throw new CanonicalizationError('Only plain objects have a canonical form');
  const obj = value as Record<string, unknown>;
  // Array.prototype.sort compares UTF-16 code units, which is the order RFC 8785 asks for.
  const members = Object.keys(obj).sort().map((key) => {
    if (!wellFormed(key)) throw new CanonicalizationError('A member name with a lone surrogate has no canonical form');
    return `${JSON.stringify(key)}:${canonicalize(obj[key])}`;
  });
  return `{${members.join(',')}}`;
}
