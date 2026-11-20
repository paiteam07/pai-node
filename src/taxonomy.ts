// Categories, sensitivity levels and category filters (spec chapter 4, section 6.2).
import { taxonomyFile } from './protocol.ts';

export type Sensitivity = 'low' | 'medium' | 'high' | 'restricted';
export type AutoAccept = 'none' | Sensitivity;

export const SENSITIVITIES: Sensitivity[] = ['low', 'medium', 'high', 'restricted'];
const RANK: Record<AutoAccept, number> = { none: -1, low: 0, medium: 1, high: 2, restricted: 3 };

export function rank(level: AutoAccept): number {
  return RANK[level];
}

export function maxSensitivity(a: Sensitivity, b: Sensitivity): Sensitivity {
  return rank(a) >= rank(b) ? a : b;
}

const CORE = new Map(taxonomyFile.categories.map((c) => [c.category, c]));
const RESTRICTED = new Set(taxonomyFile.categories.filter((c) => c.restricted).map((c) => c.category));

/** Category path of memories (spec 4.1): a core category or a maker extension x.<maker>.<...>. */
export const CATEGORY_RE = new RegExp(
  `^(?:(?:${[...CORE.keys()].join('|')})(?:\\.[a-z][a-z0-9_]{0,31}){0,4}|x(?:\\.[a-z][a-z0-9_]{0,31}){2,4})$`,
);
export const KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
/** A category filter: a path, a path followed by ".*", or "*" (spec 4.1, 6.2). */
export const FILTER_RE = /^(?:\*|[a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,4}(?:\.\*)?)$/;

export function isValidCategory(category: string): boolean {
  return category.length <= 128 && CATEGORY_RE.test(category);
}

export function topSegment(path: string): string {
  const dot = path.indexOf('.');
  return dot < 0 ? path : path.slice(0, dot);
}

export function isRestrictedCategory(category: string): boolean {
  return RESTRICTED.has(topSegment(category));
}

/** The category's default sensitivity, which is a floor for every memory in it (spec 4.3). */
export function categoryFloor(category: string): Sensitivity {
  const top = topSegment(category);
  if (top === 'x') return taxonomyFile.extension.floor;
  const core = CORE.get(top);
  if (!core) throw new Error(`Unknown category: ${category}`);
  return core.default_sensitivity;
}

export type Filter = { kind: 'all' } | { kind: 'prefix'; path: string } | { kind: 'exact'; path: string };

export function parseFilter(filter: string): Filter {
  if (filter === '*') return { kind: 'all' };
  if (filter.endsWith('.*')) return { kind: 'prefix', path: filter.slice(0, -2) };
  return { kind: 'exact', path: filter };
}

/** True if the filter's first segment is a known core category or "x" (or the filter is "*"). */
export function isKnownFilter(filter: string): boolean {
  if (filter.length > 130 || !FILTER_RE.test(filter)) return false;
  const f = parseFilter(filter);
  if (f.kind === 'all') return true;
  const top = topSegment(f.path);
  return top === 'x' || CORE.has(top);
}

function isAtOrBelow(category: string, path: string): boolean {
  return category === path || category.startsWith(path + '.');
}

/**
 * Whether a filter matches a category.
 * - "*" matches every category except the restricted ones (spec 4.1, 4.4).
 * - "p.*" matches p and every path below it.
 * - "p" matches exactly p. The spec does not say a bare path matches paths
 *   below it, so it does not here (see SPEC-QUESTIONS.md).
 * A restricted category is therefore matched only by a filter whose first
 * segment names it (spec 6.2).
 */
export function filterMatches(filter: string, category: string): boolean {
  const f = parseFilter(filter);
  if (f.kind === 'all') return !isRestrictedCategory(category);
  if (f.kind === 'prefix') return isAtOrBelow(category, f.path);
  return category === f.path;
}

/** Whether two filters can match a common category. */
export function filtersOverlap(a: string, b: string): boolean {
  const fa = parseFilter(a);
  const fb = parseFilter(b);
  if (fa.kind === 'all' && fb.kind === 'all') return true;
  if (fa.kind === 'all') return !isRestrictedCategory((fb as { path: string }).path);
  if (fb.kind === 'all') return !isRestrictedCategory(fa.path);
  if (fa.kind === 'exact' && fb.kind === 'exact') return fa.path === fb.path;
  if (fa.kind === 'exact') return isAtOrBelow(fa.path, fb.path);
  if (fb.kind === 'exact') return isAtOrBelow(fb.path, fa.path);
  return isAtOrBelow(fa.path, fb.path) || isAtOrBelow(fb.path, fa.path);
}

/** Whether every category `inner` matches is also matched by `outer`. */
export function filterCovers(outer: string, inner: string): boolean {
  const fo = parseFilter(outer);
  const fi = parseFilter(inner);
  if (fi.kind === 'all') return fo.kind === 'all';
  if (fo.kind === 'all') return !isRestrictedCategory(fi.path);
  if (fo.kind === 'prefix') return isAtOrBelow(fi.path, fo.path);
  return fi.kind === 'exact' && fi.path === fo.path;
}

/** The lowest sensitivity floor a filter can cover; used to report auto_accept per grant. */
export function filterFloor(filter: string): Sensitivity {
  const f = parseFilter(filter);
  if (f.kind === 'all') return 'low';
  return categoryFloor(f.path);
}

export const coreCategories = taxonomyFile.categories;
