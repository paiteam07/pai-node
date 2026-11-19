// Evaluating access (spec 6.3). A principal's grants combine as a union.
import type { Action, Grant, Memory, Principal } from './model.ts';
import { TOOL_NAMES, type ToolName } from './protocol.ts';
import { filterMatches, filtersOverlap, rank, type AutoAccept } from './taxonomy.ts';

export class Access {
  readonly principal: Principal | null;
  /** Grants that have not expired. Expired grants count as absent. */
  readonly grants: Grant[];

  constructor(principal: Principal | null, grants: Grant[], nowMs: number) {
    this.principal = principal;
    this.grants = principal ? grants.filter((g) => g.expires_at === null || Date.parse(g.expires_at) > nowMs) : [];
  }

  private matching(category: string, action: Action): Grant[] {
    return this.grants.filter((g) => g.actions.includes(action) && filterMatches(g.category, category));
  }

  hasAction(action: Action): boolean {
    return this.grants.some((g) => g.actions.includes(action));
  }

  /** Tools listed to this credential (spec 5.1). */
  listedTools(): ToolName[] {
    const read = this.hasAction('read');
    const propose = this.hasAction('propose');
    const any = this.grants.length > 0;
    return TOOL_NAMES.filter((t) => {
      if (t === 'memory_categories') return true;
      if (t === 'memory_propose') return propose;
      if (t === 'memory_forget') return any;
      return read;
    });
  }

  /** Read access through a read grant with a high enough ceiling. This is what search and the profile use. */
  mayReadByGrant(m: Pick<Memory, 'category' | 'sensitivity'>): boolean {
    return this.matching(m.category, 'read').some((g) => rank(g.max_sensitivity) >= rank(m.sensitivity));
  }

  isOwnWrite(m: Pick<Memory, 'source'>): boolean {
    return this.principal !== null && m.source.id === this.principal.id;
  }

  /** "P may read M" (spec 6.3): through a read grant, or because P proposed M and still holds a matching propose grant. */
  mayRead(m: Pick<Memory, 'category' | 'sensitivity' | 'source'>): boolean {
    return this.mayReadByGrant(m) || (this.isOwnWrite(m) && this.mayPropose(m.category));
  }

  mayPropose(category: string): boolean {
    return this.matching(category, 'propose').length > 0;
  }

  /** Whether P may forget M without the owner, and why (spec 6.3, 5.7). */
  mayForgetDirectly(m: Pick<Memory, 'category' | 'sensitivity' | 'source'>): 'own_memory' | 'forget_grant' | null {
    if (this.isOwnWrite(m) && this.mayRead(m)) return 'own_memory';
    if (this.matching(m.category, 'forget').some((g) => rank(g.max_sensitivity) >= rank(m.sensitivity))) return 'forget_grant';
    return null;
  }

  /** The highest auto_accept_up_to among the propose grants that match the category. */
  autoAcceptLevel(category: string): AutoAccept {
    let best: AutoAccept = 'none';
    for (const g of this.matching(category, 'propose')) if (rank(g.auto_accept_up_to) > rank(best)) best = g.auto_accept_up_to;
    return best;
  }

  /** Whether a search filter overlaps anything this principal holds a read grant for. */
  filterIsReadable(filter: string): boolean {
    return this.grants.some((g) => g.actions.includes('read') && filtersOverlap(filter, g.category));
  }
}
