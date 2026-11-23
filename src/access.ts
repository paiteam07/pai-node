// Evaluating access (spec 6.3). A principal's grants combine as a union.
import type { Action, Grant, Memory, Principal } from './model.ts';
import { TOOL_NAMES, type ToolName } from './protocol.ts';
import { filterMatches, filtersOverlap, rank, type AutoAccept } from './taxonomy.ts';

type Readable = Pick<Memory, 'category' | 'sensitivity'>;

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

  /** Some grant matches the category, includes the action, and has a ceiling at or above the memory's sensitivity. */
  private covers(m: Readable, action: Action): boolean {
    return this.matching(m.category, action).some((g) => rank(g.max_sensitivity) >= rank(m.sensitivity));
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
      // A source with only a propose grant can still ask about what it wrote (spec 5.1: any read or propose grant).
      if (t === 'memory_get') return read || propose;
      return read;
    });
  }

  /**
   * Read access through a read grant with a high enough ceiling. Search, the
   * profile and the downlink use this alone, and so does every "may read" in
   * memory_propose: read-back reaches only memory_get and memory_forget (spec 6.3).
   */
  mayReadByGrant(m: Readable): boolean {
    return this.covers(m, 'read');
  }

  isOwnWrite(m: Pick<Memory, 'source'>): boolean {
    return this.principal !== null && m.source.id === this.principal.id;
  }

  /**
   * Read-back (spec 6.3): P is M's source, and a propose grant of P matches
   * M's category with a ceiling at or above M's sensitivity. A memory whose
   * sensitivity was raised above that ceiling is out of its own source's reach.
   */
  mayReadBack(m: Readable & Pick<Memory, 'source'>): boolean {
    return this.isOwnWrite(m) && this.covers(m, 'propose');
  }

  /** "P may read M" as memory_get and memory_forget apply it (spec 6.3): through a read grant, or by read-back. */
  mayRead(m: Readable & Pick<Memory, 'source'>): boolean {
    return this.mayReadByGrant(m) || this.mayReadBack(m);
  }

  mayPropose(category: string): boolean {
    return this.matching(category, 'propose').length > 0;
  }

  /** A forget grant covers M: a matching category, and a ceiling at or above M's sensitivity (spec 5.7, 6.3). */
  forgetGrantCovers(m: Readable): boolean {
    return this.covers(m, 'forget');
  }

  /** Whether P may ask to forget M at all (spec 5.7): it may read it, or holds a forget grant that covers it. Otherwise M does not exist for P. */
  mayAskToForget(m: Readable & Pick<Memory, 'source'>): boolean {
    return this.mayRead(m) || this.forgetGrantCovers(m);
  }

  /** Whether P may forget M without the owner, and why (spec 6.3, 5.7). */
  mayForgetDirectly(m: Readable & Pick<Memory, 'source'>): 'own_memory' | 'forget_grant' | null {
    if (this.isOwnWrite(m) && this.mayRead(m)) return 'own_memory';
    if (this.forgetGrantCovers(m)) return 'forget_grant';
    return null;
  }

  /** L of spec 9.5: the highest auto_accept_up_to among the propose grants that match the category. */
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
