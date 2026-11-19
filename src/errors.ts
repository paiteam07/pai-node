// Tool execution errors (spec 5.2.6).
import type { Action } from './model.ts';

export type ErrorCode = 'invalid_argument' | 'permission_denied' | 'not_found' | 'rate_limited' | 'node_locked' | 'internal';

export interface ToolErrorBody {
  code: ErrorCode;
  message: string;
  field?: string;
  category?: string;
  action?: Action;
  retry_after?: number;
}

export class ToolError extends Error {
  readonly body: ToolErrorBody;

  constructor(body: ToolErrorBody) {
    super(`${body.code}: ${body.message}`);
    this.body = body;
  }

  static invalid(field: string, message: string): ToolError {
    return new ToolError({ code: 'invalid_argument', message, field });
  }

  /** One message for every not_found case, so the error never reveals whether a memory exists. */
  static notFound(): ToolError {
    return new ToolError({ code: 'not_found', message: 'No such memory, or it is not shared with this client.' });
  }

  static denied(action: Action, category: string | undefined, message: string): ToolError {
    return new ToolError({ code: 'permission_denied', message, ...(category !== undefined && { category }), action });
  }
}
