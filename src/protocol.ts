// Loads the protocol artifacts vendored by scripts/sync-protocol.mjs.
// Nothing here is retyped from the spec: tool definitions and schemas are the
// protocol repo's own files, and the taxonomy is parsed from the spec text.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

function load<T>(path: string): T {
  return JSON.parse(readFileSync(fileURLToPath(new URL(`../protocol/${path}`, import.meta.url)), 'utf8')) as T;
}

export interface ToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
}

export const TOOL_NAMES = ['memory_profile', 'memory_search', 'memory_get', 'memory_propose', 'memory_forget', 'memory_categories'] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

export const toolDefinitions: Record<ToolName, ToolDefinition> = Object.fromEntries(
  TOOL_NAMES.map((name) => [name, load<ToolDefinition>(`schemas/tools/${name}.json`)]),
) as Record<ToolName, ToolDefinition>;

export type JsonSchema = Record<string, any>;

export const schemas = {
  memory: load<JsonSchema>('schemas/memory.schema.json'),
  slots: load<JsonSchema>('schemas/slots.schema.json'),
  grant: load<JsonSchema>('schemas/grant.schema.json'),
  identity: load<JsonSchema>('schemas/identity.schema.json'),
  export: load<JsonSchema>('schemas/export.schema.json'),
  backupArchive: load<JsonSchema>('schemas/backup-archive.schema.json'),
  inbox: load<JsonSchema>('schemas/inbox.schema.json'),
};

export interface TaxonomyFile {
  categories: { category: string; description: string; default_sensitivity: 'low' | 'medium' | 'high' | 'restricted'; restricted: boolean; subcategories: string[] }[];
  extension: { category: 'x'; description: string; floor: 'low' | 'medium' | 'high' | 'restricted' };
  slots: { slot: string; example: string }[];
}

export const taxonomyFile = load<TaxonomyFile>('taxonomy.json');

export interface ProtocolSource {
  repository: string;
  commit: string;
  committed_at: string;
  spec_version: string;
}

export const protocolSource = load<ProtocolSource>('SOURCE.json');

export const PROTOCOL_VERSION = '0.1';

/** The exact notice that opens every result carrying memories (spec 5.2.3), read from the tool definitions. */
export const NOTICE: string = (toolDefinitions.memory_get.outputSchema as JsonSchema).$defs.notice.const;
