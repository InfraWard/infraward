import { createRequire } from 'node:module';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { InfraWardApiError, type InfraWardClient } from './client.js';
import { toText } from './format.js';
import { TOOLS, type ToolDefinition } from './tools.js';

const { version: VERSION } = createRequire(import.meta.url)(
  '../package.json',
) as {
  version: string;
};

const INSTRUCTIONS =
  'Read-only access to an InfraWard infrastructure inventory (servers, containers, domains, ' +
  'certificates, vulnerabilities). Start with get_dashboard_summary or list_assets; use the ids ' +
  'they return with the get_* tools. Lists are paged: follow "nextOffset". Nothing here changes ' +
  'InfraWard.';

/** Ejecuta una herramienta y convierte el resultado (o el error) en la respuesta MCP. */
export async function callTool(
  def: ToolDefinition,
  client: InfraWardClient,
  args: Record<string, unknown>,
  maxOutputChars: number,
): Promise<CallToolResult> {
  try {
    const data = await def.run(client, args as never);
    return { content: [{ type: 'text', text: toText(data, maxOutputChars) }] };
  } catch (err) {
    const message =
      err instanceof InfraWardApiError
        ? err.message
        : `Unexpected error in ${def.name}: ${err instanceof Error ? err.message : String(err)}`;
    return { isError: true, content: [{ type: 'text', text: message }] };
  }
}

export function createServer(
  client: InfraWardClient,
  { maxOutputChars }: { maxOutputChars: number },
): McpServer {
  const server = new McpServer(
    { name: 'infraward', title: 'InfraWard', version: VERSION },
    { instructions: INSTRUCTIONS },
  );
  for (const def of TOOLS) {
    server.registerTool(
      def.name,
      {
        title: def.title,
        description: def.description,
        inputSchema: z.object(def.inputSchema),
        annotations: {
          title: def.title,
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      (args: Record<string, unknown>) =>
        callTool(def, client, args, maxOutputChars),
    );
  }
  return server;
}
