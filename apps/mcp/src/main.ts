#!/usr/bin/env node
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { InfraWardClient } from './client.js';
import { ConfigError, loadConfig } from './config.js';
import { createServer } from './server.js';

// stdout es el canal del protocolo: todo lo demás va a stderr.
function main(): void {
  const config = loadConfig();
  const client = new InfraWardClient(config);
  // Una fábrica: serveStdio elige la revisión del protocolo (2026-07-28 o la de 2025) según cómo
  // abra el cliente la conexión y fija una sola instancia para toda ella.
  serveStdio(() => createServer(client, config), {
    onerror: (err) => console.error(`infraward-mcp: ${err.message}`),
  });
  console.error(`infraward-mcp: serving on stdio (API ${config.baseUrl.href})`);
}

try {
  main();
} catch (err: unknown) {
  console.error(
    `infraward-mcp: ${err instanceof ConfigError || err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
}
