import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { describe, expect, it } from 'vitest';
import { InfraWardApiError } from './client.js';
import { callTool, createServer } from './server.js';
import { clientWith } from './test/helpers.js';
import { TOOLS } from './tools.js';

async function connect(
  respond: Parameters<typeof clientWith>[0],
  maxOutputChars = 60_000,
) {
  const { client: api, calls } = clientWith(respond);
  const server = createServer(api, { maxOutputChars });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test', version: '0.0.0' });
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return { client, calls };
}

describe('servidor MCP', () => {
  it('anuncia todas las herramientas como de solo lectura', async () => {
    const { client } = await connect(() => ({ body: {} }));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(
      TOOLS.map((t) => t.name).sort(),
    );
    for (const t of tools) {
      expect(t.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
      });
      expect(t.inputSchema.type).toBe('object');
    }
    expect(client.getInstructions()).toMatch(/Read-only/);
  });

  it('sirve la misma fábrica con serveStdio (como main.ts)', async () => {
    const { client: api, calls } = clientWith(() => ({
      body: [{ tag: 'prod' }],
    }));
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const handle = serveStdio(
      () => createServer(api, { maxOutputChars: 1000 }),
      {
        transport: serverTransport,
      },
    );
    const client = new Client({ name: 'test', version: '0.0.0' });
    await client.connect(clientTransport);
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(TOOLS.length);
    const res = await client.callTool({ name: 'list_tags', arguments: {} });
    expect(res.content).toEqual([{ type: 'text', text: '[{"tag":"prod"}]' }]);
    expect(calls[0].url.pathname).toBe('/api/tags');
    await client.close();
    await handle.close();
  });

  it('devuelve el JSON de la API como texto', async () => {
    const { client, calls } = await connect(() => ({ body: { assets: 3 } }));
    const res = await client.callTool({
      name: 'get_dashboard_summary',
      arguments: {},
    });
    expect(res.isError).toBeFalsy();
    expect(res.content).toEqual([{ type: 'text', text: '{"assets":3}' }]);
    expect(calls[0].url.pathname).toBe('/api/dashboard');
  });

  it('devuelve los errores de la API como error de la herramienta', async () => {
    const { client } = await connect(() => ({ status: 401, body: {} }));
    const res = await client.callTool({ name: 'list_tags', arguments: {} });
    expect(res.isError).toBe(true);
    expect(JSON.stringify(res.content)).toMatch(/rejected the API token/);
  });

  it('valida los argumentos antes de llamar a la API', async () => {
    const { client, calls } = await connect(() => ({ body: {} }));
    const res = await client.callTool({
      name: 'get_asset',
      arguments: { id: '../users' },
    });
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('recorta una salida demasiado grande', async () => {
    const { client } = await connect(
      () => ({ body: { x: 'a'.repeat(5000) } }),
      1000,
    );
    const res = await client.callTool({
      name: 'get_dashboard_summary',
      arguments: {},
    });
    const [content] = res.content as { text: string }[];
    expect(content.text).toMatch(/Output truncated/);
    expect(content.text.length).toBeLessThan(1200);
  });

  it('callTool distingue los errores inesperados', async () => {
    const { client: api } = clientWith();
    const boom = {
      ...TOOLS[0],
      run: async () => {
        throw new Error('roto');
      },
    };
    await expect(callTool(boom, api, {}, 1000)).resolves.toMatchObject({
      isError: true,
      content: [
        {
          text: expect.stringMatching(/Unexpected error in list_assets: roto/),
        },
      ],
    });
    const apiError = {
      ...TOOLS[0],
      run: async () => Promise.reject(new InfraWardApiError('x', 500)),
    };
    await expect(callTool(apiError, api, {}, 1000)).resolves.toMatchObject({
      content: [{ text: 'x' }],
    });
  });
});
