import {
  renderUiMessage,
  uiMessage,
} from '@infraward/shared-types';
import { Injectable, Logger } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { assetIps } from '@infraward/connectors';
import { Notification } from '@infraward/domain';
import type {
  AssetConnection,
  ConnectionSuggestion,
  ConnectionSuggestionSource,
} from '@infraward/shared-types';
import { isIP } from 'node:net';
import { DataSource } from 'typeorm';

/** Servidor cuya última recolección falló, conectado por IP fija. */
export interface StalledServer {
  id: string;
  name: string;
  connection: AssetConnection;
  facts: Record<string, unknown>;
  suggestion: ConnectionSuggestion | null;
}

/** Algo del inventario que puede decir dónde está ahora (un CT/VM o un registro DNS). */
export interface AddressCandidate {
  id: string;
  name: string;
  source: ConnectionSuggestionSource;
  /** Para Proxmox: machine-id recogido del CT (las VM no lo tienen). */
  machineId: string | null;
  /** Nombres con los que se le reconoce: el del CT/VM o el del registro DNS (sin punto final). */
  names: string[];
  ips: string[];
}

/**
 * Dirección sugerida para un servidor que ha dejado de responder (issue #9, punto 6): un CT/VM
 * de Proxmox con su machine-id o su hostname, o un registro A/AAAA (sin proxy) con su hostname
 * o su FQDN, que tengan otra IP de la misma familia. Solo se sugiere: el usuario la aplica (con
 * la comprobación de la host key) o no. null si no hay una única candidata clara.
 */
export function pickSuggestion(
  server: StalledServer,
  candidates: readonly AddressCandidate[],
): { host: string; candidate: AddressCandidate } | null {
  const current = server.connection.host;
  const family = isIP(current);
  if (family === 0) return null; // Un nombre DNS ya se resuelve en cada conexión.
  const network = isObj(server.facts.network) ? server.facts.network : {};
  const machineId = typeof server.facts.machineId === 'string' ? server.facts.machineId : null;
  const names = [network.hostname, network.fqdn]
    .filter((n): n is string => typeof n === 'string' && n.length > 0)
    .map((n) => n.toLowerCase());
  const found = new Map<string, AddressCandidate>();
  for (const c of candidates) {
    const same =
      (machineId !== null && c.machineId === machineId) ||
      c.names.some((n) => names.includes(n.toLowerCase().replace(/\.$/, '')));
    if (!same) continue;
    for (const ip of c.ips)
      if (ip !== current && isIP(ip) === family && !found.has(ip)) found.set(ip, c);
  }
  // Varias IPs distintas: no hay forma de saber cuál, mejor no sugerir nada.
  if (found.size !== 1) return null;
  const [[host, candidate]] = [...found];
  return { host, candidate };
}

interface ServerRow {
  id: string;
  name: string;
  connection: AssetConnection;
  facts: Record<string, unknown>;
  connection_suggestion: ConnectionSuggestion | null;
}

interface CandidateRow {
  id: string;
  name: string;
  type: string;
  facts: Record<string, unknown>;
}

/**
 * Busca direcciones nuevas para los servidores con IP fija cuya última recolección falló. Lo
 * llama la comprobación periódica del inventario; un fallo aquí no la hace fallar.
 */
@Injectable()
export class ConnectionSuggester {
  private readonly logger = new Logger(ConnectionSuggester.name);

  constructor(@InjectDataSource() private readonly db: DataSource) {}

  async run(): Promise<number> {
    const servers: ServerRow[] = await this.db.query(
      `SELECT a.id, a.name, a.connection, a.facts, a.connection_suggestion
         FROM assets a
        WHERE a.connection IS NOT NULL AND a.status <> 'retired'
          AND a.duplicate_of_id IS NULL AND a.host_key_fingerprint IS NOT NULL
          AND (SELECT r.state FROM job_runs r
                WHERE r.asset_id = a.id AND r.name = 'asset.collect'
                  AND r.state IN ('completed', 'failed')
                ORDER BY r.created_at DESC LIMIT 1) = 'failed'`,
    );
    const stalled = servers.filter((s) => isIP(s.connection.host) !== 0);
    if (stalled.length === 0) return 0;
    const rows: CandidateRow[] = await this.db.query(
      `SELECT id, name, type, facts FROM assets
        WHERE status <> 'retired'
          AND (type IN ('lxc', 'vm')
               OR (type = 'dns_record' AND facts->'dns'->>'type' IN ('A', 'AAAA')
                   AND COALESCE((facts->'dns'->>'proxied')::boolean, false) = false))`,
    );
    const candidates = rows.map(toCandidate);
    let suggested = 0;
    for (const server of stalled) {
      const pick = pickSuggestion(
        { ...server, suggestion: server.connection_suggestion },
        candidates.filter((c) => c.id !== server.id),
      );
      if (!pick || pick.host === server.connection_suggestion?.host) continue;
      const suggestion: ConnectionSuggestion = {
        host: pick.host,
        source: pick.candidate.source,
        sourceAssetId: pick.candidate.id,
        sourceAssetName: pick.candidate.name,
        suggestedAt: new Date().toISOString(),
      };
      await this.db.transaction(async (m) => {
        const [, affected]: [unknown, number] = await m.query(
          `UPDATE assets SET connection_suggestion = $2::jsonb
            WHERE id = $1 AND connection->>'host' = $3`,
          [server.id, JSON.stringify(suggestion), server.connection.host],
        );
        if (!affected) return;
        const text = uiMessage('messages.connection_suggested', {
          asset: server.name,
          host: server.connection.host,
          via: uiMessage(suggestion.source === 'proxmox' ? 'messages.via_proxmox' : 'messages.via_dns'),
          source: pick.candidate.name,
          newHost: pick.host,
        });
        await m.insert(Notification, {
          kind: 'connection_suggested',
          assetId: server.id,
          assetName: server.name,
          message: renderUiMessage(text),
          text,
          items: [],
          total: 0,
        });
        suggested++;
      });
    }
    if (suggested > 0)
      this.logger.log(`Addresses suggested for ${suggested} unresponsive server(s)`);
    return suggested;
  }
}

function toCandidate(row: CandidateRow): AddressCandidate {
  if (row.type === 'dns_record') {
    const dns = isObj(row.facts.dns) ? row.facts.dns : {};
    const content = typeof dns.content === 'string' ? dns.content : '';
    return {
      id: row.id,
      name: row.name,
      source: 'dns',
      machineId: null,
      names: typeof dns.name === 'string' ? [dns.name] : [],
      ips: isIP(content) ? [content] : [],
    };
  }
  return {
    id: row.id,
    name: row.name,
    source: 'proxmox',
    machineId: typeof row.facts.machineId === 'string' ? row.facts.machineId : null,
    names: [row.name],
    ips: assetIps(row.facts, null),
  };
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
