import {
  ASSET_STATUSES,
  ASSET_TYPES,
  DASHBOARD_WIDGETS,
  FINDING_STATUSES,
  JOB_NAMES,
  JOB_RUN_ORIGINS,
  JOB_RUN_STATE_FILTERS,
  PRIORITY_BANDS,
  SEVERITIES,
  VULNERABILITY_ID_PATTERN,
  type Asset,
  type Page,
} from '@infraward/shared-types';
import { z } from 'zod';
import { segment, type InfraWardClient, type Query } from './client.js';
import { pageResult } from './format.js';

/** Herramientas: todas son GET sobre la API, sin efectos (`readOnlyHint`). */
export interface ToolDefinition<Shape extends z.ZodRawShape = z.ZodRawShape> {
  name: string;
  title: string;
  description: string;
  inputSchema: Shape;
  run: (
    client: InfraWardClient,
    args: z.infer<z.ZodObject<Shape>>,
  ) => Promise<unknown>;
}

function tool<Shape extends z.ZodRawShape>(
  def: ToolDefinition<Shape>,
): ToolDefinition {
  return def as unknown as ToolDefinition;
}

/** Página por defecto de las herramientas (la API admite hasta 200; el modelo, mejor menos). */
export const DEFAULT_LIMIT = 20;
export const MAX_LIMIT = 100;

const uuid = (what: string) => z.uuid().describe(`${what} (UUID)`);
const limit = z
  .number()
  .int()
  .min(1)
  .max(MAX_LIMIT)
  .optional()
  .describe(`Page size (default ${DEFAULT_LIMIT}, max ${MAX_LIMIT})`);
const offset = z
  .number()
  .int()
  .min(0)
  .optional()
  .describe('Items to skip (use "nextOffset" from the previous page)');
const projectId = uuid(
  'Only what belongs to this project, inherited included',
).optional();

function paging(args: { limit?: number; offset?: number }) {
  return { limit: args.limit ?? DEFAULT_LIMIT, offset: args.offset ?? 0 };
}

/** Filtros de findings comunes a la lista global y a la de un asset (`FindingListQuery`). */
const findingFilters = {
  status: z
    .enum(FINDING_STATUSES)
    .optional()
    .describe(
      'Finding status (default: every status; "open" for what still needs work)',
    ),
  minSeverity: z
    .enum(SEVERITIES)
    .optional()
    .describe('Minimum severity: this and worse'),
  severity: z.enum(SEVERITIES).optional().describe('Exact severity'),
  minPriority: z
    .enum(PRIORITY_BANDS)
    .optional()
    .describe(
      'Minimum InfraWard priority band (context-aware: KEV, EPSS, exposure, use)',
    ),
  fixable: z
    .boolean()
    .optional()
    .describe('true: only findings with a fixed version available'),
  kev: z
    .boolean()
    .optional()
    .describe("true: only CVEs in CISA's Known Exploited catalog"),
  minEpss: z
    .number()
    .min(0)
    .max(1)
    .optional()
    .describe('Minimum EPSS score (0–1)'),
  exposure: z
    .enum(['public', 'any'])
    .optional()
    .describe(
      '"public": assets serving a public name; "any": exposed in any way',
    ),
  q: z
    .string()
    .max(255)
    .optional()
    .describe('Free text: CVE id prefix or package name substring'),
  sort: z
    .enum(['priority', 'severity'])
    .optional()
    .describe('Order (default priority)'),
};

type FindingFilterArgs = {
  [K in keyof typeof findingFilters]?: z.infer<(typeof findingFilters)[K]>;
};

function findingQuery(args: FindingFilterArgs): Query {
  return {
    status: args.status,
    minSeverity: args.minSeverity,
    severity: args.severity,
    minPriority: args.minPriority,
    fixable: args.fixable,
    kev: args.kev,
    minEpss: args.minEpss,
    exposure: args.exposure,
    q: args.q,
    sort: args.sort,
  };
}

/** Lo esencial de un asset para las listas (los facts completos, con `get_asset`). */
function assetListItem(asset: Asset, includeFacts: boolean) {
  return {
    id: asset.id,
    type: asset.type,
    name: asset.name,
    displayName: asset.displayName,
    discoveredName: asset.discoveredName,
    status: asset.status,
    roles: asset.roles,
    tags: asset.tags,
    projects: asset.projects,
    naturalKey: asset.naturalKey,
    missingSince: asset.missingSince,
    updatedAt: asset.updatedAt,
    ...(includeFacts ? { facts: asset.facts } : {}),
  };
}

const EXPIRATION_LIMITS = (() => {
  const spec = DASHBOARD_WIDGETS.expirations.options['limit'];
  return spec && spec.kind !== 'number'
    ? spec.choices.map((c) => Number(c.value))
    : [10];
})();

export const TOOLS: ToolDefinition[] = [
  tool({
    name: 'list_assets',
    title: 'List assets',
    description:
      'List and search the InfraWard inventory: servers, VMs, LXC containers, Docker/Podman ' +
      'containers, images, domains, DNS records, certificates, databases and more. Filter by type, ' +
      'status, tag, role, project, name or facts. Returns a summary per asset (use get_asset for ' +
      'the full detail) and paging info ("total", "nextOffset"). GET /assets.',
    inputSchema: {
      type: z.enum(ASSET_TYPES).optional().describe('Asset type'),
      status: z
        .enum(ASSET_STATUSES)
        .optional()
        .describe(
          'Lifecycle status (default: any; "retired" assets are included unless filtered)',
        ),
      q: z
        .string()
        .max(255)
        .optional()
        .describe(
          'Display or discovered name containing this text (case-insensitive)',
        ),
      tag: z.string().max(100).optional().describe('Exact tag'),
      role: z
        .string()
        .max(100)
        .optional()
        .describe('Exact role (e.g. "proxmox", "docker_host")'),
      projectId,
      facts: z
        .record(z.string(), z.unknown())
        .optional()
        .describe(
          'JSON object the facts must contain (PostgreSQL @>), e.g. {"os":{"family":"Debian"}}',
        ),
      includeFacts: z
        .boolean()
        .optional()
        .describe(
          "Also return each asset's collected facts (large; default false)",
        ),
      limit,
      offset,
    },
    run: async (client, args) => {
      const page = paging(args);
      const res = await client.get<Page<Asset>>('/assets', {
        type: args.type,
        status: args.status,
        q: args.q,
        tag: args.tag,
        role: args.role,
        projectId: args.projectId,
        facts: args.facts ? JSON.stringify(args.facts) : undefined,
        ...page,
      });
      return pageResult(res, page.offset, (a) =>
        assetListItem(a, args.includeFacts ?? false),
      );
    },
  }),
  tool({
    name: 'get_asset',
    title: 'Get asset',
    description:
      'Full detail of one asset: type, status, names, tags, roles, projects, collected facts ' +
      '(OS, packages summary, network, services…), connection, effective inventory policy and ' +
      'duplicates. Secret references are left out. GET /assets/{id}.',
    inputSchema: { id: uuid('Asset id') },
    run: async (client, args) => {
      // Las credenciales son referencias `secret://…`: no le sirven al modelo.
      const asset: Partial<Asset> = await client.get<Asset>(
        `/assets/${segment(args.id)}`,
      );
      delete asset.credentials;
      return asset;
    },
  }),
  tool({
    name: 'get_asset_relations',
    title: 'Get asset relations',
    description:
      'Relations of an asset in both directions: parent and children ("contains"), images a ' +
      'container runs ("instance_of"), DNS records pointing to it, volumes, networks… ' +
      'GET /assets/{id}/relations.',
    inputSchema: { id: uuid('Asset id') },
    run: (client, args) => client.get(`/assets/${segment(args.id)}/relations`),
  }),
  tool({
    name: 'get_asset_vulnerabilities',
    title: 'Get asset vulnerabilities',
    description:
      'Vulnerabilities (CVEs) found on one asset by Trivy, one row per CVE with its packages, ' +
      'severity, priority, fixed versions and status. For a container, those of its image. ' +
      'GET /assets/{id}/vulnerabilities.',
    inputSchema: { id: uuid('Asset id'), ...findingFilters, limit, offset },
    run: async (client, args) => {
      const page = paging(args);
      const res = await client.get<Page<unknown>>(
        `/assets/${segment(args.id)}/vulnerabilities`,
        { ...findingQuery(args), ...page },
      );
      return { ...res, ...pageResult(res, page.offset) };
    },
  }),
  tool({
    name: 'get_asset_domains',
    title: 'Get asset domains',
    description:
      'Domains and DNS records that point to or are served by an asset. GET /assets/{id}/domains.',
    inputSchema: { id: uuid('Asset id') },
    run: (client, args) => client.get(`/assets/${segment(args.id)}/domains`),
  }),
  tool({
    name: 'list_vulnerabilities',
    title: 'List vulnerabilities',
    description:
      'Vulnerabilities across the whole inventory (retired assets excluded), one row per CVE ' +
      'with its highest severity, priority, affected packages, images and containers. By default ' +
      'noise (kernels not running, no fix planned) and assets with scanning disabled are left ' +
      'out, as in the web app. GET /vulnerabilities.',
    inputSchema: {
      ...findingFilters,
      projectId,
      includeNoise: z
        .boolean()
        .optional()
        .describe('Also include noise (kernels not running, no fix planned)'),
      limit,
      offset,
    },
    run: async (client, args) => {
      const page = paging(args);
      const res = await client.get<Page<unknown>>('/vulnerabilities', {
        ...findingQuery(args),
        projectId: args.projectId,
        includeNoise: args.includeNoise,
        ...page,
      });
      return { ...res, ...pageResult(res, page.offset) };
    },
  }),
  tool({
    name: 'get_vulnerability',
    title: 'Get vulnerability',
    description:
      'One vulnerability (e.g. CVE-2024-3094): description and references from the Trivy DB, ' +
      'severity, fixed versions, KEV/EPSS, and the tree of affected assets with packages, ' +
      'exposed ports and suggested action. GET /vulnerabilities/{id}.',
    inputSchema: {
      id: z
        .string()
        .regex(VULNERABILITY_ID_PATTERN)
        .describe('Vulnerability id, e.g. CVE-2024-3094 or GHSA-…'),
    },
    run: (client, args) => client.get(`/vulnerabilities/${segment(args.id)}`),
  }),
  tool({
    name: 'get_dashboard_summary',
    title: 'Get dashboard summary',
    description:
      'Home dashboard summary: assets by type, pending enrollments, CRITICAL/HIGH ' +
      'vulnerabilities with a fix, warnings (outdated sudoers, partial collections, failed runs) ' +
      'and recent activity. GET /dashboard.',
    inputSchema: { projectId },
    run: (client, args) =>
      client.get('/dashboard', { projectId: args.projectId }),
  }),
  tool({
    name: 'list_expirations',
    title: 'List expirations',
    description:
      'Domains and TLS certificates that expire soonest. GET /dashboard/widgets/expirations.',
    inputSchema: {
      kinds: z
        .array(z.enum(['domain', 'certificate']))
        .optional()
        .describe('What to include (default both)'),
      horizonDays: z
        .number()
        .int()
        .min(1)
        .max(730)
        .optional()
        .describe('Only what expires within this many days'),
      limit: z
        .number()
        .int()
        .refine((n) => EXPIRATION_LIMITS.includes(n), {
          message: `limit must be one of ${EXPIRATION_LIMITS.join(', ')}`,
        })
        .optional()
        .describe(
          `How many (one of ${EXPIRATION_LIMITS.join(', ')}; default 10)`,
        ),
      projectId,
    },
    run: (client, args) =>
      client.get('/dashboard/widgets/expirations', {
        kinds: args.kinds,
        horizonDays: args.horizonDays,
        limit: args.limit,
        projectId: args.projectId,
      }),
  }),
  tool({
    name: 'list_projects',
    title: 'List projects',
    description:
      'Projects (groups of assets) with their asset and vulnerability counts. GET /projects.',
    inputSchema: {},
    run: (client) => client.get('/projects'),
  }),
  tool({
    name: 'get_project',
    title: 'Get project',
    description:
      'One project with its counts and members (assets, tags and rules that belong to it). GET /projects/{id}.',
    inputSchema: { id: uuid('Project id') },
    run: (client, args) => client.get(`/projects/${segment(args.id)}`),
  }),
  tool({
    name: 'list_tags',
    title: 'List tags',
    description: 'Tags in use across the inventory. GET /tags.',
    inputSchema: {},
    run: (client) => client.get('/tags'),
  }),
  tool({
    name: 'list_notifications',
    title: 'List notifications',
    description:
      "In-app alerts of the token's user, newest first: new critical exposed CVEs, expiring " +
      'certificates and domains, failed runs, assets gone missing… Reading them does not mark ' +
      'them as read. GET /notifications.',
    inputSchema: { limit, offset },
    run: async (client, args) => {
      const page = paging(args);
      const res = await client.get<Page<unknown>>('/notifications', page);
      return { ...res, ...pageResult(res, page.offset) };
    },
  }),
  tool({
    name: 'list_job_runs',
    title: 'List job runs',
    description:
      'History of collections, discoveries, scans and other background jobs, newest first, with ' +
      'their state and error. GET /jobs.',
    inputSchema: {
      assetId: uuid(
        'Only runs of this asset (and of its image, for a container)',
      ).optional(),
      state: z
        .enum(JOB_RUN_STATE_FILTERS)
        .optional()
        .describe('"running": queued or active'),
      name: z
        .enum(Object.values(JOB_NAMES) as [string, ...string[]])
        .optional()
        .describe('Job type'),
      origin: z.enum(JOB_RUN_ORIGINS).optional().describe('What launched it'),
      limit,
      offset,
    },
    run: async (client, args) => {
      const page = paging(args);
      const res = await client.get<Page<unknown>>('/jobs', {
        assetId: args.assetId,
        state: args.state,
        name: args.name,
        origin: args.origin,
        ...page,
      });
      return { ...res, ...pageResult(res, page.offset) };
    },
  }),
];
