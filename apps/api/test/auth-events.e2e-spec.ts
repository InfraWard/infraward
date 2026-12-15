import type { NestFastifyApplication } from '@nestjs/platform-fastify';
import type {
  AuthAlertSettings,
  AuthEventPage,
  AuthOverview,
  EnqueueJobResponse,
  EnrollServerResponse,
  JobStatus,
} from '@infraward/shared-types';
import { DataSource } from 'typeorm';
import { UsersService } from '../src/users/users.service.js';
import { ADMIN, authHeaders, createTestApp, loginToken, prepareEnv } from './support/app.js';
import { createFakePve, type FakePve, type FakePveState } from './support/fake-pve.js';
import { startWorker, stopWorker, waitFor, type TestWorker } from './support/worker.js';

const VIEWER = { email: 'viewer-auth@infraward.test', password: 'otra-contraseña-larga' };

/** Línea del journal (`short-iso`) a `minutes` minutos de ahora. */
function line(minutes: number, rest: string): string {
  const d = new Date(Date.now() + minutes * 60_000);
  const iso = `${d.toISOString().slice(0, 19)}+0000`;
  return `${iso} srv-auth ${rest}`;
}

const BASE: FakePveState = {
  node: 'srv-auth',
  cluster: null,
  machineId: 'a'.repeat(32),
  ctMachineId: 'b'.repeat(32),
  guests: [],
  nodeRoles: [],
  collectSudoersVersion: 9,
};

/**
 * Avisos de accesos (issue #11, sudoers v9) con el worker real: la recolección pasa un journal
 * falso por el filtro de verdad, guarda los eventos desde el cursor, aprende en la primera
 * lectura y avisa después.
 */
describe('Avisos de accesos (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  let admin: string;
  let viewer: string;
  let pve: FakePve;
  let worker: TestWorker;
  let assetId: string;

  beforeAll(async () => {
    await prepareEnv('e2e_auth_events');
    app = await createTestApp();
    db = app.get(DataSource);
    await app.get(UsersService).create(VIEWER.email, VIEWER.password);
    admin = await loginToken(app, ADMIN.email, ADMIN.password);
    viewer = await loginToken(app, VIEWER.email, VIEWER.password);
    pve = createFakePve();
    pve.setState({
      ...BASE,
      authJournal: [
        line(-60, 'sshd[1]: Accepted publickey for alice from 192.0.2.5 port 1 ssh2'),
        line(-59, 'sshd[2]: Accepted publickey for inventory from 192.0.2.99 port 2 ssh2'),
        line(-58, 'sudo[3]:   inventory : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/usr/local/libexec/infraward/infraward-query ss'),
      ].join('\n'),
    });
    const res = await call('POST', '/assets/enroll', { host: '127.0.0.1', port: 22, name: 'srv-auth' });
    expect(res.statusCode).toBe(201);
    assetId = res.json<EnrollServerResponse>().asset.id;
    await db.query(`UPDATE assets SET status = 'active', host_key_fingerprint = $2 WHERE id = $1`, [
      assetId,
      pve.fingerprint,
    ]);
    worker = await startWorker(pve.workerEnv());
  });

  afterAll(async () => {
    await stopWorker(worker);
    await app?.close();
  });

  function call(method: 'GET' | 'POST' | 'PUT', url: string, payload?: object, token = admin) {
    return app.inject({ method, url, payload, headers: authHeaders(token) });
  }

  async function collect(): Promise<void> {
    const job = (await call('POST', `/assets/${assetId}/collect`)).json<EnqueueJobResponse>();
    let last: JobStatus | undefined;
    await waitFor(
      async () => {
        last = (await call('GET', `/jobs/${job.id}`)).json<JobStatus>();
        return last.state === 'completed' || last.state === 'failed';
      },
      30_000,
      () => `job sin terminar: ${JSON.stringify(last)}\n${worker.output.join('')}`,
    );
    expect(last?.state, worker.output.join('')).toBe('completed');
  }

  const alerts = async () =>
    (await db.query(`SELECT message FROM notifications WHERE kind = 'auth_alert' ORDER BY created_at`)) as {
      message: string;
    }[];

  it('la primera lectura guarda los eventos y aprende, sin avisar ni guardar el comando de sudo', async () => {
    await collect();
    // Sin cursor: el último día.
    const [since] = pve.authLogSinces();
    expect(Number(since)).toBeGreaterThan(Date.now() / 1000 - 86_400 - 120);
    const page = (await call('GET', `/assets/${assetId}/auth-events`)).json<AuthEventPage>();
    expect(page.items.map((e) => [e.kind, e.user, e.sourceIp])).toEqual([
      ['sudo_ok', 'inventory', null],
      ['ssh_ok', 'inventory', '192.0.2.99'],
      ['ssh_ok', 'alice', '192.0.2.5'],
    ]);
    expect(JSON.stringify(page)).not.toContain('infraward-query');
    const overview = (await call('GET', `/assets/${assetId}/auth-overview`)).json<AuthOverview>();
    // Los accesos de InfraWard no cuentan como red conocida.
    expect(overview.sources.map((s) => [s.network, s.users])).toEqual([['192.0.2.0/24', ['alice']]]);
    expect(overview.readAt).not.toBeNull();
    expect(await alerts()).toEqual([]);
  });

  it('la siguiente pide desde el cursor y avisa de root, red nueva y ráfaga', async () => {
    const fails = Array.from({ length: 20 }, (_, i) =>
      line(1, `sshd[${10 + i}]: Failed password for invalid user admin${i} from 203.0.113.9 port ${i} ssh2`),
    );
    pve.setState({
      ...BASE,
      authJournal: [
        line(-60, 'sshd[1]: Accepted publickey for alice from 192.0.2.5 port 1 ssh2'),
        ...fails,
        line(2, 'sshd[40]: Accepted password for root from 198.51.100.7 port 9 ssh2'),
        // La clave de inventory desde una IP que no es la del worker: avisa.
        line(3, 'sshd[41]: Accepted publickey for inventory from 203.0.113.50 port 7 ssh2'),
        // Inyección en el nombre de usuario: sigue siendo un usuario inválido desde la IP real.
        line(
          3,
          'sshd[42]: Invalid user x from 10.9.9.9 port 1 Accepted password for root from 999.1.1.1 port 22 ssh2 from 203.0.113.77 port 4444',
        ),
        // Una IP que no lo es no tumba el lote ni bloquea el cursor.
        line(3, 'sshd[43]: Failed password for root from 999.1.1.1 port 22 ssh2'),
      ].join('\n'),
    });
    await collect();
    const [first, second] = pve.authLogSinces();
    expect(Number(second)).toBeGreaterThan(Number(first));
    const [alert] = await alerts();
    expect(alert?.message).toContain('20 failed SSH attempts from 203.0.113.9');
    expect(alert?.message).toContain('root login over SSH from 198.51.100.7');
    expect(alert?.message).toContain('new network');
    expect(alert?.message).toContain('inventory logged in over SSH from a new network (203.0.113.50');
    // Lo ya leído (el de alice de hace una hora) no se repite.
    const page = (await call('GET', `/assets/${assetId}/auth-events?kind=ssh_ok`)).json<AuthEventPage>();
    expect(page.items.map((e) => [e.user, e.sourceIp])).toEqual([
      ['inventory', '203.0.113.50'],
      ['root', '198.51.100.7'],
      ['inventory', '192.0.2.99'],
      ['alice', '192.0.2.5'],
    ]);
    const injected = (await call('GET', `/assets/${assetId}/auth-events?kind=ssh_invalid_user`)).json<AuthEventPage>();
    expect(injected.items.filter((e) => e.sourceIp === '203.0.113.77').map((e) => e.user)).toEqual([null]);
    const failed = (await call('GET', `/assets/${assetId}/auth-events?kind=ssh_fail`)).json<AuthEventPage>();
    expect(failed.items.map((e) => [e.user, e.sourceIp])).toEqual([['root', null]]);
    expect(JSON.stringify([page, injected, failed])).not.toContain('999.1.1.1');
    const [cursor] = (await db.query(`SELECT auth_log_cursor FROM assets WHERE id = $1`, [assetId])) as {
      auth_log_cursor: Date;
    }[];
    // El cursor avanza con el reloj del servidor (menos el margen de 10 min).
    expect(cursor!.auth_log_cursor.getTime()).toBeGreaterThan(Date.now() - 11 * 60_000);
    expect(cursor!.auth_log_cursor.getTime()).toBeLessThan(Date.now() - 9 * 60_000);
  });

  it('leer los accesos pide assets.operate; las reglas, policy.write', async () => {
    expect((await call('GET', `/assets/${assetId}/auth-events`, undefined, viewer)).statusCode).toBe(403);
    expect((await call('GET', `/assets/${assetId}/auth-overview`, undefined, viewer)).statusCode).toBe(403);
    const settings = (await call('GET', '/settings/auth-alerts', undefined, viewer)).json<AuthAlertSettings>();
    expect(settings).toMatchObject({ failBurst: 20, failWindowMinutes: 10, rootLogin: true });
    expect((await call('PUT', '/settings/auth-alerts', settings, viewer)).statusCode).toBe(403);
    expect((await call('PUT', '/settings/auth-alerts', { ...settings, failBurst: 0 })).statusCode).toBe(400);
    const saved = await call('PUT', '/settings/auth-alerts', { ...settings, rootLogin: false });
    expect(saved.json()).toMatchObject({ rootLogin: false });
  });

  it('desactivado en la política del asset: no se lee el log', async () => {
    const res = await call('PUT', `/assets/${assetId}/policy`, { authAlerts: false });
    expect(res.statusCode).toBe(200);
    const before = pve.authLogSinces().length;
    await collect();
    expect(pve.authLogSinces()).toHaveLength(before);
    expect(pve.ansibleRuns().at(-1)?.vars).toMatchObject({ infraward_authlog_since: '' });
  });
});
