import type { NestFastifyApplication } from '@nestjs/platform-fastify';
import type {
  Asset,
  AuditPage,
  ConnectionChangeResponse,
  EnrollServerResponse,
  MergeDuplicateResponse,
} from '@infraward/shared-types';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DataSource } from 'typeorm';
import { UsersService } from '../src/users/users.service.js';
import { ADMIN, authHeaders, createTestApp, enableTotp, loginToken, prepareEnv } from './support/app.js';
import { startWorker, stopWorker, type TestWorker } from './support/worker.js';

const EDITOR = { email: 'editor-conn@infraward.test', password: 'otra-contraseña-larga' };

/** Host key ed25519 falsa (blob y huella como `ssh-keygen -lf`). */
function hostKey(): { line: string; fingerprint: string } {
  const type = 'ssh-ed25519';
  const len = (n: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  const blob = Buffer.concat([len(type.length), Buffer.from(type), len(32), randomBytes(32)]).toString('base64');
  const digest = createHash('sha256').update(Buffer.from(blob, 'base64')).digest('base64');
  return { line: `${type} ${blob}`, fingerprint: `SHA256:${digest.replace(/=+$/, '')}` };
}

/**
 * Cambio de dirección y unión de duplicados (issue #9) con el worker real
 * y un `ssh-keyscan` falso que responde según la dirección: la misma máquina en `192.0.2.20`,
 * otra en `192.0.2.66` y nada en el resto.
 */
describe('Dirección de un servidor (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  let worker: TestWorker | undefined;
  let admin: string;
  let editor: string;
  let server: Asset;
  const same = hostKey();
  const other = hostKey();

  beforeAll(async () => {
    await prepareEnv('e2e_asset_connection');
    app = await createTestApp();
    db = app.get(DataSource);
    await app.get(UsersService).create(EDITOR.email, EDITOR.password, 'editor');
    admin = await loginToken(app, ADMIN.email, ADMIN.password);
    editor = await loginToken(app, EDITOR.email, EDITOR.password);
    // Unir duplicados pide reautenticación reciente, y esta, verificación en dos pasos.
    await enableTotp(app, EDITOR.email, editor);
    editor = await loginToken(app, EDITOR.email, EDITOR.password);

    const bin = mkdtempSync(join(tmpdir(), 'infraward-keyscan-'));
    const keys = { '192.0.2.10': same.line, '192.0.2.20': same.line, '192.0.2.66': other.line };
    writeFileSync(
      join(bin, 'ssh-keyscan'),
      `#!${process.execPath}\nconst keys = ${JSON.stringify(keys)};\nconst host = process.argv.at(-1);\nif (keys[host]) process.stdout.write(host + ' ' + keys[host] + '\\n');\n`,
    );
    chmodSync(join(bin, 'ssh-keyscan'), 0o755);
    // Sin recolecciones de verdad: el ansible falso no existe y fallan (no importa aquí).
    worker = await startWorker({
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      SSH_CONNECT_TIMEOUT: '2',
    });

    const res = await call('POST', '/assets/enroll', { host: '192.0.2.10' });
    expect(res.statusCode).toBe(201);
    server = res.json<EnrollServerResponse>().asset;
    await db.query(
      `UPDATE assets SET status = 'active', host_key_fingerprint = $2 WHERE id = $1`,
      [server.id, same.fingerprint],
    );
  });

  afterAll(async () => {
    await stopWorker(worker);
    await app?.close();
  });

  function call(method: 'GET' | 'POST' | 'PATCH', url: string, payload?: object, token = admin) {
    return app.inject({ method, url, payload, headers: authHeaders(token) });
  }

  const load = async (id: string) => (await call('GET', `/assets/${id}`)).json<Asset>();

  it('valida la dirección con las reglas del alta', async () => {
    for (const body of [{ host: '-oProxyCommand=x' }, { host: 'a b' }, { port: 0 }, { port: 70000 }, { user: 'root' }])
      expect((await call('PATCH', `/assets/${server.id}/connection`, body)).statusCode).toBe(400);
    expect((await call('PATCH', `/assets/${server.id}/connection`, { host: '192.0.2.10' })).statusCode).toBe(400);
  });

  it('pide reautenticación reciente', async () => {
    await db.query(
      `UPDATE user_sessions SET reauthenticated_at = now() - interval '1 hour' WHERE csrf_token = $1`,
      [admin.split(' ')[1]],
    );
    const res = await call('PATCH', `/assets/${server.id}/connection`, { host: '192.0.2.20' });
    expect(res.statusCode).toBe(403);
    expect(res.json()).toMatchObject({ code: 'recent_auth_required', action: 'asset.connection_change' });
    admin = await loginToken(app, ADMIN.email, ADMIN.password);
  });

  it('otra máquina en la dirección nueva: 409 y no se guarda nada', async () => {
    const res = await call('PATCH', `/assets/${server.id}/connection`, { host: '192.0.2.66' });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'host_key_mismatch' });
    const down = await call('PATCH', `/assets/${server.id}/connection`, { host: '192.0.2.99' });
    expect(down.json()).toMatchObject({ code: 'unreachable' });
    expect((await load(server.id)).connection?.host).toBe('192.0.2.10');
  });

  it('la misma máquina: guarda, sigue el nombre, encola la recolección y audita', async () => {
    const res = await call('PATCH', `/assets/${server.id}/connection`, { host: '192.0.2.20', port: 22 });
    expect(res.statusCode).toBe(200);
    const body = res.json<ConnectionChangeResponse>();
    expect(body).toMatchObject({
      connection: { host: '192.0.2.20', port: 22, user: 'inventory' },
      previous: { host: '192.0.2.10' },
      hostKeyFingerprint: same.fingerprint,
    });
    expect(body.collectJobId).toEqual(expect.any(String));
    const saved = await load(server.id);
    expect(saved.id).toBe(server.id);
    // Dado de alta sin nombre: se llamaba como la IP antigua.
    expect(saved.discoveredName).toBe('192.0.2.20');
    expect(saved.previousConnection?.host).toBe('192.0.2.10');

    const audit = (
      await call('GET', `/audit?targetId=${server.id}&action=asset.connection_changed`)
    ).json<AuditPage>();
    expect(audit.items.map((e) => [e.outcome, e.details['from'], e.details['to']])).toEqual([
      ['success', '192.0.2.10:22', '192.0.2.20:22'],
      ['failure', '192.0.2.10:22', '192.0.2.99:22'],
      ['failure', '192.0.2.10:22', '192.0.2.66:22'],
    ]);
  });

  it('no hay forma de fijar desde la web una host key leída por red', async () => {
    for (const url of ['scan', 'replace'])
      expect((await call('POST', `/assets/${server.id}/host-key/${url}`, {})).statusCode).toBe(404);
  });

  it('unir un duplicado con otra host key (reinstalado): solo admin y escribiendo el nombre', async () => {
    const before = await load(server.id);
    const res = await call('POST', '/assets/enroll', { host: '192.0.2.66', name: 'reinstalado' });
    const duplicate = res.json<EnrollServerResponse>().asset;
    // Mismo machine-id y la host key que leyó el script en el servidor reinstalado.
    await db.query(
      `UPDATE assets SET status = 'active', host_key_fingerprint = $2, duplicate_of_id = $3 WHERE id = $1`,
      [duplicate.id, other.fingerprint, server.id],
    );
    expect((await load(duplicate.id)).duplicateOfHostKey).toBe(same.fingerprint);
    const url = `/assets/${duplicate.id}/merge-into-original`;

    const byEditor = await call('POST', url, { confirmName: before.name }, editor);
    expect(byEditor.statusCode).toBe(403);
    expect(byEditor.json()).toMatchObject({ code: 'connection.host_key_change_forbidden' });
    for (const body of [{}, { confirmName: 'otro' }]) {
      const wrong = await call('POST', url, body);
      expect(wrong.statusCode).toBe(400);
      expect(wrong.json()).toMatchObject({ code: 'connection.merge_confirm_name_mismatch' });
    }
    // Nada ha cambiado: ni el original ni su clave ni el duplicado.
    const untouched = await load(server.id);
    expect(untouched.connection).toEqual(before.connection);
    expect(untouched.credentials.sshPrivateKey).toBe(before.credentials.sshPrivateKey);
    expect(untouched.hostKeyFingerprint).toBe(same.fingerprint);
    expect((await load(duplicate.id)).status).toBe('active');

    const merged = await call('POST', url, { confirmName: before.name });
    expect(merged.statusCode).toBe(200);
    const original = await load(server.id);
    expect(original.hostKeyFingerprint).toBe(other.fingerprint);
    expect(original.connection?.host).toBe('192.0.2.66');
    expect(original.credentials.sshPrivateKey).toBe(duplicate.credentials.sshPrivateKey);
    const audit = (
      await call('GET', `/audit?targetId=${server.id}&action=asset.duplicate_merged`)
    ).json<AuditPage>();
    expect(audit.items[0]?.details).toMatchObject({
      duplicateId: duplicate.id,
      fingerprint: other.fingerprint,
      fingerprintFrom: same.fingerprint,
      fingerprintTo: other.fingerprint,
      // La clave anterior del original se borra del proveedor.
      previousAccessRemoved: true,
    });
  });

  it('unir un duplicado con la misma host key: basta con assets.write y sin escribir el nombre', async () => {
    const res = await call('POST', '/assets/enroll', { host: '192.0.2.77', name: 'otra-vez' });
    const duplicate = res.json<EnrollServerResponse>().asset;
    await db.query(
      `UPDATE assets SET status = 'active', host_key_fingerprint = $2, duplicate_of_id = $3 WHERE id = $1`,
      [duplicate.id, other.fingerprint, server.id],
    );
    // No es un duplicado: 409.
    expect((await call('POST', `/assets/${server.id}/merge-into-original`)).statusCode).toBe(409);
    // Y el duplicado no puede cambiar de dirección por su cuenta.
    expect((await call('PATCH', `/assets/${duplicate.id}/connection`, { host: '192.0.2.20' })).statusCode).toBe(409);

    const merged = await call('POST', `/assets/${duplicate.id}/merge-into-original`, {}, editor);
    expect(merged.statusCode).toBe(200);
    expect(merged.json<MergeDuplicateResponse>()).toMatchObject({ originalId: server.id, retiredId: duplicate.id });
    const original = await load(server.id);
    expect(original.connection?.host).toBe('192.0.2.77');
    expect(original.credentials.sshPrivateKey).toBe(duplicate.credentials.sshPrivateKey);
    expect(original.hostKeyFingerprint).toBe(other.fingerprint);
    const retired = await load(duplicate.id);
    expect(retired).toMatchObject({ status: 'retired', connection: null, credentials: {} });
  });
});
