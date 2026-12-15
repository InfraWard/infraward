import type { INestApplication } from '@nestjs/common';
import { getQueueToken } from '@nestjs/bullmq';
import type { Queue } from 'bullmq';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { QUEUE_NAMES, type QueueName } from '@infraward/shared-types';

const WORKER_MAIN = resolve(
  import.meta.dirname,
  '../../../worker/dist/main.js',
);

/**
 * Colas de trabajo (todas menos `system`, donde siempre puede haber un recálculo de prioridades
 * retrasado): las que se esperan vacías al terminar una cadena de jobs.
 */
export const WORK_QUEUES: readonly QueueName[] = Object.values(QUEUE_NAMES).filter(
  (q) => q !== QUEUE_NAMES.system,
);

/** Variables que el worker comparte con la API (las deja prepareEnv en process.env). */
const SHARED_ENV = [
  'NODE_ENV',
  'REDIS_HOST',
  'REDIS_PORT',
  'REDIS_DB',
  'DATABASE_HOST',
  'DATABASE_PORT',
  'DATABASE_USER',
  'DATABASE_PASSWORD',
  'DATABASE_NAME',
  'SECRETS_PROVIDERS',
  'SECRETS_LOCAL_MASTER_KEY_FILE',
  'SECRETS_LOCAL_MASTER_KEY',
];

export interface TestWorker {
  child: ChildProcess;
  output: string[];
}

/** Lanza el worker compilado como proceso aparte, con el mismo Redis, BD y clave que la API. */
export async function startWorker(
  extra: Record<string, string> = {},
): Promise<TestWorker> {
  if (!existsSync(WORKER_MAIN)) {
    throw new Error(
      `No existe ${WORKER_MAIN}: compila antes el worker (pnpm --filter @infraward/worker build)`,
    );
  }
  // Sin re-evaluación ni reconciliación periódicas (con `every`, BullMQ las lanzaría al
  // arrancar): cada test las pide.
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    SBOM_REEVALUATE_INTERVAL: '0',
    RECONCILE_TICK: '0',
    // Sin descargas reales de KEV ni EPSS (los e2e que las prueban apuntan a un servidor falso).
    VULN_INTEL_INTERVAL: '0',
    // Sin la muestra diaria: su job scheduler deja un job retrasado en `system` y los e2e que
    // esperan colas vacías no acabarían (el de paneles la activa).
    METRICS_SAMPLE_INTERVAL: '0',
    KEV_URL: '',
    EPSS_URL: '',
    // Ni la vigilancia de CVEs de OSV (el e2e que la prueba apunta a un servidor falso).
    CVE_WATCH_OSV_URL: '',
    // stopWorker espera 10 s antes de matarlo: un job en curso vuelve a la cola antes.
    WORKER_SHUTDOWN_GRACE: '5',
  };
  for (const name of SHARED_ENV) env[name] = process.env[name] ?? '';
  const child = spawn(process.execPath, [WORKER_MAIN], {
    env: { ...env, ...extra },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const output: string[] = [];
  child.stdout!.on('data', (d: Buffer) => output.push(d.toString()));
  child.stderr!.on('data', (d: Buffer) => output.push(d.toString()));
  await waitFor(
    () => output.join('').includes('Worker ready'),
    30_000,
    () => `el worker no arrancó:\n${output.join('')}`,
  );
  return { child, output };
}

/**
 * Para el proceso con SIGTERM y, si no ha salido en `killAfterMs`, con SIGKILL. Vuelve cuando ha
 * terminado y su salida está entera: `exit` puede llegar antes que las últimas líneas de stdout,
 * así que se espera también a `close` (con un tope, por si un hijo suyo heredó la tubería).
 * `killed` dice si hizo falta el SIGKILL (`child.signalCode` no se actualiza hasta que llega
 * `exit`, así que mirarlo justo después de `kill()` no sirve).
 */
export async function stopWorker(
  worker: TestWorker | undefined,
  { killAfterMs = 10_000 }: { killAfterMs?: number } = {},
): Promise<{ killed: boolean; elapsedMs: number }> {
  const started = Date.now();
  if (!worker || hasExited(worker.child)) return { killed: false, elapsedMs: 0 };
  const exited = new Promise<void>((done) => worker.child.once('exit', () => done()));
  const closed = new Promise<void>((done) => worker.child.once('close', () => done()));
  worker.child.kill('SIGTERM');
  let killed = false;
  const timeout = new AbortController();
  const expired = sleep(killAfterMs, 'expired' as const, { signal: timeout.signal }).catch(
    () => undefined,
  );
  if ((await Promise.race([exited, expired])) === 'expired' && !hasExited(worker.child)) {
    killed = true;
    worker.child.kill('SIGKILL');
    await exited;
  }
  timeout.abort();
  await Promise.race([closed, sleep(2_000)]);
  return { killed, elapsedMs: Date.now() - started };
}

function hasExited(child: ChildProcess): boolean {
  return child.exitCode !== null || child.signalCode !== null;
}

export async function waitFor(
  condition: () => boolean | Promise<boolean>,
  timeoutMs: number,
  describe: () => string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await condition())) {
    if (Date.now() > deadline) throw new Error(`Timeout: ${describe()}`);
    await sleep(100);
  }
}

/**
 * Espera a que el worker haya calculado la prioridad de todos los findings abiertos o aceptados
 * (`findings.prioritize`, que va unos segundos después de cada escaneo o recolección).
 */
export async function waitPrioritized(
  db: { query: (sql: string) => Promise<unknown> },
  timeoutMs = 20_000,
): Promise<void> {
  await waitFor(
    async () => {
      const [row] = (await db.query(
        `SELECT count(*)::int AS n FROM findings
          WHERE status IN ('open', 'accepted') AND priority IS NULL`,
      )) as { n: number }[];
      return row!.n === 0;
    },
    timeoutMs,
    () => 'findings sin prioridad',
  );
  // Y que no quede ninguno a punto de recalcularse (otra pasada en cola).
  await sleep(4000);
}

/**
 * Espera a que las colas no tengan nada pendiente ni en curso y a que el historial lo refleje.
 *
 * BullMQ da un job por terminado antes de que el `JobRunTracker` del worker pase su fila de
 * `job_runs` a `completed`/`failed` (lo hace al recibir el evento, un poco después). Leer la
 * Actividad, el panel o `/jobs?…` justo tras vaciarse las colas puede ver aún `active`: por eso
 * se esperan las dos cosas, de las colas indicadas (por defecto, todas menos `system`).
 */
export async function settle(
  app: Pick<INestApplication, 'get'>,
  db: { query: (sql: string, params?: unknown[]) => Promise<unknown> },
  {
    queues = [...WORK_QUEUES],
    worker,
    timeoutMs = 30_000,
  }: { queues?: QueueName[]; worker?: TestWorker; timeoutMs?: number } = {},
): Promise<void> {
  const bull = queues.map((name) => app.get<Queue>(getQueueToken(name)));
  let busy: Record<string, unknown> = {};
  await waitFor(
    async () => {
      for (const queue of bull) {
        const counts = await queue.getJobCounts(
          'waiting',
          'active',
          'delayed',
          'prioritized',
        );
        if (Object.values(counts).some((n) => n > 0)) {
          busy = { queue: queue.name, ...counts };
          return false;
        }
      }
      return true;
    },
    timeoutMs,
    () => `colas sin vaciar: ${JSON.stringify(busy)}\n${worker?.output.join('') ?? ''}`,
  );
  let pending: unknown[] = [];
  await waitFor(
    async () => {
      pending = (await db.query(
        `SELECT id, name, state FROM job_runs
          WHERE state IN ('queued', 'active') AND queue = ANY($1)`,
        [queues],
      )) as unknown[];
      return pending.length === 0;
    },
    timeoutMs,
    () =>
      `job_runs sin terminar: ${JSON.stringify(pending)}\n${worker?.output.join('') ?? ''}`,
  );
}
