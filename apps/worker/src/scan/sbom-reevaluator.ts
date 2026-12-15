import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource } from '@nestjs/typeorm';
import { scanEnabledSql } from '@infraward/domain';
import type {
  SbomReevaluateJobData,
  SbomReevaluateJobResult,
} from '@infraward/shared-types';
import type { Job } from 'bullmq';
import { rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { DataSource } from 'typeorm';
import type { EnvironmentVariables } from '../config/env.validation.js';
import { reportProgress } from '../jobs/progress.js';
import {
  applyEvaluation,
  backfillPackageSources,
  loadSbomJson,
  PACKAGES_SCHEMA,
  markEvaluationError,
  type StoredSbom,
} from './sbom-store.js';
import { ScanError } from './scan-errors.js';
import { ScanScheduler } from './scan-scheduler.js';
import { TrivyError } from './trivy-report.js';
import { TrivyRunner } from './trivy-runner.js';
import { makeWorkDir, scanBaseDir } from './work-dirs.js';
import { assertFence } from '../jobs/fence.js';
import { isInterruption, throwIfAborted } from '../jobs/job-context.js';

/**
 * Re-evaluación periódica (`sbom.reevaluate`, DESIGN §9): actualiza la BD de Trivy y evalúa con
 * `trivy sbom` todos los SBOMs guardados de assets no retirados, **sin conectarse a ninguna
 * máquina** (no usa SSH). Sincroniza los findings de cada asset: los nuevos se abren y los que
 * desaparecen pasan a `fixed`. Un SBOM que falla no para al resto. Al final arranca el relleno de
 * SBOMs de las imágenes escaneadas antes de que existieran.
 */
@Injectable()
export class SbomReevaluator {
  private readonly logger = new Logger(SbomReevaluator.name);
  private readonly scanBase: string;
  private readonly timeoutMs: number;

  constructor(
    config: ConfigService<EnvironmentVariables, true>,
    @InjectDataSource() private readonly db: DataSource,
    private readonly trivy: TrivyRunner,
    private readonly scheduler: ScanScheduler,
  ) {
    this.scanBase = scanBaseDir(config);
    this.timeoutMs = config.get('TRIVY_SCAN_TIMEOUT', { infer: true }) * 1000;
  }

  async run(
    job: Job<SbomReevaluateJobData, SbomReevaluateJobResult>,
  ): Promise<SbomReevaluateJobResult> {
    const downloadDb = job.data?.downloadDb === true;
    await reportProgress(
      job,
      2,
      downloadDb
        ? 'Downloading the Trivy database'
        : 'Updating the Trivy database',
    );
    let dbUpdateError: string | null = null;
    try {
      await this.trivy.ensureDb(downloadDb);
    } catch (error) {
      if (!(error instanceof TrivyError)) throw error;
      // Sin red: se evalúa con la BD que haya.
      dbUpdateError = error.message;
      this.logger.warn(`${error.message}: evaluating with the cached database`);
    }
    const dbUpdatedAt = await this.trivy.dbUpdatedAt();
    if (!dbUpdatedAt) {
      const detail = dbUpdateError ? `: ${dbUpdateError}` : '';
      throw new ScanError(`No Trivy database in the cache${detail}`);
    }

    const sboms: {
      id: string;
      asset_id: string;
      content_sha256: string;
      packages_schema: number;
    }[] = await this.db.query(
        `SELECT s.id, s.asset_id, s.content_sha256, s.packages_schema FROM sboms s
           JOIN assets a ON a.id = s.asset_id
          WHERE a.status <> 'retired' AND ${scanEnabledSql('a')}
          ORDER BY s.asset_id`,
      );
    const result: SbomReevaluateJobResult = {
      sboms: sboms.length,
      evaluated: 0,
      superseded: 0,
      failed: 0,
      findingsCreated: 0,
      findingsFixed: 0,
      dbUpdatedAt: dbUpdatedAt.toISOString(),
      dbUpdateError,
      backfillQueued: 0,
    };
    const dir = await makeWorkDir(this.scanBase, 'reevaluate-');
    try {
      for (const [i, row] of sboms.entries()) {
        // Lo que se lanza tras un aborto ya no se mata: el bucle para aquí.
        throwIfAborted();
        const sbom: StoredSbom = {
          id: row.id,
          assetId: row.asset_id,
          contentSha256: row.content_sha256,
        };
        await reportProgress(
          job,
          5 + Math.floor((85 * i) / sboms.length),
          `Evaluating SBOM ${i + 1} of ${sboms.length}`,
        );
        const outcome = await this.evaluate(
          sbom,
          dir,
          dbUpdatedAt,
          row.packages_schema < PACKAGES_SCHEMA,
        );
        if (outcome === 'superseded') result.superseded++;
        else if (outcome === 'failed') result.failed++;
        else {
          result.evaluated++;
          result.findingsCreated += outcome.created;
          result.findingsFixed += outcome.fixed;
        }
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }

    await reportProgress(job, 95, 'Queuing the image SBOM backfill');
    result.backfillQueued = await this.scheduler.startBackfill(job.id);
    const failed = result.failed ? `, ${result.failed} with errors` : '';
    const summary = `${result.evaluated} of ${result.sboms} SBOMs evaluated: ${result.findingsCreated} new findings and ${result.findingsFixed} fixed${failed}`;
    this.logger.log(
      `Re-evaluation: ${summary}; ${result.backfillQueued} backfills queued`,
    );
    await reportProgress(job, 100, summary);
    return result;
  }

  /** Evalúa un SBOM; los errores se anotan en el SBOM y no paran al resto. */
  private async evaluate(
    sbom: StoredSbom,
    dir: string,
    dbUpdatedAt: Date,
    backfill = false,
  ): Promise<{ created: number; fixed: number } | 'superseded' | 'failed'> {
    const file = join(dir, `${sbom.id}.json`);
    try {
      const json = await loadSbomJson(this.db, sbom.id);
      if (json === null) return 'superseded';
      // Guardado antes de leer el paquete de origen: se rellena una vez desde su contenido.
      if (backfill)
        await this.db.transaction(async (m) => {
          await assertFence(m);
          await backfillPackageSources(m, sbom, json);
        });
      await writeFile(file, json, { mode: 0o600 });
      const scan = await this.trivy.evaluate(file, dir, this.timeoutMs);
      if (scan === 'timeout')
        throw new ScanError(
          `Timed out after ${this.timeoutMs / 1000} s (TRIVY_SCAN_TIMEOUT)`,
        );
      const synced = await this.db.transaction(async (m) => {
        await assertFence(m);
        return applyEvaluation(m, sbom, scan, dbUpdatedAt);
      });
      return synced ?? 'superseded';
    } catch (error) {
      // Parada de la réplica: no se anota como error del SBOM; la re-evaluación vuelve a la cola.
      if (isInterruption(error)) throw error;
      const known = error instanceof ScanError || error instanceof TrivyError;
      const message = known
        ? (error as Error).message
        : 'Internal error while evaluating the SBOM';
      if (known) this.logger.warn(`SBOM of asset ${sbom.assetId}: ${message}`);
      else
        this.logger.error(
          `SBOM of asset ${sbom.assetId}: ${(error as Error).name}`,
        );
      await markEvaluationError(this.db, sbom.id, message).catch(
        () => undefined,
      );
      return 'failed';
    } finally {
      await rm(file, { force: true });
      await rm(join(dir, 'report.json'), { force: true });
    }
  }
}
