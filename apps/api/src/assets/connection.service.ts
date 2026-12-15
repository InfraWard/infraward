import { apiError } from '../common/api-error.js';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { Asset, recomputePolicies } from '@infraward/domain';
import { SecretsService } from '@infraward/secrets';
import {
  hasPermission,
  JOB_NAMES,
  type AssetConnection,
  type ConnectionChangeResponse,
  type ConnectionCheckFailure,
  type MergeDuplicateResponse,
  type UserRole,
} from '@infraward/shared-types';
import { DataSource, type EntityManager } from 'typeorm';
import type { AuditActor } from '../audit/audit-context.decorator.js';
import { AuditService } from '../audit/audit.service.js';
import { secretBaseRef } from '../enrollment/ssh-keys.js';
import { JobsService } from '../jobs/jobs.service.js';
import { AssetsService } from './assets.service.js';
import type { MergeDuplicateDto, UpdateConnectionDto } from './connection.dto.js';

/** `ssh-keyscan` tarda como mucho `SSH_CONNECT_TIMEOUT` + 5 s (20 s por defecto) más la cola. */
const SCAN_TIMEOUT_MS = 40_000;

const FAILURE_MESSAGES: Record<ConnectionCheckFailure, string> = {
  host_key_mismatch:
    "The host key at the new address is not this server's: it may be another machine or a reinstall",
  unreachable:
    'The host key at the new address could not be read (not responding or offering no keys)',
};

/** Lo que ofrece una dirección comparado con la huella fijada del asset. */
interface HostKeyCheck {
  matches: boolean;
  failure: ConnectionCheckFailure | null;
}

/**
 * Cambio de dirección de un servidor y unión de duplicados (issue #9, DESIGN §8). La identidad
 * del asset es su `id`: findings, SBOM, snapshots, etiquetas, proyectos e hijos se quedan.
 * Ninguna dirección se guarda sin haber comprobado antes en ella (con `connection.verify` en el
 * worker; la API nunca abre conexiones) que la host key es la fijada. Una host key nueva solo
 * entra por el script de alta, que la lee en el propio servidor: nunca de una lectura por red.
 */
@Injectable()
export class ConnectionService {
  private readonly logger = new Logger(ConnectionService.name);

  constructor(
    @InjectDataSource() private readonly db: DataSource,
    private readonly jobs: JobsService,
    private readonly assets: AssetsService,
    private readonly secrets: SecretsService,
    private readonly audit: AuditService,
  ) {}

  async change(
    id: string,
    dto: UpdateConnectionDto,
    actor: AuditActor,
  ): Promise<ConnectionChangeResponse> {
    const asset = await this.find(this.db.manager, id);
    const current = this.assertChangeable(asset);
    const target = { host: dto.host ?? current.host, port: dto.port ?? current.port };
    if (target.host === current.host && target.port === current.port)
      throw new BadRequestException(apiError('connection.same_address', 'The new address is the same as the current one'));
    if (!asset.hostKeyFingerprint)
      throw new ConflictException(
        apiError('connection.no_pinned_host_key', 'The server has no pinned host key yet: finish the enrollment before changing its address'),
      );
    const result = await this.check(asset, target);
    const label = { type: asset.type, id: asset.id, label: asset.name };
    if (!result.matches) {
      const failure = result.failure ?? 'host_key_mismatch';
      await this.audit.tryRecord(actor, 'asset.connection_changed', {
        target: label,
        outcome: 'failure',
        details: { from: address(current), to: address(target), failure },
      });
      throw new ConflictException({
        statusCode: 409,
        code: failure,
        message: FAILURE_MESSAGES[failure],
      });
    }
    const pinned = asset.hostKeyFingerprint;
    const saved = await this.db.transaction(async (m) => {
      const locked = await this.lock(m, id);
      // Lo comprobado vale para la huella y la dirección de antes: si cambiaron entretanto, otra vez.
      if (
        locked.hostKeyFingerprint !== pinned ||
        JSON.stringify(locked.connection) !== JSON.stringify(current)
      )
        throw new ConflictException(
          apiError('connection.changed_meanwhile', 'The server changed while the address was being checked: try again'),
        );
      this.moveTo(locked, { ...current, ...target });
      await m.save(locked);
      await this.audit.record(actor, 'asset.connection_changed', {
        target: label,
        details: {
          from: address(current),
          to: address(target),
          fingerprint: pinned,
        },
        manager: m,
      });
      return locked;
    });
    return {
      connection: saved.connection!,
      previous: saved.previousConnection,
      hostKeyFingerprint: pinned,
      collectJobId: await this.collect(id),
    };
  }

  /**
   * El duplicado (la misma máquina dada de alta otra vez, DESIGN §8) entrega al original su
   * conexión y su acceso (clave o modo CA, y acceso de administración) y se retira. Volver a
   * ejecutar el script pudo dejar en el servidor solo la clave del duplicado, así que es la que
   * vale; la anterior del original se borra del proveedor tras el commit.
   *
   * Con host keys fijadas distintas (servidor reinstalado), el original adopta la del duplicado:
   * la fijó su alta con las huellas que el script leyó en el servidor, la misma confianza que un
   * alta nueva. Como cambia la identidad del original, exige `assets.host_key` (solo admin) y
   * escribir su nombre.
   */
  async mergeIntoOriginal(
    duplicateId: string,
    dto: MergeDuplicateDto,
    role: UserRole | null,
    actor: AuditActor,
  ): Promise<MergeDuplicateResponse> {
    const { originalId, staleRef } = await this.db.transaction(async (m) => {
      const duplicate = await this.lock(m, duplicateId);
      if (!duplicate.duplicateOfId)
        throw new ConflictException(apiError('connection.not_duplicate', 'The asset is not marked as a duplicate'));
      if (duplicate.status === 'retired' || !duplicate.connection)
        throw new ConflictException(apiError('connection.duplicate_retired', 'The duplicate is retired or has no SSH connection'));
      const original = await this.lock(m, duplicate.duplicateOfId);
      if (original.status === 'retired')
        throw new ConflictException(apiError('connection.original_retired', 'The original is retired'));
      // Huellas distintas: un servidor reinstalado (o otra máquina con el mismo machine-id). El
      // original pasa a fiarse de la huella del duplicado: solo un admin, escribiendo el nombre.
      const hostKeyChanged =
        !!original.hostKeyFingerprint &&
        !!duplicate.hostKeyFingerprint &&
        original.hostKeyFingerprint !== duplicate.hostKeyFingerprint;
      if (hostKeyChanged) {
        if (!role || !hasPermission(role, 'assets.host_key'))
          throw new ForbiddenException(
            apiError(
              'connection.host_key_change_forbidden',
              'The duplicate has a different host key than the original: only an administrator can merge them',
            ),
          );
        if (dto.confirmName?.trim() !== original.name)
          throw new BadRequestException(
            apiError(
              'connection.merge_confirm_name_mismatch',
              'The duplicate has a different host key than the original: type "{{name}}" to confirm',
              { name: original.name },
            ),
          );
      }
      const fingerprintFrom = original.hostKeyFingerprint;
      const from = original.connection;
      const oldRef = original.credentials.sshPrivateKey ?? null;
      const newRef = duplicate.credentials.sshPrivateKey ?? null;

      original.previousConnection = from;
      original.connection = duplicate.connection;
      original.connectionSuggestion = null;
      original.sshAuth = duplicate.sshAuth;
      const credentials = { ...original.credentials };
      delete credentials.sshPrivateKey;
      if (newRef) credentials.sshPrivateKey = newRef;
      original.credentials = credentials;
      original.adminAccess = duplicate.adminAccess ?? original.adminAccess;
      original.hostKeyFingerprint = hostKeyChanged
        ? duplicate.hostKeyFingerprint
        : (original.hostKeyFingerprint ?? duplicate.hostKeyFingerprint);
      await m.save(original);

      // Sin conexión ni credenciales: retirarlo no revoca lo que ahora usa el original.
      duplicate.connection = null;
      duplicate.credentials = {};
      await m.save(duplicate);
      const { affectedIds } = await this.assets.removeSubtreesIn(m, [duplicate.id], false);
      await recomputePolicies(m);

      const staleKey = oldRef && oldRef !== newRef ? secretBaseRef(oldRef) : null;
      await this.audit.record(actor, 'asset.duplicate_merged', {
        target: { type: original.type, id: original.id, label: original.name },
        details: {
          duplicateId: duplicate.id,
          duplicateName: duplicate.name,
          from: from ? address(from) : null,
          to: address(original.connection!),
          fingerprint: original.hostKeyFingerprint,
          // Host key nueva (servidor reinstalado): la anterior y la nueva.
          ...(hostKeyChanged
            ? { fingerprintFrom, fingerprintTo: original.hostKeyFingerprint }
            : {}),
          // La clave anterior del original se borra tras el commit. Solo se apunta que se borró:
          // la auditoría nunca guarda referencias `secret://` ni claves de detalle con «key».
          ...(staleKey ? { previousAccessRemoved: true } : {}),
        },
        manager: m,
      });
      await this.audit.record(actor, 'asset.retired', {
        target: { type: duplicate.type, id: duplicate.id, label: duplicate.name },
        details: { affected: affectedIds.length, via: 'merge', originalId: original.id },
        manager: m,
      });
      return {
        originalId: original.id,
        staleRef: oldRef && oldRef !== newRef ? oldRef : null,
      };
    });
    if (staleRef)
      await this.secrets.remove(secretBaseRef(staleRef)).catch((error: unknown) =>
        // La referencia no es secreta; el error de SecretsService nunca lleva valores.
        this.logger.warn(
          `No se pudo borrar ${secretBaseRef(staleRef)} del asset ${originalId}: ${(error as Error).message}`,
        ),
      );
    return {
      originalId,
      retiredId: duplicateId,
      collectJobId: await this.collect(originalId),
    };
  }

  /** Pide al worker las host keys de la dirección y las compara con la fijada. */
  private async check(
    asset: Asset,
    target: { host: string; port: number },
  ): Promise<HostKeyCheck> {
    const result = await this.jobs.runQuick(JOB_NAMES.connectionVerify, target, {
      idPrefix: 'connection-verify-',
      timeoutMs: SCAN_TIMEOUT_MS,
    });
    const scanned = result?.scanned ?? [];
    const pinned = asset.hostKeyFingerprint;
    const matches = !!pinned && scanned.some((k) => k.fingerprint === pinned);
    let failure: ConnectionCheckFailure | null = null;
    if (scanned.length === 0) failure = 'unreachable';
    else if (pinned && !matches) failure = 'host_key_mismatch';
    return { matches, failure };
  }

  /**
   * Pasa el asset a la dirección nueva. Un servidor dado de alta sin nombre se llamaba como su
   * dirección: su nombre descubierto la sigue.
   */
  private moveTo(asset: Asset, next: AssetConnection): void {
    const before = asset.connection!;
    if (asset.discoveredName === before.host) asset.discoveredName = next.host;
    asset.previousConnection = before;
    asset.connection = next;
    asset.connectionSuggestion = null;
  }

  /** Servidor con conexión propia, no retirado ni duplicado. */
  private assertChangeable(asset: Asset): AssetConnection {
    if (!asset.connection)
      throw new ConflictException(apiError('connection.no_own_connection', 'The asset has no SSH connection of its own'));
    if (asset.status === 'retired')
      throw new ConflictException(apiError('asset.retired', 'The asset is retired'));
    if (asset.duplicateOfId)
      throw new ConflictException(
        apiError('connection.is_duplicate', 'The asset is a duplicate: merge it with the original instead of changing its address'),
      );
    return asset.connection;
  }

  /** Recolección en la dirección nueva; si no se puede encolar, el cambio ya está hecho. */
  private async collect(assetId: string): Promise<string | null> {
    try {
      const job = await this.jobs.enqueue(
        JOB_NAMES.assetCollect,
        { assetId },
        { deduplicationId: assetId },
      );
      return job.id;
    } catch (error) {
      this.logger.warn(
        `No se pudo encolar la recolección de ${assetId}: ${(error as Error).message}`,
      );
      return null;
    }
  }

  private async find(m: EntityManager, id: string): Promise<Asset> {
    const asset = await m.findOneBy(Asset, { id });
    if (!asset) throw new NotFoundException(apiError('asset.not_found', 'Asset not found'));
    return asset;
  }

  private async lock(m: EntityManager, id: string): Promise<Asset> {
    const asset = await m.findOne(Asset, {
      where: { id },
      lock: { mode: 'pessimistic_write' },
    });
    if (!asset) throw new NotFoundException(apiError('asset.not_found', 'Asset not found'));
    return asset;
  }
}

/** `host:puerto` para la auditoría (no es un dato sensible). */
function address(c: { host: string; port: number }): string {
  return c.host.includes(':') ? `[${c.host}]:${c.port}` : `${c.host}:${c.port}`;
}
