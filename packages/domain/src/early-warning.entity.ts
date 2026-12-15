import {
  SEVERITIES,
  type EarlyWarningState,
  type Severity,
} from '@infraward/shared-types';
import {
  Column,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  PrimaryGeneratedColumn,
  Unique,
} from 'typeorm';
import { Asset } from './asset.entity.js';

/**
 * Aviso temprano (issue #5, DESIGN §9): un aviso de la distro (OSV) dice que la versión instalada
 * de un paquete está afectada por un CVE que la BD de Trivy aún no conoce. Sin confirmar: no es un
 * finding (un escaneo cerraría los findings que no ve) y se cierra solo cuando Trivy lo confirma
 * o lo descarta, o caduca.
 */
@Entity({ name: 'early_warnings' })
@Unique('UQ_early_warnings_asset_cve_package', ['assetId', 'vulnerabilityId', 'packageName'])
@Index('IDX_early_warnings_state', ['state'])
@Index('IDX_early_warnings_vulnerability', ['vulnerabilityId'])
export class EarlyWarningEntity {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'asset_id', type: 'uuid' })
  assetId: string;

  @ManyToOne(() => Asset, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'asset_id' })
  asset?: Asset;

  @Column({ name: 'vulnerability_id', type: 'varchar', length: 128 })
  vulnerabilityId: string;

  @Column({ name: 'advisory_id', type: 'varchar', length: 128 })
  advisoryId: string;

  @Column({ name: 'osv_ecosystem', type: 'varchar', length: 64 })
  osvEcosystem: string;

  @Column({ name: 'package_name', type: 'varchar', length: 255 })
  packageName: string;

  @Column({ name: 'installed_version', type: 'varchar', length: 255 })
  installedVersion: string;

  @Column({ name: 'fixed_version', type: 'varchar', length: 255, nullable: true })
  fixedVersion: string | null;

  @Column({ type: 'enum', enum: SEVERITIES, enumName: 'finding_severity', nullable: true })
  severity: Severity | null;

  @Column({ type: 'varchar', length: 500, nullable: true })
  summary: string | null;

  @Column({ type: 'varchar', length: 16, default: 'open' })
  state: EarlyWarningState;

  /** Por qué se cerró (texto para mostrar). */
  @Column({ type: 'varchar', length: 200, nullable: true })
  resolution: string | null;

  @Column({ name: 'detected_at', type: 'timestamptz', default: () => 'now()' })
  detectedAt: Date;

  @Column({ name: 'resolved_at', type: 'timestamptz', nullable: true })
  resolvedAt: Date | null;

  /** Notificación ya creada (una por CVE y pasada de la vigilancia). */
  @Column({ name: 'alerted_at', type: 'timestamptz', nullable: true })
  alertedAt: Date | null;
}

/** Estado de la vigilancia por carpeta de OSV (`Debian`, `Ubuntu`…): hasta dónde se leyó. */
@Entity({ name: 'cve_watch_feeds' })
export class CveWatchFeed {
  @PrimaryColumn({ type: 'varchar', length: 32 })
  ecosystem: string;

  /**
   * Fecha de modificación del último aviso procesado (se leen de los más antiguos a los más
   * nuevos; uno que falló por algo pasajero queda por delante, para reintentarlo).
   */
  @Column({ type: 'timestamptz', nullable: true })
  cursor: Date | null;

  @Column({ name: 'checked_at', type: 'timestamptz', nullable: true })
  checkedAt: Date | null;

  @Column({ name: 'last_error', type: 'varchar', length: 500, nullable: true })
  lastError: string | null;

  @Column({ name: 'last_error_at', type: 'timestamptz', nullable: true })
  lastErrorAt: Date | null;

  /**
   * ETag y Last-Modified del último `modified_id.csv` **leído entero** (sin avisos pendientes):
   * con ellos la pasada siguiente lo pide condicional. null si quedó algo por leer.
   */
  @Column({ type: 'varchar', length: 512, nullable: true })
  etag: string | null;

  @Column({ name: 'last_modified', type: 'varchar', length: 64, nullable: true })
  lastModified: string | null;
}
