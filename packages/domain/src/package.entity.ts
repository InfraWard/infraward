import {
  Column,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';
import { Asset } from './asset.entity.js';
import { Sbom } from './sbom.entity.js';

/**
 * Paquete instalado según el SBOM de un asset (DESIGN §5): servidor, CT o imagen, nunca un
 * contenedor (llega a los de su imagen por `instance_of`). Se reemplazan todos al guardar un SBOM
 * nuevo. Qué es vulnerable lo decide Trivy; la comparación de versiones (`versions.ts`) solo da el
 * «¿estoy afectado?» y los avisos tempranos, sin confirmar (issue #5).
 */
@Entity({ name: 'packages' })
// name con trigramas (GIN, si hay pg_trgm): en la migración (TypeORM no declara GIN).
@Index('IDX_packages_name_trgm', { synchronize: false })
@Index('IDX_packages_asset_name', ['assetId', 'name'])
// Índices de expresión de «¿estoy afectado?» (`lower(name)`, `lower(src_name)`): los crea la
// migración PackageNameLower; TypeORM no los describe (`synchronize: false`).
@Index('IDX_packages_name_lower', { synchronize: false })
@Index('IDX_packages_src_name_lower', { synchronize: false })
export class Package {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'asset_id', type: 'uuid' })
  assetId: string;

  @ManyToOne(() => Asset, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'asset_id' })
  asset?: Asset;

  @Index('IDX_packages_sbom_id')
  @Column({ name: 'sbom_id', type: 'uuid' })
  sbomId: string;

  @ManyToOne(() => Sbom, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'sbom_id' })
  sbom?: Sbom;

  /** Como lo nombra Trivy en sus findings (`openssl`, `@scope/pkg`, `org.group:artifact`). */
  @Index('IDX_packages_name')
  @Column({ type: 'varchar', length: 255 })
  name: string;

  @Column({ type: 'varchar', length: 255 })
  version: string;

  /** Tipo del purl (`deb`, `rpm`, `apk`, `npm`, `pypi`, `golang`, `maven`…). */
  @Column({ type: 'varchar', length: 32 })
  ecosystem: string;

  @Index('IDX_packages_purl')
  @Column({ type: 'varchar', length: 1024, nullable: true })
  purl: string | null;

  @Column({ name: 'pkg_path', type: 'varchar', length: 1024, nullable: true })
  pkgPath: string | null;

  /**
   * Paquete de origen de la distro (`linux` para `linux-image-…`, `openssl` para `libssl3`): por
   * él se publican los avisos de Debian, Ubuntu u OSV. null si Trivy no lo da o es igual al nombre.
   */
  @Column({ name: 'src_name', type: 'varchar', length: 255, nullable: true })
  srcName: string | null;

  /** Versión del paquete de origen (`epoch:versión-release`). */
  @Column({ name: 'src_version', type: 'varchar', length: 255, nullable: true })
  srcVersion: string | null;
}
