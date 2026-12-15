import { AUTH_EVENT_KINDS, type AuthEventKind } from '@infraward/shared-types';
import {
  Column,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  PrimaryGeneratedColumn,
} from 'typeorm';
import { Asset } from './asset.entity.js';

/**
 * Acceso o intento en un servidor (issue #11, DESIGN §19): lo que el ayudante de root leyó del
 * log de autenticación, ya filtrado. Guarda usuarios e IPs (datos personales): se borran pasados
 * `AUTH_EVENTS_RETENTION_DAYS`.
 */
@Entity({ name: 'auth_events' })
@Index('IDX_auth_events_asset_at', { synchronize: false })
@Index('IDX_auth_events_at', ['at'])
export class AuthEventEntity {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'asset_id', type: 'uuid' })
  assetId: string;

  @ManyToOne(() => Asset, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'asset_id' })
  asset?: Asset;

  @Column({ type: 'timestamptz' })
  at: Date;

  @Column({ type: 'enum', enum: AUTH_EVENT_KINDS, enumName: 'auth_event_kind' })
  kind: AuthEventKind;

  @Column({ name: 'user_name', type: 'varchar', length: 64, nullable: true })
  user: string | null;

  @Column({ name: 'source_ip', type: 'inet', nullable: true })
  sourceIp: string | null;

  @Column({ type: 'varchar', length: 64, nullable: true })
  method: string | null;
}

/** Red (/24, /64) desde la que alguien entró por SSH en un asset: para avisar de una nueva. */
@Entity({ name: 'auth_known_sources' })
export class AuthKnownSource {
  @PrimaryColumn({ name: 'asset_id', type: 'uuid' })
  assetId: string;

  @ManyToOne(() => Asset, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'asset_id' })
  asset?: Asset;

  @PrimaryColumn({ type: 'cidr' })
  network: string;

  @Column({ type: 'text', array: true, default: () => "'{}'" })
  users: string[];

  @Column({ name: 'first_seen', type: 'timestamptz', default: () => 'now()' })
  firstSeen: Date;

  @Column({ name: 'last_seen', type: 'timestamptz', default: () => 'now()' })
  lastSeen: Date;
}

/** Huellas de `authorized_keys` vistas en un asset (nunca la clave). */
@Entity({ name: 'auth_key_fingerprints' })
export class AuthKeyFingerprintEntity {
  @PrimaryColumn({ name: 'asset_id', type: 'uuid' })
  assetId: string;

  @ManyToOne(() => Asset, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'asset_id' })
  asset?: Asset;

  @PrimaryColumn({ name: 'user_name', type: 'varchar', length: 64 })
  user: string;

  @PrimaryColumn({ type: 'varchar', length: 64 })
  fingerprint: string;

  @Column({ name: 'first_seen', type: 'timestamptz', default: () => 'now()' })
  firstSeen: Date;
}
