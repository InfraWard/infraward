import {
  AUTH_FAIL_BURST_MAX,
  AUTH_FAIL_WINDOW_MAX,
  DEFAULT_AUTH_ALERT_SETTINGS,
  type AuthAlertSettings,
  DEFAULT_CVE_WATCH_SETTINGS,
  SEVERITIES,
  type CveWatchSettings,
  DEFAULT_EXPIRY_WARNING_DAYS,
  EXPIRY_WARNING_MAX_DAYS,
  EXPIRY_WARNING_MAX_THRESHOLDS,
} from '@infraward/shared-types';
import { Column, Entity, PrimaryColumn, UpdateDateColumn } from 'typeorm';
import type { EntityManager } from 'typeorm';

/** Ajuste global de la aplicación (clave → JSON). */
@Entity({ name: 'app_settings' })
export class AppSetting {
  @PrimaryColumn({ type: 'varchar', length: 64 })
  key: string;

  @Column({ type: 'jsonb' })
  value: unknown;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}

export const EXPIRY_WARNING_DAYS_KEY = 'expiry_warning_days';

/** Umbrales válidos: enteros 1–365, sin repetir, de mayor a menor; si no, los de por defecto. */
export function normalizeExpiryDays(value: unknown): number[] {
  if (!Array.isArray(value)) return [...DEFAULT_EXPIRY_WARNING_DAYS];
  const days = [
    ...new Set(
      value.filter(
        (d): d is number =>
          Number.isInteger(d) && d >= 1 && d <= EXPIRY_WARNING_MAX_DAYS,
      ),
    ),
  ]
    .sort((a, b) => b - a)
    .slice(0, EXPIRY_WARNING_MAX_THRESHOLDS);
  return days.length > 0 ? days : [...DEFAULT_EXPIRY_WARNING_DAYS];
}

/** Umbrales de aviso de caducidad (días, de mayor a menor). */
export async function expiryWarningDays(m: EntityManager): Promise<number[]> {
  const row = await m.findOne(AppSetting, {
    where: { key: EXPIRY_WARNING_DAYS_KEY },
  });
  return normalizeExpiryDays(row?.value);
}

export const CVE_WATCH_KEY = 'cve_watch';

/** Filtro de la vigilancia de CVEs (issue #5); lo que no valga, el de por defecto. */
export function normalizeCveWatch(value: unknown): CveWatchSettings {
  const v = (value && typeof value === 'object' ? value : {}) as Record<string, unknown>;
  const d = DEFAULT_CVE_WATCH_SETTINGS;
  const bool = (x: unknown, fallback: boolean) => (typeof x === 'boolean' ? x : fallback);
  return {
    enabled: bool(v.enabled, d.enabled),
    minSeverity: (SEVERITIES as readonly unknown[]).includes(v.minSeverity)
      ? (v.minSeverity as CveWatchSettings['minSeverity'])
      : d.minSeverity,
    includeUnrated: bool(v.includeUnrated, d.includeUnrated),
    kevOnly: bool(v.kevOnly, d.kevOnly),
  };
}

export async function cveWatchSettings(m: EntityManager): Promise<CveWatchSettings> {
  const row = await m.findOne(AppSetting, { where: { key: CVE_WATCH_KEY } });
  return normalizeCveWatch(row?.value);
}

export const AUTH_ALERTS_KEY = 'auth_alerts';

/** Reglas de aviso de accesos (issue #11); lo que no valga, el de por defecto. */
export function normalizeAuthAlerts(value: unknown): AuthAlertSettings {
  const v = (value && typeof value === 'object' ? value : {}) as Record<string, unknown>;
  const d = DEFAULT_AUTH_ALERT_SETTINGS;
  const bool = (x: unknown, fallback: boolean) => (typeof x === 'boolean' ? x : fallback);
  const int = (x: unknown, max: number, fallback: number) =>
    Number.isInteger(x) && (x as number) >= 1 && (x as number) <= max ? (x as number) : fallback;
  return {
    failBurst: int(v.failBurst, AUTH_FAIL_BURST_MAX, d.failBurst),
    failWindowMinutes: int(v.failWindowMinutes, AUTH_FAIL_WINDOW_MAX, d.failWindowMinutes),
    rootLogin: bool(v.rootLogin, d.rootLogin),
    newSource: bool(v.newSource, d.newSource),
    sudo: bool(v.sudo, d.sudo),
    keys: bool(v.keys, d.keys),
  };
}

export async function authAlertSettings(m: EntityManager): Promise<AuthAlertSettings> {
  const row = await m.findOne(AppSetting, { where: { key: AUTH_ALERTS_KEY } });
  return normalizeAuthAlerts(row?.value);
}
