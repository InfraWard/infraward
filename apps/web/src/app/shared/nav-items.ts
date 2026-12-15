import { translate } from '@jsverse/transloco';
import type { Permission } from '@infraward/shared-types';

/** Secciones del menú lateral (y del drawer en móvil). */
export interface NavItem {
  path: string;
  label: string;
  /** Clase de Bootstrap Icons. */
  icon: string;
  /** Solo se enseña con este permiso. */
  permission?: Permission;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { path: '/dashboard', get label() {
    return translate('shared.navItems.panel');
  }, icon: 'bi-speedometer2' },
  { path: '/inventory', get label() {
    return translate('shared.navItems.inventario');
  }, icon: 'bi-diagram-3' },
  { path: '/projects', get label() {
    return translate('shared.navItems.proyectos');
  }, icon: 'bi-collection' },
  { path: '/vulnerabilities', get label() {
    return translate('shared.navItems.vulnerabilidades');
  }, icon: 'bi-shield-exclamation' },
  { path: '/activity', get label() {
    return translate('shared.navItems.actividad');
  }, icon: 'bi-activity' },
  { path: '/vault', get label() {
    return translate('shared.navItems.caja_fuerte');
  }, icon: 'bi-safe2', permission: 'vault.manage' },
  { path: '/settings', get label() {
    return translate('shared.navItems.ajustes');
  }, icon: 'bi-gear' },
];
