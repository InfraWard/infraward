import { translate } from '@jsverse/transloco';
import type { UserRole } from '@infraward/shared-types';

/** Nombre y descripción de cada rol (los permisos, en ROLE_PERMISSIONS de shared-types). */
export const ROLE_INFO: Record<UserRole, { label: string; description: string }> = {
  admin: {
    get label() {
    return translate('shared.roleLabels.admin');
  },
    get description() {
    return translate('shared.roleLabels.todo_ademas_de_lo');
  },
  },
  editor: {
    get label() {
    return translate('shared.roleLabels.editor');
  },
    get description() {
    return translate('shared.roleLabels.gestiona_el_inventario_altas');
  },
  },
  operator: {
    get label() {
    return translate('shared.roleLabels.operador');
  },
    get description() {
    return translate('shared.roleLabels.recolecta_descubre_escanea_re');
  },
  },
  auditor: {
    get label() {
    return translate('shared.roleLabels.auditor');
  },
    get description() {
    return translate('shared.roleLabels.solo_lectura_mas_el');
  },
  },
  viewer: {
    get label() {
    return translate('shared.roleLabels.lector');
  },
    get description() {
    return translate('shared.roleLabels.solo_lectura_ve_el');
  },
  },
};

export function roleLabel(role: UserRole): string {
  return ROLE_INFO[role]?.label ?? role;
}

export function roleSeverity(role: UserRole): 'contrast' | 'info' | 'secondary' {
  if (role === 'admin') return 'contrast';
  return role === 'editor' || role === 'operator' ? 'info' : 'secondary';
}
