import { translate } from '@jsverse/transloco';
import type {
  AccessPolicyRule,
  AccessSubject,
  AssetAccessEntry,
} from '@infraward/shared-types';
import { roleLabel } from './role-labels';

/** «ana@…» o «Rol Editor». */
export function accessSubjectLabel(subject: AccessSubject): string {
  return subject.type === 'user'
    ? (subject.email ?? subject.name ?? translate('shared.accessLabels.usuario_borrado'))
    : translate('shared.accessLabels.rol', { roleLabel: roleLabel(subject.role) });
}

/** Dónde vale la regla: «pve-pruebas y lo que contiene», «etiqueta web», «proyecto Tienda». */
export function accessTargetLabel(rule: AccessPolicyRule): string {
  switch (rule.scope) {
    case 'asset':
      return translate('shared.accessLabels.y_lo_que_contiene', { borrado: rule.assetName ?? translate('shared.accessLabels.asset_borrado') });
    case 'tag':
      return translate('shared.accessLabels.etiqueta', { tag: rule.tag });
    case 'project':
      return translate('shared.accessLabels.proyecto', { borrado: rule.projectName ?? translate('shared.accessLabels.borrado') });
  }
}

/** Por qué alcanza a este asset. */
export function accessSourceLabel(entry: AssetAccessEntry): string {
  switch (entry.source.kind) {
    case 'own':
      return translate('shared.accessLabels.en_este_asset');
    case 'inherited':
      return translate('shared.accessLabels.heredado_de', { antepasado: entry.sourceName ?? translate('shared.accessLabels.un_antepasado') });
    case 'tag':
      return translate('shared.accessLabels.por_la_etiqueta', { tag: entry.source.tag });
    case 'project':
      return translate('shared.accessLabels.por_el_proyecto', { sourceName: entry.sourceName ?? '' }).trim();
  }
}
