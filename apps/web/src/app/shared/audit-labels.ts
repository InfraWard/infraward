import { activeLocale } from '../core/i18n/i18n';
import { translate } from '@jsverse/transloco';
import {
  SENSITIVE_ACTIONS,
  type AuditAction,
  type AuditCategory,
  type AuditEvent,
} from '@infraward/shared-types';

export const AUDIT_ACTION_LABELS: Record<AuditAction, string> = {
  get 'auth.login'() {
    return translate('shared.auditLabels.inicio_de_sesion');
  },
  get 'auth.login_failed'() {
    return translate('shared.auditLabels.inicio_de_sesion_fallido');
  },
  get 'auth.logout'() {
    return translate('shared.auditLabels.cierre_de_sesion');
  },
  get 'auth.password_changed'() {
    return translate('shared.auditLabels.cambio_de_contrasena');
  },
  get 'auth.mfa_challenge'() {
    return translate('shared.auditLabels.codigo_de_verificacion_al');
  },
  get 'auth.mfa_enabled'() {
    return translate('shared.auditLabels.verificacion_en_dos_pasos');
  },
  get 'auth.mfa_disabled'() {
    return translate('shared.auditLabels.verificacion_en_dos_pasos_2');
  },
  get 'auth.mfa_recovery_regenerated'() {
    return translate('shared.auditLabels.codigos_de_recuperacion_nuevos');
  },
  get 'auth.reauth'() {
    return translate('shared.auditLabels.confirmacion_de_identidad');
  },
  get 'auth.reauth_required'() {
    return translate('shared.auditLabels.accion_sensible_sin_confirmar');
  },
  get 'user.created'() {
    return translate('shared.auditLabels.alta_de_usuario');
  },
  get 'user.updated'() {
    return translate('shared.auditLabels.cambio_de_nombre');
  },
  get 'user.role_changed'() {
    return translate('shared.auditLabels.cambio_de_rol');
  },
  get 'user.email_changed'() {
    return translate('shared.auditLabels.cambio_de_email');
  },
  get 'user.deactivated'() {
    return translate('shared.auditLabels.usuario_desactivado');
  },
  get 'user.reactivated'() {
    return translate('shared.auditLabels.usuario_reactivado');
  },
  get 'user.password_reset'() {
    return translate('shared.auditLabels.contrasena_restablecida');
  },
  get 'user.oidc_linked'() {
    return translate('shared.auditLabels.enlazado_al_proveedor_oidc');
  },
  get 'user.mfa_reset'() {
    return translate('shared.auditLabels.verificacion_en_dos_pasos_3');
  },
  get 'api_token.created'() {
    return translate('shared.auditLabels.token_de_api_creado');
  },
  get 'api_token.revoked'() {
    return translate('shared.auditLabels.token_de_api_revocado');
  },
  get 'asset.created'() {
    return translate('shared.auditLabels.alta_de_asset');
  },
  get 'asset.updated'() {
    return translate('shared.auditLabels.cambio_de_asset');
  },
  get 'asset.renamed'() {
    return translate('shared.auditLabels.asset_renombrado');
  },
  get 'asset.tags_changed'() {
    return translate('shared.auditLabels.tags_cambiados');
  },
  get 'asset.notes_changed'() {
    return translate('shared.auditLabels.notas_cambiadas');
  },
  get 'asset.connection_changed'() {
    return translate('shared.auditLabels.direccion_cambiada');
  },
  get 'asset.duplicate_merged'() {
    return translate('shared.auditLabels.duplicado_unido');
  },
  get 'tag.style_changed'() {
    return translate('shared.auditLabels.color_de_tag');
  },
  get 'tag.deleted'() {
    return translate('shared.auditLabels.tag_borrado');
  },
  get 'project.created'() {
    return translate('shared.auditLabels.proyecto_creado');
  },
  get 'project.updated'() {
    return translate('shared.auditLabels.proyecto_cambiado');
  },
  get 'project.deleted'() {
    return translate('shared.auditLabels.proyecto_borrado');
  },
  get 'project.member_set'() {
    return translate('shared.auditLabels.asset_en_un_proyecto');
  },
  get 'project.member_removed'() {
    return translate('shared.auditLabels.asset_quitado_de_un');
  },
  get 'project.dashboard_updated'() {
    return translate('shared.auditLabels.panel_del_proyecto_guardado');
  },
  get 'project.dashboard_reset'() {
    return translate('shared.auditLabels.panel_del_proyecto_restablecido');
  },
  get 'asset.retired'() {
    return translate('shared.auditLabels.baja_de_asset');
  },
  get 'asset.purged'() {
    return translate('shared.auditLabels.purga_de_asset');
  },
  get 'asset.bulk_tags'() {
    return translate('shared.auditLabels.tags_en_lote');
  },
  get 'asset.bulk_project'() {
    return translate('shared.auditLabels.proyecto_en_lote');
  },
  get 'asset.bulk_collect'() {
    return translate('shared.auditLabels.recoleccion_en_lote');
  },
  get 'asset.bulk_scan'() {
    return translate('shared.auditLabels.escaneo_en_lote');
  },
  get 'asset.bulk_policy'() {
    return translate('shared.auditLabels.politica_en_lote');
  },
  get 'asset.bulk_retire'() {
    return translate('shared.auditLabels.baja_en_lote');
  },
  get 'enrollment.started'() {
    return translate('shared.auditLabels.comando_de_alta');
  },
  get 'enrollment.ca_requested'() {
    return translate('shared.auditLabels.paso_a_ca');
  },
  get 'enrollment.admin_access_requested'() {
    return translate('shared.auditLabels.acceso_de_administracion_en');
  },
  get 'policy.global_updated'() {
    return translate('shared.auditLabels.politica_global');
  },
  get 'policy.rule_created'() {
    return translate('shared.auditLabels.regla_creada');
  },
  get 'policy.rule_updated'() {
    return translate('shared.auditLabels.regla_cambiada');
  },
  get 'policy.rule_deleted'() {
    return translate('shared.auditLabels.regla_borrada');
  },
  get 'policy.asset_set'() {
    return translate('shared.auditLabels.regla_de_asset');
  },
  get 'policy.asset_cleared'() {
    return translate('shared.auditLabels.regla_de_asset_quitada');
  },
  get 'inventory.reconcile_requested'() {
    return translate('shared.auditLabels.reconciliacion_manual');
  },
  get 'vulnerabilities.rescan_requested'() {
    return translate('shared.auditLabels.re_escaneo_de_afectados');
  },
  get 'vulnerabilities.intel_refresh_requested'() {
    return translate('shared.auditLabels.descarga_de_kev_y');
  },
  get 'vulnerabilities.reevaluate_requested'() {
    return translate('shared.auditLabels.re_evaluacion_de_los');
  },
  get 'vulnerabilities.early_warning_dismissed'() {
    return translate('shared.auditLabels.aviso_temprano_descartado');
  },
  get 'connector.created'() {
    return translate('shared.auditLabels.conector_creado');
  },
  get 'connector.token_replaced'() {
    return translate('shared.auditLabels.token_de_conector_reemplazado');
  },
  get 'connector.tested'() {
    return translate('shared.auditLabels.prueba_de_conector');
  },
  get 'connector.sync_requested'() {
    return translate('shared.auditLabels.sincronizacion_de_conector');
  },
  get 'connector.deleted'() {
    return translate('shared.auditLabels.conector_dado_de_baja');
  },
  get 'dns.check_accepted'() {
    return translate('shared.auditLabels.registro_dns_marcado_como');
  },
  get 'dns.check_reopened'() {
    return translate('shared.auditLabels.aviso_de_registro_dns');
  },
  get 'settings.expiry_changed'() {
    return translate('shared.auditLabels.avisos_de_caducidad');
  },
  get 'settings.cve_watch_changed'() {
    return translate('shared.auditLabels.vigilancia_de_cves');
  },
  get 'settings.auth_alerts_changed'() {
    return translate('shared.auditLabels.reglas_de_avisos_de');
  },
  get 'settings.nat_created'() {
    return translate('shared.auditLabels.reenvio_nat_anadido');
  },
  get 'settings.nat_updated'() {
    return translate('shared.auditLabels.reenvio_nat_cambiado');
  },
  get 'settings.nat_deleted'() {
    return translate('shared.auditLabels.reenvio_nat_borrado');
  },
  get 'service.path_pinned'() {
    return translate('shared.auditLabels.destino_de_un_dominio');
  },
  get 'service.path_unpinned'() {
    return translate('shared.auditLabels.destino_de_un_dominio_2');
  },
  get 'vault.created'() {
    return translate('shared.auditLabels.credencial_guardada_en_la');
  },
  get 'vault.updated'() {
    return translate('shared.auditLabels.credencial_de_la_caja');
  },
  get 'vault.secret_replaced'() {
    return translate('shared.auditLabels.secreto_de_una_credencial');
  },
  get 'vault.rotated'() {
    return translate('shared.auditLabels.credencial_marcada_como_rotada');
  },
  get 'vault.deleted'() {
    return translate('shared.auditLabels.credencial_a_la_papelera');
  },
  get 'vault.restored'() {
    return translate('shared.auditLabels.credencial_recuperada_de_la');
  },
  get 'vault.version_restored'() {
    return translate('shared.auditLabels.version_anterior_de_una');
  },
  get 'vault.revealed'() {
    return translate('shared.auditLabels.credencial_revelada');
  },
  get 'vault.purged'() {
    return translate('shared.auditLabels.credencial_destruida_tras_el');
  },
  get 'vault.settings_changed'() {
    return translate('shared.auditLabels.ajustes_de_la_caja');
  },
  get 'terminal.session_requested'() {
    return translate('shared.auditLabels.terminal_pedida');
  },
  get 'terminal.session_opened'() {
    return translate('shared.auditLabels.terminal_abierta');
  },
  get 'terminal.session_closed'() {
    return translate('shared.auditLabels.terminal_cerrada');
  },
  get 'terminal.session_rejected'() {
    return translate('shared.auditLabels.terminal_rechazada');
  },
  get 'terminal.session_revoked'() {
    return translate('shared.auditLabels.terminal_cortada');
  },
  get 'access.granted'() {
    return translate('shared.auditLabels.acceso_a_la_terminal');
  },
  get 'access.revoked'() {
    return translate('shared.auditLabels.acceso_a_la_terminal_2');
  },
  get 'finding.accepted'() {
    return translate('shared.auditLabels.riesgo_aceptado');
  },
  get 'finding.reopened'() {
    return translate('shared.auditLabels.riesgo_aceptado_reabierto');
  },
  get 'alerts.channel_created'() {
    return translate('shared.auditLabels.canal_de_alertas_creado');
  },
  get 'alerts.channel_updated'() {
    return translate('shared.auditLabels.canal_de_alertas_cambiado');
  },
  get 'alerts.channel_deleted'() {
    return translate('shared.auditLabels.canal_de_alertas_borrado');
  },
  get 'alerts.channel_tested'() {
    return translate('shared.auditLabels.prueba_de_canal_de');
  },
};

export const AUDIT_CATEGORY_LABELS: Record<AuditCategory, string> = {
  get auth() {
    return translate('shared.auditLabels.sesiones');
  },
  get user() {
    return translate('shared.auditLabels.usuarios');
  },
  get api_token() {
    return translate('shared.auditLabels.tokens_de_api');
  },
  get asset() {
    return translate('shared.auditLabels.assets');
  },
  get tag() {
    return translate('shared.auditLabels.tags');
  },
  get project() {
    return translate('shared.auditLabels.proyectos');
  },
  get enrollment() {
    return translate('shared.auditLabels.altas');
  },
  get policy() {
    return translate('shared.auditLabels.politica');
  },
  get inventory() {
    return translate('shared.auditLabels.inventario');
  },
  get vulnerabilities() {
    return translate('shared.auditLabels.vulnerabilidades');
  },
  get connector() {
    return translate('shared.auditLabels.conectores');
  },
  dns: 'DNS',
  get settings() {
    return translate('shared.auditLabels.ajustes');
  },
  get service() {
    return translate('shared.auditLabels.caminos_de_los_dominios');
  },
  get vault() {
    return translate('shared.auditLabels.caja_fuerte');
  },
  get terminal() {
    return translate('shared.auditLabels.terminal');
  },
  get access() {
    return translate('shared.auditLabels.acceso_a_la_terminal_3');
  },
  get finding() {
    return translate('shared.auditLabels.riesgos_aceptados');
  },
  get alerts() {
    return translate('shared.auditLabels.alertas');
  },
};

const TERMINAL_CLOSE_LABELS: Record<string, string> = {
  get exit() {
    return translate('shared.auditLabels.salio_la_shell');
  },
  get client() {
    return translate('shared.auditLabels.la_cerro_el_cliente');
  },
  get idle() {
    return translate('shared.auditLabels.por_inactividad');
  },
  get max_duration() {
    return translate('shared.auditLabels.duracion_maxima');
  },
  get gateway_shutdown() {
    return translate('shared.auditLabels.parada_del_gateway');
  },
  get limit() {
    return translate('shared.auditLabels.sin_cupo');
  },
  get connect_failed() {
    return translate('shared.auditLabels.no_se_pudo_conectar');
  },
  get expired() {
    return translate('shared.auditLabels.ticket_caducado');
  },
  get denied() {
    return translate('shared.auditLabels.denegada');
  },
  get revoked() {
    return translate('shared.auditLabels.cortada_por_infraward');
  },
  get gateway_lost() {
    return translate('shared.auditLabels.el_gateway_dejo_de');
  },
};

const ACCESS_SCOPE_LABELS: Record<string, string> = {
  get asset() {
    return translate('shared.auditLabels.en_el_asset_y');
  },
  get tag() {
    return translate('shared.auditLabels.por_etiqueta');
  },
  get project() {
    return translate('shared.auditLabels.por_proyecto');
  },
};

/** Detalle de una regla de acceso: a quién y dónde. */
function accessDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['subject'] === 'string')
    parts.push(
      d['subjectType'] === 'role'
        ? translate('shared.auditLabels.rol', { subject: ROLE_LABELS[d['subject']] ?? d['subject'] })
        : d['subject'],
    );
  if (typeof d['scope'] === 'string') parts.push(ACCESS_SCOPE_LABELS[d['scope']] ?? d['scope']);
  if (typeof d['tag'] === 'string') parts.push(d['tag']);
  return parts;
}

/** Detalle de una sesión de terminal: cuenta, servidor, motivo y duración. */
function terminalDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['account'] === 'string') parts.push(translate('shared.auditLabels.como', { account: d['account'] }));
  if (typeof d['host'] === 'string') parts.push(translate('shared.auditLabels.por', { host: d['host'] }));
  if (typeof d['gateway'] === 'string') parts.push(d['gateway']);
  if (typeof d['reason'] === 'string')
    parts.push(TERMINAL_CLOSE_LABELS[d['reason']] ?? d['reason']);
  if (typeof d['exitCode'] === 'number') parts.push(translate('shared.auditLabels.codigo', { exitCode: d['exitCode'] }));
  if (typeof d['seconds'] === 'number') parts.push(translate('shared.auditLabels.min', { round: Math.round(d['seconds'] / 60) }));
  if (typeof d['message'] === 'string') parts.push(d['message']);
  return parts;
}

const VAULT_FAILURE_LABELS: Record<string, string> = {
  get not_found() {
    return translate('shared.auditLabels.la_entrada_no_existe');
  },
  get deleted() {
    return translate('shared.auditLabels.esta_en_la_papelera');
  },
  get no_secret() {
    return translate('shared.auditLabels.sin_secreto_guardado');
  },
  get provider_error() {
    return translate('shared.auditLabels.el_almacen_no_respondio');
  },
  get key_mismatch() {
    return translate('shared.auditLabels.clave_de_la_caja');
  },
  get decryption_failed() {
    return translate('shared.auditLabels.no_se_pudo_descifrar');
  },
};

const VAULT_SETTING_LABELS: Record<string, string> = {
  get rotationWarnDays() {
    return translate('shared.auditLabels.plazo_de_rotacion_dias');
  },
  get notifyOnReveal() {
    return translate('shared.auditLabels.avisar_a_los_admins');
  },
  get deleteRetentionDays() {
    return translate('shared.auditLabels.dias_en_la_papelera');
  },
};

/** Detalle de un evento de la caja fuerte (nunca lleva el valor: solo qué, de qué y por qué). */
function vaultDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['assetName'] === 'string') parts.push(translate('shared.auditLabels.de', { assetName: d['assetName'] }));
  if (d['purpose'] === 'show') parts.push(translate('shared.auditLabels.mostrada'));
  if (d['purpose'] === 'copy') parts.push(translate('shared.auditLabels.copiada'));
  if (typeof d['version'] === 'number' && typeof d['from'] === 'number')
    parts.push(translate('shared.auditLabels.version', { from: d['from'], version: d['version'] }));
  else if (typeof d['version'] === 'number') parts.push(translate('shared.auditLabels.version_2', { version: d['version'] }));
  if (d['rotated'] === true) parts.push(translate('shared.auditLabels.rotada'));
  if (d['hasValue'] === false) parts.push(translate('shared.auditLabels.sin_secreto_todavia'));
  if (Array.isArray(d['fields'])) parts.push(`campos: ${d['fields'].join(', ')}`);
  if (typeof d['retentionDays'] === 'number')
    parts.push(translate('shared.auditLabels.plazo_de_dias', { retentionDays: d['retentionDays'] }));
  for (const [key, label] of Object.entries(VAULT_SETTING_LABELS))
    if (typeof d[key] === 'string') parts.push(`${label}: ${d[key]}`);
  if (typeof d['reason'] === 'string')
    parts.push(
      event.outcome === 'failure'
        ? (VAULT_FAILURE_LABELS[d['reason']] ?? d['reason'])
        : translate('shared.auditLabels.motivo', { reason: d['reason'] }),
    );
  if (typeof d['viaApi'] === 'string') parts.push(translate('shared.auditLabels.con_el_token', { replace: d['viaApi'].replace(/^api:/, '') }));
  return parts;
}

const LOGIN_FAILURE_LABELS: Record<string, string> = {
  get unknown_user() {
    return translate('shared.auditLabels.usuario_inexistente');
  },
  get bad_password() {
    return translate('shared.auditLabels.contrasena_incorrecta');
  },
  get disabled() {
    return translate('shared.auditLabels.usuario_desactivado_2');
  },
  get temp_expired() {
    return translate('shared.auditLabels.contrasena_temporal_caducada');
  },
  get bad_current() {
    return translate('shared.auditLabels.contrasena_actual_incorrecta');
  },
  get local_login_disabled() {
    return translate('shared.auditLabels.login_local_desactivado');
  },
  get state_invalid() {
    return translate('shared.auditLabels.state_invalido_o_reutilizado');
  },
  get provider_error() {
    return translate('shared.auditLabels.error_del_proveedor');
  },
  get provider_unavailable() {
    return translate('shared.auditLabels.proveedor_inaccesible');
  },
  get nonce_invalid() {
    return translate('shared.auditLabels.nonce_invalido');
  },
  get issuer_invalid() {
    return translate('shared.auditLabels.issuer_incorrecto');
  },
  get audience_invalid() {
    return translate('shared.auditLabels.audiencia_incorrecta');
  },
  get token_expired() {
    return translate('shared.auditLabels.id_token_caducado');
  },
  get signature_invalid() {
    return translate('shared.auditLabels.firma_del_id_token');
  },
  get token_invalid() {
    return translate('shared.auditLabels.id_token_invalido');
  },
  get email_missing() {
    return translate('shared.auditLabels.el_proveedor_no_da');
  },
  get email_unverified() {
    return translate('shared.auditLabels.email_sin_verificar_ni');
  },
  get already_linked() {
    return translate('shared.auditLabels.la_cuenta_ya_esta');
  },
  get emergency_account() {
    return translate('shared.auditLabels.es_la_cuenta_de');
  },
  get no_role_mapping() {
    return translate('shared.auditLabels.ningun_grupo_con_rol');
  },
  get bad_code() {
    return translate('shared.auditLabels.codigo_incorrecto');
  },
  get recent_auth_required() {
    return translate('shared.auditLabels.sin_confirmacion_reciente');
  },
  get mfa_required_for_action() {
    return translate('shared.auditLabels.sin_verificacion_en_dos');
  },
  get subject_mismatch() {
    return translate('shared.auditLabels.otra_identidad_del_proveedor');
  },
  get auth_time_missing() {
    return translate('shared.auditLabels.el_proveedor_no_dice');
  },
  get auth_time_stale() {
    return translate('shared.auditLabels.el_proveedor_no_volvio');
  },
  get session_closed() {
    return translate('shared.auditLabels.la_sesion_ya_estaba');
  },
};

const MFA_METHOD_LABELS: Record<string, string> = {
  get totp() {
    return translate('shared.auditLabels.con_la_app');
  },
  get recovery() {
    return translate('shared.auditLabels.con_un_codigo_de');
  },
};

const ROLE_LABELS: Record<string, string> = { admin: 'admin', viewer: 'viewer' };

function list(value: unknown): string {
  return Array.isArray(value) ? value.join(', ') : '';
}

const POLICY_FIELD_LABELS: Record<string, string> = {
  get reconcileIntervalMinutes() {
    return translate('shared.auditLabels.reconciliacion_min');
  },
  get scanEnabled() {
    return translate('shared.auditLabels.escaneo');
  },
  get scanPeriodic() {
    return translate('shared.auditLabels.escaneo_automatico');
  },
  get authAlerts() {
    return translate('shared.auditLabels.avisos_de_accesos');
  },
};

function policyValue(v: unknown): string {
  if (v === null || v === undefined) return translate('shared.auditLabels.hereda');
  if (v === true) return translate('shared.auditLabels.si');
  if (v === false) return 'no';
  return String(v);
}

const API_TOKEN_SCOPE_LABELS: Record<string, string> = {
  get read() {
    return translate('shared.auditLabels.solo_lectura');
  },
  get role() {
    return translate('shared.auditLabels.con_los_permisos_del');
  },
};

const BULK_PROJECT_MODE_LABELS: Record<string, string> = {
  get include() {
    return translate('shared.auditLabels.incluidos_con_su_contenido');
  },
  get exclude() {
    return translate('shared.auditLabels.excepcion_excluidos');
  },
  get inherit() {
    return translate('shared.auditLabels.vuelven_a_heredar');
  },
};

/** Detalle de una operación en lote: cuántos y cuáles, omitidos y tareas. */
function bulkDetail(d: AuditEvent['details']): string[] {
  const parts: string[] = [];
  const names = Array.isArray(d['assets']) ? d['assets'] : [];
  const more = typeof d['moreAssets'] === 'number' ? d['moreAssets'] : 0;
  if (typeof d['count'] === 'number') {
    const andMore = more ? translate('shared.auditLabels.y_mas', { more }) : '';
    const which = names.length ? `: ${names.join(', ')}${andMore}` : '';
    parts.push(translate('shared.auditLabels.asset_s', { count: d['count'], which }));
  }
  if (list(d['added'])) parts.push(translate('shared.auditLabels.anadidos', { list: list(d['added']) }));
  if (list(d['removed'])) parts.push(`quitados: ${list(d['removed'])}`);
  if (typeof d['project'] === 'string') parts.push(translate('shared.auditLabels.proyecto', { project: d['project'] }));
  if (typeof d['mode'] === 'string')
    parts.push(BULK_PROJECT_MODE_LABELS[d['mode']] ?? d['mode']);
  if (d['cleared'] === true) parts.push(translate('shared.auditLabels.regla_propia_quitada'));
  for (const field of Object.keys(POLICY_FIELD_LABELS))
    if (field in d) parts.push(`${POLICY_FIELD_LABELS[field]}: ${policyValue(d[field])}`);
  if (typeof d['affected'] === 'number')
    parts.push(translate('shared.auditLabels.con_su_contenido', { affected: d['affected'] }));
  if (typeof d['jobs'] === 'number') parts.push(translate('shared.auditLabels.tarea_s', { jobs: d['jobs'] }));
  if (typeof d['alreadyRunning'] === 'number')
    parts.push(translate('shared.auditLabels.ya_en_curso', { alreadyRunning: d['alreadyRunning'] }));
  if (typeof d['skipped'] === 'number' && d['skipped'] > 0)
    parts.push(translate('shared.auditLabels.omitido_s', { skipped: d['skipped'] }));
  return parts;
}

/** Detalle de una aceptación del riesgo: cuántos, qué CVE, motivo y caducidad. */
function findingDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['count'] === 'number') parts.push(translate('shared.auditLabels.finding_s', { count: d['count'] }));
  const cves = Array.isArray(d['vulnerabilities']) ? d['vulnerabilities'] : [];
  const more = typeof d['moreVulnerabilities'] === 'number' ? d['moreVulnerabilities'] : 0;
  if (cves.length) {
    const andMore = more ? translate('shared.auditLabels.y_mas', { more }) : '';
    parts.push(`${cves.join(', ')}${andMore}`);
  }
  if (typeof d['reason'] === 'string') parts.push(translate('shared.auditLabels.motivo', { reason: d['reason'] }));
  if (typeof d['expiresAt'] === 'string')
    parts.push(translate('shared.auditLabels.hasta_el', { Date: new Date(d['expiresAt']).toLocaleDateString(activeLocale()) }));
  else if (event.action === 'finding.accepted') parts.push(translate('shared.auditLabels.sin_caducidad'));
  if (typeof d['viaApi'] === 'string') parts.push(translate('shared.auditLabels.con_el_token', { replace: d['viaApi'].replace(/^api:/, '') }));
  return parts;
}

const ALERT_CHANNEL_TYPE_LABELS: Record<string, string> = {
  webhook: 'webhook',
  get email() {
    return translate('shared.auditLabels.correo');
  },
};

/** Detalle de un canal de alertas: tipo, destino (sin secretos) y qué cambió. */
function alertsDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['type'] === 'string')
    parts.push(ALERT_CHANNEL_TYPE_LABELS[d['type']] ?? d['type']);
  if (typeof d['host'] === 'string') parts.push(d['host']);
  if (typeof d['recipients'] === 'number') parts.push(translate('shared.auditLabels.destinatario_s', { recipients: d['recipients'] }));
  if (d['enabled'] === false) parts.push(translate('shared.auditLabels.desactivado'));
  if (d['secretChanged'] === true) parts.push(translate('shared.auditLabels.secreto_de_firma_cambiado'));
  if (Array.isArray(d['fields'])) parts.push(`campos: ${d['fields'].join(', ')}`);
  if (typeof d['error'] === 'string') parts.push(d['error']);
  return parts;
}

const CONNECTION_FAILURE_LABELS: Record<string, string> = {
  get host_key_mismatch() {
    return translate('shared.auditLabels.la_host_key_no');
  },
  get unreachable() {
    return translate('shared.auditLabels.no_responde');
  },
};

/** Detalle de un cambio de dirección o de una unión de duplicados (issue #9). */
function connectionDetail(event: AuditEvent): string[] {
  const d = event.details;
  const parts: string[] = [];
  if (typeof d['from'] === 'string' && typeof d['to'] === 'string')
    parts.push(`${d['from']} → ${d['to']}`);
  else if (typeof d['to'] === 'string') parts.push(`→ ${d['to']}`);
  if (typeof d['fingerprintFrom'] === 'string' || typeof d['fingerprintTo'] === 'string')
    parts.push(translate('shared.auditLabels.huella', { String: String(d['fingerprintFrom'] ?? '—'), String1: String(d['fingerprintTo'] ?? '—') }));
  if (typeof d['duplicateName'] === 'string') parts.push(translate('shared.auditLabels.duplicado_retirado', { duplicateName: d['duplicateName'] }));
  if (d['previousAccessRemoved'] === true) parts.push(translate('shared.auditLabels.clave_anterior_borrada'));
  if (typeof d['failure'] === 'string')
    parts.push(`rechazado: ${CONNECTION_FAILURE_LABELS[d['failure']] ?? d['failure']}`);
  return parts;
}

const CONNECTION_ACTIONS = new Set([
  'asset.connection_changed',
  'asset.duplicate_merged',
]);

/** Detalle legible de un evento (en español, sin claves internas). */
export function auditDetail(event: AuditEvent): string {
  const d = event.details;
  const parts: string[] = [];
  if (CONNECTION_ACTIONS.has(event.action)) return connectionDetail(event).join(' · ');
  if (event.action.startsWith('vault.')) return vaultDetail(event).join(' · ');
  if (event.action.startsWith('terminal.')) return terminalDetail(event).join(' · ');
  if (event.action.startsWith('access.')) return accessDetail(event).join(' · ');
  if (event.action.startsWith('finding.')) return findingDetail(event).join(' · ');
  if (event.action.startsWith('alerts.')) return alertsDetail(event).join(' · ');
  if (event.action.startsWith('asset.bulk_')) parts.push(...bulkDetail(d));
  else if (event.action.startsWith('api_token.')) {
    if (typeof d['prefix'] === 'string') parts.push(`${d['prefix']}…`);
    if (typeof d['scope'] === 'string')
      parts.push(API_TOKEN_SCOPE_LABELS[d['scope']] ?? d['scope']);
    if (typeof d['expiresAt'] === 'string')
      parts.push(translate('shared.auditLabels.caduca_el', { Date: new Date(d['expiresAt']).toLocaleDateString(activeLocale()) }));
    if (typeof d['owner'] === 'string' && d['byOwner'] === false)
      parts.push(translate('shared.auditLabels.de_2', { owner: d['owner'] }));
  }
  if (typeof d['viaApi'] === 'string') parts.push(translate('shared.auditLabels.con_el_token', { replace: d['viaApi'].replace(/^api:/, '') }));
  if (parts.length && (event.action.startsWith('asset.bulk_') || event.action.startsWith('api_token.')))
    return parts.join(' · ');
  if (d['method'] === 'oidc') parts.push('OIDC');
  if (typeof d['action'] === 'string' && Object.hasOwn(SENSITIVE_ACTIONS, d['action']))
    parts.push(SENSITIVE_ACTIONS[d['action'] as keyof typeof SENSITIVE_ACTIONS]);
  // En el rechazo de una acción sensible, `method` es lo que se pide (no con qué se entró).
  for (const key of event.action === 'auth.reauth_required' ? ['mfa'] : ['method', 'mfa']) {
    const value = d[key];
    if (typeof value === 'string' && value in MFA_METHOD_LABELS) parts.push(MFA_METHOD_LABELS[value]);
  }
  if (typeof d['recoveryCodesLeft'] === 'number')
    parts.push(translate('shared.auditLabels.quedan_codigos_de_recuperacion', { recoveryCodesLeft: d['recoveryCodesLeft'] }));
  if (d['replaced'] === true) parts.push(translate('shared.auditLabels.cambio_de_dispositivo'));
  if (d['sessionClosed'] === true) parts.push('demasiados intentos: vuelve a entrar');
  if (typeof d['reason'] === 'string')
    parts.push(LOGIN_FAILURE_LABELS[d['reason']] ?? d['reason']);
  if (d['from'] !== undefined && d['to'] !== undefined)
    parts.push(`${ROLE_LABELS[String(d['from'])] ?? d['from']} → ${ROLE_LABELS[String(d['to'])] ?? d['to']}`);
  if (d['nameFrom'] !== undefined && d['nameTo'] !== undefined)
    parts.push(`«${d['nameFrom']}» → «${d['nameTo']}»`);
  if (d['restored'] === true) parts.push(translate('shared.auditLabels.vuelve_al_nombre_descubierto'));
  if (list(d['added'])) parts.push(translate('shared.auditLabels.anadidos', { list: list(d['added']) }));
  if (list(d['removed'])) parts.push(`quitados: ${list(d['removed'])}`);
  if (typeof d['lengthTo'] === 'number')
    parts.push(
      d['lengthTo'] === 0 ? translate('shared.auditLabels.notas_borradas') : translate('shared.auditLabels.caracteres', { lengthTo: d['lengthTo'] }),
    );
  if (event.action === 'tag.deleted' && typeof d['assets'] === 'number')
    parts.push(translate('shared.auditLabels.quitado_de', { assets: d['assets'], assets1: d['assets'] === 1 ? translate('shared.auditLabels.asset') : translate('shared.auditLabels.assets_2') }));
  if ('colorTo' in d) parts.push(translate('shared.auditLabels.color', { ninguno: d['colorFrom'] ?? translate('shared.auditLabels.ninguno'), ninguno1: d['colorTo'] ?? translate('shared.auditLabels.ninguno') }));
  if (typeof d['project'] === 'string') parts.push(translate('shared.auditLabels.proyecto', { project: d['project'] }));
  if (typeof d['mode'] === 'string')
    parts.push(d['mode'] === 'exclude' ? translate('shared.auditLabels.excepcion_excluido') : translate('shared.auditLabels.incluido_con_su_contenido'));
  if (typeof d['members'] === 'number') parts.push(translate('shared.auditLabels.fila_s_de_pertenencia', { members: d['members'] }));
  if (typeof d['role'] === 'string' && (event.action === 'user.created' || d['method'] === 'oidc'))
    parts.push(translate('shared.auditLabels.rol_2', { role: d['role'] }));
  if (d['roleKept'] === 'last_admin') parts.push(translate('shared.auditLabels.se_conserva_es_el'));
  if (list(d['groups'])) parts.push(`grupos: ${list(d['groups'])}`);
  if (typeof d['providerError'] === 'string') parts.push(`«${d['providerError']}»`);
  if (d['providerLogout'] === true) parts.push(translate('shared.auditLabels.tambien_en_el_proveedor'));
  if (typeof d['sessionsRevoked'] === 'number' && d['sessionsRevoked'] > 0)
    parts.push(translate('shared.auditLabels.sesion_es_cerrada_s', { sessionsRevoked: d['sessionsRevoked'] }));
  if (typeof d['apiAccessRevoked'] === 'number' && d['apiAccessRevoked'] > 0)
    parts.push(translate('shared.auditLabels.token_s_de_api', { apiAccessRevoked: d['apiAccessRevoked'] }));
  if (d['forced'] === true || d['forcedChange'] === true)
    parts.push(translate('shared.auditLabels.contrasena_temporal'));
  if (typeof d['affected'] === 'number')
    parts.push(translate('shared.auditLabels.asset_s_con_su', { affected: d['affected'] }));
  if (Array.isArray(d['fields'])) parts.push(`campos: ${d['fields'].join(', ')}`);
  if (typeof d['statusFrom'] === 'string')
    parts.push(translate('shared.auditLabels.estado', { statusFrom: d['statusFrom'], statusTo: d['statusTo'] }));
  if (typeof d['via'] === 'string')
    parts.push(d['via'] === 'enrollment' ? translate('shared.auditLabels.con_script_de_alta') : translate('shared.auditLabels.a_mano'));
  if (typeof d['authMode'] === 'string')
    parts.push(d['authMode'] === 'ca_certificate' ? translate('shared.auditLabels.ca_ssh') : translate('shared.auditLabels.clave_estatica'));
  for (const field of Object.keys(POLICY_FIELD_LABELS)) {
    const fromKey = `${field}From`;
    const toKey = `${field}To`;
    if (fromKey in d || toKey in d)
      parts.push(
        `${POLICY_FIELD_LABELS[field]}: ${policyValue(d[fromKey])} → ${policyValue(d[toKey])}`,
      );
  }
  if (typeof d['jobs'] === 'number') {
    const skipped = d['skipped'] ? translate('shared.auditLabels.omitido_s_2', { skipped: d['skipped'] }) : '';
    parts.push(translate('shared.auditLabels.escaneo_s', { jobs: d['jobs'], skipped }));
  }
  if (d['scope'] === 'all') parts.push(translate('shared.auditLabels.todas_las_raices_vencidas'));
  return parts.join(' · ');
}
