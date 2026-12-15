import { translate } from '@jsverse/transloco';
import type { Routes } from '@angular/router';
import {
  authGuard,
  guestGuard,
  mfaSetupGuard,
  mfaVerifyGuard,
  passwordChangeGuard,
  permissionGuard,
} from './core/auth/auth.guards';
import { unsavedChangesGuard } from './shared/unsaved-changes';

export const routes: Routes = [
  {
    path: 'login',
    // Exacta: si no, su canMatch también se evaluaría para /login/mfa (y redirigiría en bucle).
    pathMatch: 'full',
    canMatch: [guestGuard],
    get title() {
    return translate('appRoutesTs.appRoutes.entrar_infraward');
  },
    loadComponent: () => import('./features/login/login').then((m) => m.Login),
  },
  {
    path: 'login/mfa',
    canMatch: [mfaVerifyGuard],
    get title() {
    return translate('appRoutesTs.appRoutes.verificacion_en_dos_pasos');
  },
    loadComponent: () =>
      import('./features/mfa/mfa-verify').then((m) => m.MfaVerify),
  },
  {
    path: 'mfa-setup',
    canMatch: [mfaSetupGuard],
    get title() {
    return translate('appRoutesTs.appRoutes.configura_la_verificacion_en');
  },
    loadComponent: () =>
      import('./features/mfa/mfa-setup-page').then((m) => m.MfaSetupPage),
  },
  {
    path: 'change-password',
    canMatch: [passwordChangeGuard],
    get title() {
    return translate('appRoutesTs.appRoutes.cambiar_contrasena_infraward');
  },
    loadComponent: () =>
      import('./features/change-password/change-password').then(
        (m) => m.ChangePassword,
      ),
  },
  {
    path: '',
    canMatch: [authGuard],
    loadComponent: () => import('./layout/shell').then((m) => m.Shell),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
      {
        path: 'dashboard',
        get title() {
    return translate('appRoutesTs.appRoutes.panel_infraward');
  },
        loadComponent: () =>
          import('./features/dashboard/dashboard').then((m) => m.Dashboard),
        canDeactivate: [unsavedChangesGuard],
      },
      {
        path: 'inventory',
        get title() {
    return translate('appRoutesTs.appRoutes.inventario_infraward');
  },
        loadComponent: () =>
          import('./features/inventory/inventory-tree').then(
            (m) => m.InventoryTree,
          ),
      },
      {
        path: 'projects',
        get title() {
    return translate('appRoutesTs.appRoutes.proyectos_infraward');
  },
        loadComponent: () =>
          import('./features/projects/project-list').then((m) => m.ProjectList),
      },
      {
        path: 'projects/:id',
        get title() {
    return translate('appRoutesTs.appRoutes.proyecto_infraward');
  },
        canDeactivate: [unsavedChangesGuard],
        loadComponent: () =>
          import('./features/projects/project-detail').then(
            (m) => m.ProjectDetail,
          ),
      },
      {
        path: 'vulnerabilities',
        get title() {
    return translate('appRoutesTs.appRoutes.vulnerabilidades_infraward');
  },
        loadComponent: () =>
          import('./features/vulnerabilities/vulnerability-list').then(
            (m) => m.VulnerabilityList,
          ),
      },
      {
        path: 'vulnerabilities/affected',
        get title() {
    return translate('appRoutesTs.appRoutes.estoy_afectado_infraward');
  },
        loadComponent: () =>
          import('./features/vulnerabilities/affected-page').then(
            (m) => m.AffectedPage,
          ),
      },
      {
        path: 'vulnerabilities/:id',
        get title() {
    return translate('appRoutesTs.appRoutes.vulnerabilidad_infraward');
  },
        loadComponent: () =>
          import('./features/vulnerabilities/vulnerability-detail').then(
            (m) => m.VulnerabilityDetail,
          ),
      },
      {
        path: 'activity',
        get title() {
    return translate('appRoutesTs.appRoutes.actividad_infraward');
  },
        loadComponent: () =>
          import('./features/activity/activity').then((m) => m.Activity),
      },
      {
        path: 'activity/:id',
        get title() {
    return translate('appRoutesTs.appRoutes.ejecucion_actividad_infraward');
  },
        loadComponent: () =>
          import('./features/activity/activity-run').then((m) => m.ActivityRun),
      },
      {
        path: 'vault',
        canMatch: [permissionGuard('vault.manage')],
        get title() {
    return translate('appRoutesTs.appRoutes.caja_fuerte_infraward');
  },
        loadComponent: () =>
          import('./features/vault/vault-page').then((m) => m.VaultPage),
      },
      {
        path: 'settings',
        get title() {
    return translate('appRoutesTs.appRoutes.ajustes_infraward');
  },
        loadComponent: () =>
          import('./features/settings/settings').then((m) => m.Settings),
      },
      {
        path: 'enroll',
        canMatch: [permissionGuard('assets.write')],
        get title() {
    return translate('appRoutesTs.appRoutes.anadir_servidor_infraward');
  },
        loadComponent: () =>
          import('./features/enrollment/enroll-start').then(
            (m) => m.EnrollStart,
          ),
      },
      {
        path: 'assets/:id/enrollment',
        get title() {
    return translate('appRoutesTs.appRoutes.alta_infraward');
  },
        loadComponent: () =>
          import('./features/enrollment/enroll-progress').then(
            (m) => m.EnrollProgress,
          ),
      },
      {
        // Terminal web (sesión 22): su propia pestaña; pregunta antes de salir con la sesión abierta.
        path: 'assets/:id/terminal',
        get title() {
    return translate('appRoutesTs.appRoutes.terminal_infraward');
  },
        canDeactivate: [
          (page: { canLeave(): boolean }) => page.canLeave(),
        ],
        loadComponent: () =>
          import('./features/terminal/terminal-page').then((m) => m.TerminalPage),
      },
      {
        path: 'assets/:id',
        get title() {
    return translate('appRoutesTs.appRoutes.asset_infraward');
  },
        loadComponent: () =>
          import('./features/asset-detail/asset-detail').then(
            (m) => m.AssetDetail,
          ),
      },
    ],
  },
  { path: '**', redirectTo: '' },
];
