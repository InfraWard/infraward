import { TranslocoPipe, translate } from '@jsverse/transloco';
import { Component, DestroyRef, inject, signal, type OnInit } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import {
  FormBuilder,
  FormsModule,
  ReactiveFormsModule,
  Validators,
} from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { CheckboxModule } from '@openng/optimus-ui/checkbox';
import { InputNumberModule } from '@openng/optimus-ui/inputnumber';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { MultiSelectModule } from '@openng/optimus-ui/multiselect';
import { RadioButtonModule } from '@openng/optimus-ui/radiobutton';
import { SelectModule } from '@openng/optimus-ui/select';
import {
  INVENTORY_POLICY_PRESETS,
  INVENTORY_RULE_FIELDS,
  type InventoryPolicyFields,
  type SshAuthMode,
} from '@infraward/shared-types';
import { firstValueFrom, startWith } from 'rxjs';
import { EnrollmentApi } from '../../core/api/enrollment-api';
import { SettingsApi } from '../../core/api/settings-api';
import { AuthService } from '../../core/auth/auth.service';
import { OrganizationStore } from '../../core/organization-store';
import { apiErrorMessage } from '../../shared/api-errors';
import { PolicyForm } from '../../shared/policy-form';
import { TagEditor } from '../../shared/tag-editor';
import { IssuedCommands } from './issued-commands';

/** Igual que la validación de la API: hostname/IPv4 (sin guion inicial) o IPv6 sin corchetes. */
export const HOST_PATTERN = /^(?!-)[A-Za-z0-9.-]{1,253}$|^[0-9A-Fa-f:]{2,39}$/;

/** Primer paso del alta: datos del servidor y opciones del script. */
@Component({
  selector: 'app-enroll-start',
  imports: [TranslocoPipe, 
    ReactiveFormsModule,
    FormsModule,
    RouterLink,
    MultiSelectModule,
    SelectModule,
    PolicyForm,
    TagEditor,
    ButtonModule,
    CardModule,
    CheckboxModule,
    InputNumberModule,
    InputTextModule,
    MessageModule,
    RadioButtonModule,
  ],
  template: `
    <nav class="crumbs" [attr.aria-label]="'enrollment.enrollStart.ruta' | transloco">
      <a routerLink="/inventory"
        ><i class="bi bi-diagram-3" aria-hidden="true"></i> {{ 'enrollment.enrollStart.inventario' | transloco }}</a
      >
      <i class="bi bi-chevron-right" aria-hidden="true"></i>
      <span aria-current="page">{{ 'enrollment.enrollStart.anadir_servidor' | transloco }}</span>
    </nav>
    <header class="enroll-head">
      <span class="head-icon" aria-hidden="true"><i class="bi bi-hdd-rack"></i></span>
      <div>
        <h1>{{ 'enrollment.enrollStart.anadir_servidor' | transloco }}</h1>
        <p class="muted">{{ 'enrollment.enrollStart.genera_un_comando_ejecutalo' | transloco }}</p>
      </div>
    </header>

    <div class="layout">
      <form [formGroup]="form" (ngSubmit)="submit()" class="form" novalidate>
        <section class="step">
          <h2><span class="num">1</span> {{ 'enrollment.enrollStart.servidor' | transloco }}</h2>
          <div class="row top">
            <div class="field grow">
              <label for="host">{{ 'enrollment.enrollStart.ip_o_hostname' | transloco }}</label>
              <input
                pInputText
                id="host"
                formControlName="host"
                [placeholder]="'enrollment.enrollStart.192_0_2_10' | transloco"
                autocomplete="off"
                [invalid]="form.controls.host.invalid && form.controls.host.touched"
                fluid
              />
              <small class="muted">{{ 'enrollment.enrollStart.con_la_que_el' | transloco }}</small>
            </div>
            <div class="field port">
              <label for="port">{{ 'enrollment.enrollStart.puerto_ssh' | transloco }}</label>
              <p-inputnumber inputId="port" formControlName="port" [min]="1" [max]="65535" [useGrouping]="false" fluid />
            </div>
          </div>
          <div class="field">
            <label for="name">{{ 'enrollment.enrollStart.nombre' | transloco }} <span class="muted">{{ 'enrollment.enrollStart.opcional' | transloco }}</span></label>
            <input pInputText id="name" formControlName="name" [placeholder]="'enrollment.enrollStart.por_defecto_el_host' | transloco" fluid />
          </div>
        </section>

        <section class="step">
          <h2><span class="num">2</span> {{ 'enrollment.enrollStart.acceso' | transloco }}</h2>
          <fieldset class="tiles" data-field="authMode">
            <legend>{{ 'enrollment.enrollStart.como_entra_infraward_en' | transloco }}</legend>
            @if (caAvailable() === false) {
              <div class="tile disabled" data-option="ca-unavailable">
                <i class="bi bi-slash-circle tile-icon" aria-hidden="true"></i>
                <span class="tile-text">
                  <strong>{{ 'enrollment.enrollStart.certificados_de_vida_corta' | transloco }}</strong>
                  <small class="muted">{{ 'enrollment.enrollStart.ahora_mismo_ningun_proveedor' | transloco }}</small>
                </span>
              </div>
            } @else {
              <label class="tile" for="authCa" [class.selected]="form.controls.authMode.value === 'ca_certificate'">
                <p-radiobutton inputId="authCa" value="ca_certificate" formControlName="authMode" />
                <i class="bi bi-patch-check tile-icon" aria-hidden="true"></i>
                <span class="tile-text">
                  <strong>{{ 'enrollment.enrollStart.certificados_de_vida_corta_2' | transloco }} <span class="badge">{{ 'enrollment.enrollStart.recomendado' | transloco }}</span></strong>
                  <small class="muted">{{ 'enrollment.enrollStart.sin_claves_permanentes_cada' | transloco }}</small>
                </span>
              </label>
            }
            <label class="tile" for="authStatic" [class.selected]="form.controls.authMode.value === 'static_key'">
              <p-radiobutton inputId="authStatic" value="static_key" formControlName="authMode" />
              <i class="bi bi-key tile-icon" aria-hidden="true"></i>
              <span class="tile-text">
                <strong>{{ 'enrollment.enrollStart.clave_estatica' | transloco }}
                  @if (caAvailable() !== false) {
                    <span class="badge neutral">{{ 'enrollment.enrollStart.alternativa' | transloco }}</span>
                  }
                </strong>
                <small class="muted">{{ 'enrollment.enrollStart.una_clave_fija_en' | transloco }}</small>
              </span>
            </label>
          </fieldset>

          <div class="options">
            <label class="option" for="installSudo">
              <i class="bi bi-box-seam option-icon" aria-hidden="true"></i>
              <span class="tile-text">
                <strong>{{ 'enrollment.enrollStart.instalar_sudo_si_falta' | transloco }}<code>--install-sudo</code>)</strong>
                <small class="muted">
                  {{ 'enrollment.enrollStart.con_el_gestor_de' | transloco }} <code>sudo</code>.
                </small>
              </span>
              <p-checkbox inputId="installSudo" formControlName="installSudo" [binary]="true" />
            </label>
            @if (auth.can('users.manage')) {
              <label class="option" for="adminAccess" data-field="adminAccess"
                [class.disabled]="form.controls.authMode.value !== 'ca_certificate'">
                <i class="bi bi-person-gear option-icon" aria-hidden="true"></i>
                <span class="tile-text">
                  <strong>{{ 'enrollment.enrollStart.permitir_acceso_interactivo_de' | transloco }}</strong>
                  <small class="muted">
                    @if (form.controls.authMode.value === 'ca_certificate') {
                      {{ 'enrollment.enrollStart.crea_la_cuenta' | transloco }} <code>infraward-admin</code> {{ 'enrollment.enrollStart.con_sudo_que_solo' | transloco }}
                    } @else {
                      {{ 'enrollment.enrollStart.solo_con_certificados_de' | transloco }}
                    }
                  </small>
                </span>
                <p-checkbox inputId="adminAccess" formControlName="adminAccess" [binary]="true" />
              </label>
            }
          </div>
        </section>

        <section class="step">
          <details class="organize" data-enroll-organize [open]="organizeOpen()" (toggle)="toggleOrganize($any($event.target).open)">
            <summary>
              <h2><span class="num">3</span> {{ 'enrollment.enrollStart.organizacion_y_politica' | transloco }} <span class="muted optional">{{ 'enrollment.enrollStart.opcional_2' | transloco }}</span></h2>
              <small class="muted">{{ 'enrollment.enrollStart.se_aplican_antes_de' | transloco }}</small>
            </summary>
            @if (organizeOpen()) {
            <div class="organize-body">
              <div class="field">
                <span class="label" id="enroll-tags-label">{{ 'enrollment.enrollStart.tags' | transloco }}</span>
                <app-tag-editor
                  [tags]="tags()"
                  [editable]="true"
                  (tagsChange)="tags.set($event)"
                  aria-labelledby="enroll-tags-label"
                />
              </div>
              @if (auth.can('projects.write')) {
                <div class="field">
                  <label for="enroll-projects">{{ 'enrollment.enrollStart.proyectos' | transloco }}</label>
                  <p-multiselect
                    inputId="enroll-projects"
                    [options]="store.projects()"
                    optionLabel="name"
                    optionValue="id"
                    [ngModel]="projectIds()"
                    [ngModelOptions]="{ standalone: true }"
                    (ngModelChange)="projectIds.set($event ?? [])"
                    [placeholder]="'enrollment.enrollStart.ninguno_los_hereda_de' | transloco"
                    display="chip"
                    appendTo="body"
                    [fluid]="true"
                    data-field="projects"
                  />
                </div>
              }
              @if (auth.can('policy.write')) {
                <div class="field">
                  <label for="enroll-preset">{{ 'enrollment.enrollStart.plantilla_de_politica' | transloco }}</label>
                  <p-select
                    inputId="enroll-preset"
                    [options]="presets"
                    optionLabel="label"
                    optionValue="id"
                    [ngModel]="preset()"
                    [ngModelOptions]="{ standalone: true }"
                    (ngModelChange)="applyPreset($event)"
                    [placeholder]="'enrollment.enrollStart.a_medida' | transloco"
                    appendTo="body"
                    [fluid]="true"
                    data-field="preset"
                  />
                  <small class="muted">{{ presetDescription() }}</small>
                </div>
                <app-policy-form
                  [value]="policy()"
                  (valueChange)="setPolicy($event)"
                  id="enroll-policy"
                />
              }
            </div>
            }
          </details>
        </section>

        @if (error(); as message) {
          <p-message severity="error" icon="bi bi-exclamation-triangle" role="alert">{{ message }}</p-message>
        }

        <div class="actions">
          <p-button
            type="submit"
            [label]="'enrollment.enrollStart.generar_comando_de_alta' | transloco"
            icon="bi bi-terminal"
            [loading]="loading()"
            [disabled]="form.invalid"
          />
          <p-button [label]="'enrollment.enrollStart.cancelar' | transloco" severity="secondary" [text]="true" routerLink="/inventory" />
        </div>
      </form>

      <aside class="aside">
        <section class="panel">
          <h2>{{ 'enrollment.enrollStart.que_va_a_pasar' | transloco }}</h2>
          <ol class="timeline">
            <li><i class="bi bi-terminal" aria-hidden="true"></i>
              <span><strong>{{ 'enrollment.enrollStart.generas_el_comando' | transloco }}</strong><small class="muted">{{ 'enrollment.enrollStart.de_un_solo_uso' | transloco }}</small></span></li>
            <li><i class="bi bi-hdd" aria-hidden="true"></i>
              <span><strong>{{ 'enrollment.enrollStart.lo_ejecutas_en_el' | transloco }}</strong><small class="muted">{{ 'enrollment.enrollStart.como_root_crea_el' | transloco }} <code>inventory</code>{{ 'enrollment.enrollStart.de_solo_lectura' | transloco }}</small></span></li>
            <li><i class="bi bi-shield-check" aria-hidden="true"></i>
              <span><strong>{{ 'enrollment.enrollStart.infraward_verifica_y_recolecta' | transloco }}</strong><small class="muted">{{ 'enrollment.enrollStart.comprueba_la_host_key' | transloco }}</small></span></li>
          </ol>
        </section>
        <section class="panel requirements">
          <h2>{{ 'enrollment.enrollStart.el_servidor_necesita' | transloco }}</h2>
          <ul>
            <li><i class="bi bi-check2-circle" aria-hidden="true"></i> <span><strong>{{ 'enrollment.enrollStart.sudo' | transloco }}</strong>{{ 'enrollment.enrollStart.el_usuario_de_inventario' | transloco }}</span></li>
            <li><i class="bi bi-check2-circle" aria-hidden="true"></i> <span><strong>{{ 'enrollment.enrollStart.python3' | transloco }}</strong>{{ 'enrollment.enrollStart.la_recoleccion_usa_ansible' | transloco }}</span></li>
          </ul>
          <p class="note"><i class="bi bi-info-circle" aria-hidden="true"></i>
            <span><strong>{{ 'enrollment.enrollStart.proxmox_no_trae_sudo' | transloco }}</strong> {{ 'enrollment.enrollStart.marca_instalar_sudo_si' | transloco }}</span></p>
        </section>
      </aside>
    </div>
  `,
  styleUrls: ['./enrollment.scss', './enroll-start.scss'],
})
export class EnrollStart implements OnInit {
  private readonly api = inject(EnrollmentApi);
  private readonly settings = inject(SettingsApi);
  private readonly commands = inject(IssuedCommands);
  private readonly router = inject(Router);
  protected readonly auth = inject(AuthService);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly store = inject(OrganizationStore);

  /** Organización y política desde el alta (QoL-6b). */
  protected readonly organizeOpen = signal(false);
  protected readonly tags = signal<string[]>([]);
  protected readonly projectIds = signal<string[]>([]);
  protected readonly presets = [...INVENTORY_POLICY_PRESETS];
  protected readonly preset = signal<string | null>('standard');
  protected readonly policy = signal<InventoryPolicyFields>({});
  protected presetDescription(): string {
    return (
      this.presets.find((p) => p.id === this.preset())?.description ??
      translate('enrollment.enrollStart.regla_propia_a_medida')
    );
  }

  /** ¿Hay un proveedor sano con CA SSH? null mientras no se sabe. */
  protected readonly caAvailable = signal<boolean | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly form = inject(FormBuilder).nonNullable.group({
    host: ['', [Validators.required, Validators.pattern(HOST_PATTERN)]],
    port: [22, [Validators.required, Validators.min(1), Validators.max(65535)]],
    name: ['', Validators.maxLength(255)],
    installSudo: [false],
    // Sin marcar hasta saber si hay CA; si no se toca, decide la API (la misma regla).
    authMode: [null as SshAuthMode | null],
    // Acceso de administración (sesión 22): desmarcado y solo en modo CA.
    adminAccess: [{ value: false, disabled: true }],
  });

  protected applyPreset(id: string): void {
    const preset = this.presets.find((p) => p.id === id);
    if (!preset) return;
    this.preset.set(id);
    this.policy.set({ ...preset.fields });
  }

  /** Retocar el formulario deja de ser la plantilla (salvo que vuelva a coincidir). */
  protected setPolicy(fields: InventoryPolicyFields): void {
    this.policy.set(fields);
    const same = this.presets.find((p) =>
      INVENTORY_RULE_FIELDS.every(
        (f) =>
          JSON.stringify(p.fields[f] ?? null) === JSON.stringify(fields[f] ?? null),
      ),
    );
    this.preset.set(same?.id ?? null);
  }

  private organization(): Record<string, unknown> {
    const policy = Object.fromEntries(
      INVENTORY_RULE_FIELDS.filter(
        (f) => this.policy()[f] !== null && this.policy()[f] !== undefined,
      ).map((f) => [f, this.policy()[f]]),
    ) as InventoryPolicyFields;
    return {
      ...(this.tags().length ? { tags: this.tags() } : {}),
      ...(this.projectIds().length && this.auth.can('projects.write')
        ? { projectIds: this.projectIds() }
        : {}),
      ...(Object.keys(policy).length && this.auth.can('policy.write')
        ? { policy }
        : {}),
    };
  }

  /** Tags y proyectos se piden al abrir la sección (casi nadie la abre). */
  protected toggleOrganize(open: boolean): void {
    this.organizeOpen.set(open);
    if (!open) return;
    this.store.ensureProjects();
    this.store.ensureTags();
  }

  ngOnInit(): void {
    // La casilla del acceso de administración solo vale con certificados.
    this.form.controls.authMode.valueChanges
      .pipe(startWith(this.form.controls.authMode.value), takeUntilDestroyed(this.destroyRef))
      .subscribe((mode) => {
        const control = this.form.controls.adminAccess;
        if (mode === 'ca_certificate') control.enable({ emitEvent: false });
        else {
          control.setValue(false, { emitEvent: false });
          control.disable({ emitEvent: false });
        }
      });
    // Por defecto, certificados si hay CA; sin CA (o si no se puede saber), clave estática.
    const preselect = (ca: boolean) => {
      this.caAvailable.set(ca);
      if (!this.form.controls.authMode.dirty)
        this.form.controls.authMode.setValue(
          ca ? 'ca_certificate' : 'static_key',
        );
    };
    this.settings.secretProviders().subscribe({
      next: (providers) =>
        preselect(
          providers.some(
            (p) => p.healthy && p.capabilities.includes('ssh_certificates'),
          ),
        ),
      error: () => preselect(false),
    });
  }

  async submit(): Promise<void> {
    if (this.form.invalid || this.loading()) {
      this.form.markAllAsTouched();
      return;
    }
    this.loading.set(true);
    this.error.set(null);
    const { host, port, name, installSudo, authMode, adminAccess } = this.form.getRawValue();
    try {
      const res = await firstValueFrom(
        this.api.enroll({
          host: host.trim(),
          port,
          ...(name.trim() ? { name: name.trim() } : {}),
          installSudo,
          // Solo si se ha elegido: si no, la API usa CA cuando la hay (como la preselección).
          ...(this.form.controls.authMode.dirty && authMode
            ? { authMode }
            : {}),
          // Va con el modo explícito: el acceso de administración exige CA.
          ...(adminAccess && authMode === 'ca_certificate' && this.auth.can('users.manage')
            ? { adminAccess: 'operator' as const, authMode }
            : {}),
          ...this.organization(),
        }),
      );
      this.commands.set(res.enrollment);
      await this.router.navigate(['/assets', res.asset.id, 'enrollment']);
    } catch (err) {
      this.error.set(
        apiErrorMessage(err, translate('enrollment.enrollStart.no_se_pudo_dar')),
      );
    } finally {
      this.loading.set(false);
    }
  }
}
