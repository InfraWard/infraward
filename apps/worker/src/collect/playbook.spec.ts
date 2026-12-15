import {
  expandQuery,
  INFRAWARD_QUERY_HELPER,
  NGINX_ROUTES_SCRIPT,
  PODMAN_USERS_SCRIPT,
  PROCESS_PACKAGES_SCRIPT,
  SSHD_AUTH_SCRIPT,
  AUTH_LOG_SCRIPT,
  type PrivilegedQueryName,
} from '@infraward/connectors';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/** La fecha del log de autenticación (v9) que pasa el worker: aquí, una de ejemplo. */
const SINCE = '1793700000';
const sample = (a: string) => (a === '"{{ infraward_authlog_since }}"' ? SINCE : a);

const PLAYBOOK = readFileSync(
  new URL('../../../../ansible/collect/collect.yml', import.meta.url),
  'utf8',
);

/**
 * El playbook pide al ayudante de root cada consulta por su nombre (`query`) y, en un CT por pct
 * exec, ejecuta el comando real (`argv`): los dos tienen que ser los de `PRIVILEGED_QUERIES`.
 */
describe('collect.yml', () => {
  const items = [
    ...PLAYBOOK.matchAll(
      /^ {8}- \{ key: (\S+), bin: (\S+), query: (\S+), (?:args: \[(.*?)\], )?argv: \[(.*)\] \}$/gm,
    ),
  ].map(([, key, bin, query, args, argv]) => ({
    key,
    bin,
    query: query as PrivilegedQueryName,
    args: args ? args.split(', ').map(sample) : [],
    argv: argv
      .split(', ')
      .map((a) => a.replace(/^"\{% raw %\}(.*)\{% endraw %\}"$/, '$1'))
      .map((a) =>
        a === '"{{ infraward_nginx_filter }}"'
          ? NGINX_ROUTES_SCRIPT
          : a === '"{{ infraward_process_filter }}"'
            ? PROCESS_PACKAGES_SCRIPT
            : a === '"{{ infraward_sshd_filter }}"'
              ? SSHD_AUTH_SCRIPT
              : a === '"{{ infraward_podman_users_filter }}"'
                ? PODMAN_USERS_SCRIPT
                : a === '"{{ infraward_authlog_filter }}"'
                  ? AUTH_LOG_SCRIPT
                  : sample(a),
      ),
  }));

  it('cada consulta del ayudante es exactamente la de PRIVILEGED_QUERIES', () => {
    expect(items.map((i) => i.key)).toEqual([
      'pveversion',
      'plesk',
      'docker',
      'podman',
      'podman_users',
      'ss',
      'dmidecode',
      'nginx',
      'processes',
      'sshd',
      'authlog',
    ]);
    for (const item of items) {
      expect(expandQuery({ name: item.query, args: item.args }), item.key).toEqual(item.argv);
      // nginx: `sh -c <filtro> sh nginx -T`; procesos: `sh -c <script> sh` (sin comando). Los
      // usuarios de Podman rootless (otro script) solo se miran donde hay Podman; el log de
      // autenticación (v9) lleva la fecha, no un comando.
      expect(
        item.key === 'podman_users'
          ? 'podman'
          : item.argv[0] === 'sh'
            ? item.args.length
              ? 'sh'
              : (item.argv[4] ?? 'sh')
            : item.argv[0],
      ).toBe(item.bin);
    }
  });

  it('los scripts de nginx y de procesos se pueden pasar a Ansible sin que los interprete Jinja', () => {
    expect(NGINX_ROUTES_SCRIPT).not.toMatch(/\{\{|\{%|\{#/);
    expect(PROCESS_PACKAGES_SCRIPT).not.toMatch(/\{\{|\{%|\{#/);
    expect(SSHD_AUTH_SCRIPT).not.toMatch(/\{\{|\{%|\{#/);
    expect(PODMAN_USERS_SCRIPT).not.toMatch(/\{\{|\{%|\{#/);
    expect(AUTH_LOG_SCRIPT).not.toMatch(/\{\{|\{%|\{#/);
  });

  it('por SSH, solo `sudo -n <ayudante> <consulta>`; nunca become', () => {
    expect(PLAYBOOK).toContain(
      `infraward_query_prefix: [sudo, -n, ${INFRAWARD_QUERY_HELPER}]`,
    );
    expect(PLAYBOOK).toContain(
      'argv: "{{ (infraward_query_prefix + [item.query] + (item.args | default([]))) if infraward_query_prefix else item.argv }}"',
    );
    expect(PLAYBOOK).not.toMatch(/^\s*become:/m);
  });
});
