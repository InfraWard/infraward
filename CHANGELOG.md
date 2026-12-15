# Changelog

All notable changes to InfraWard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-15

**Upgrading from 0.6.x:** PostgreSQL moves to the Debian-based image and an existing data directory must be migrated with a dump and restore (see the upgrade note under *Changed*; `init.sh` stops until it is done), and servers need the enrollment script re-run to get sudoers v9 (access alerts); until then they keep working but their Access tab stays empty.

### Added

- Change a server's address (#9): a new IP, another DNS name or another SSH port without retiring it or losing its history (findings, SBOM, snapshots, tags, projects and children stay). «Cambiar dirección» in the asset page (or `PATCH /assets/{id}/connection`, `assets.write` plus recent re-authentication) first has the worker read the host keys at the new address and only saves it if one of them is the pinned one; otherwise nothing is saved and the reason is shown. A collection is queued at the new address and the change, with the previous and new address, is audited. A server enrolled without a name now takes its collected hostname instead of keeping the old IP.
- Merge a duplicate into its original: the original takes the duplicate's connection, key or CA mode and admin access, and the duplicate is retired. This is also how a reinstalled server gets its new host key: re-run the enrollment script (which reads the fingerprints on the server itself) and merge the resulting duplicate; when the pinned host keys differ, the merge needs the new admin-only `assets.host_key` permission and typing the original's name. A host key read over the network is never pinned from the web.
- When a server with a fixed IP stops responding, InfraWard suggests its new address if a Proxmox CT/VM with its machine-id or hostname, or an A/AAAA DNS record with its name, points to a single other IP (new `connection_suggested` notification). It is never applied on its own.
- «Historial» card in the asset page with its latest audit events (requires `audit.read`).
- "Am I affected?" (#5): a new page under Vulnerabilities that tells in seconds which assets have a package (or its distro source package, e.g. `linux` or `openssl`) according to their stored SBOMs and, given a version range, whether the installed version falls in it with the distro's own version rules (dpkg, rpm, apk), including whether a kernel package is the running one. No SSH and no Trivy involved; selected assets can be rescanned from the results. Packages now keep their source package name and version; SBOMs stored before this version are filled in on their next re-evaluation.
- Watch for new CVEs: every 15 minutes (`CVE_WATCH_INTERVAL`) the worker reads the new distro advisories from OSV (`CVE_WATCH_OSV_URL`) for the distributions present in the inventory and, for CVEs the Trivy database does not know yet, creates unconfirmed early warnings on the assets whose installed version is affected, with a notification that also goes out through the alert channels. Trivy later confirms or dismisses each warning (forcing a database download and re-evaluation when needed); they expire after 14 days and can be dismissed by hand. The filter (minimum severity, unrated advisories, KEV only) is configurable.
- Access alerts (#11, phase 1): on every collection InfraWard reads the server's authentication log (sshd, sudo and su from the journal, or `/var/log/auth.log`/`/var/log/secure`) and the fingerprints of the `authorized_keys`, filtered on the server itself by the root helper: only normalized lines (time, type, user, source IP, method) leave the server, never sudo commands or keys. It alerts on bursts of failed SSH logins from an IP, root logins, logins from a network not seen before on that server, failed sudo or sudo by a user who did not use it, and keys added to or removed from `authorized_keys`. InfraWard's own accounts (`inventory`, `infraward-admin`) logging in with their key or certificate are ignored only from InfraWard's IPs (the one each server sees during collection, plus `AUTH_OWN_SOURCES` for a gateway or worker behind another address); by password or from any other IP they alert. The first read only learns. Alerts go to the bell and the alert channels as a single `auth_alert` per collection. New "Accesos" tab on servers and CTs (requires `assets.operate`), rules in Settings › Inventario, and a new `authAlerts` field in the inventory policy to turn it off per asset, tag or project. Events are kept `AUTH_EVENTS_RETENTION_DAYS` (90). Requires sudoers v9: re-run the enrollment script (until then, a note).
- English and Spanish interface (#6), English by default: each user picks the language in Settings › Profile (also on the login page); without a choice, the browser's language is used. Dates and numbers follow the language. API errors now carry a stable `code` and an English `message` (plus `params`), which the web shows translated; notifications keep an English `message` for the alert channels and a structured `text` that the bell shows in the reader's language. What still came from the backend in Spanish is now in English: job progress messages and errors (Activity, the asset page, the test of an alert channel), the run logs, the reasons and warnings of collections, scans and discoveries, the domain paths and the OpenAPI descriptions (`/docs`); making them multilingual is tracked in #21. Server logs and the enrollment script keep their Spanish texts for now.
- Read-only MCP server (`apps/mcp`) to query the inventory from an AI assistant (Claude Desktop, Cursor, VS Code, Claude Code…) in natural language. It is built on the MCP TypeScript SDK v2 (`@modelcontextprotocol/server`), runs locally over stdio, authenticates with a personal API token (`INFRAWARD_URL`, `INFRAWARD_TOKEN`) and only calls existing `GET` endpoints of the API: assets and their detail, relations, domains and vulnerabilities, vulnerabilities across the inventory and one CVE's affected tree, the dashboard summary, upcoming domain and certificate expirations, projects, tags, notifications and job runs. Lists are paged and long answers are cut; API errors (expired token, missing permission…) come back as clear tool errors. See `apps/mcp/README.md`.
- Outbound alerts per asset: each webhook or email channel can now be limited to some assets, by picking specific assets (each one with everything it contains, so picking a server also covers its CTs, VMs and containers) and/or with a filter in the inventory search syntax (`tag:prod tipo:servidor -estado:retirado`, `ip:10.0.0.0/24`, `proyecto:<name>`…). With both picked assets and a filter, an asset has to match both. A notification goes out through the channel when any of the assets it is about matches (the listed assets, or the main one when it only lists CVEs), and **only with the matching ones**: the items, the total and the message are trimmed for that channel, and the webhook payload says the original total in the new `filteredFrom` field. Notifications that are not about any asset only go to channels without an asset filter. Channels without a filter, including all existing ones, keep receiving everything; a channel whose picked assets have all been deleted receives nothing (instead of everything) until it is edited, and Settings › Alertas and the API (`missingAssetIds`, `assetScopeOrphaned`) flag it. Set it in Settings › Alertas («De qué assets») or with the new `assetIds` and `assetQuery` fields of `POST`/`PATCH /alerts/channels`; the API rejects unknown assets and filters with anything the search would ignore (an unknown key, a vulnerability-only key, an invalid value).

### Changed

- API error messages, export file names and labels written by the server (audit targets, bulk-operation results, scan skip reasons) are now in English; clients should rely on the error `code` rather than on the message text.
- `TRIVY_DB_MAX_AGE` and `SBOM_REEVALUATE_INTERVAL` now default to 6 hours (were 12 and 24), so a newly published CVE shows up sooner.
- PostgreSQL now runs on the Debian-based `postgres:18` image instead of `postgres:18-alpine`, in the example deployment, the development compose file, CI and the e2e tests (Testcontainers). The example `compose.yml` runs it as `999:999` (the `postgres` user of the Debian image) and `init.sh` creates `data/postgres` with that owner.

  **Upgrade note:** an existing `data/postgres` (or the `postgres-data` volume of the development compose file) created with the Alpine image cannot be reused by just changing its owner. The Debian image sorts text with glibc instead of musl, so after a `chown` (which the image's entrypoint does by itself in the development compose file, where it runs as root) PostgreSQL starts without any warning but text indexes (such as unique names) are out of order and some lookups miss rows that exist. `init.sh` now stops when it finds a `data/postgres` created by the Alpine image (owner `70`) instead of fixing its owner. Move the data with a dump: `pg_dump -Fc` with the previous version still running, move `data/postgres` aside, run the new `init.sh`, start `postgres` and `pg_restore` the dump before starting the rest. If a dump is not possible, `chown -R 999:999 data/postgres` followed by `reindexdb --all` before starting the API also works (`ALTER DATABASE … REFRESH COLLATION VERSION` fails on these databases because musl records no collation version). The steps are in the README, "Migrar desde postgres:18-alpine".

  Lists sorted by name in the database now follow glibc's `en_US.utf8` rules instead of plain byte order (musl): case and punctuation only break ties, so for example `red6` now comes before `red-app` and `Zeta` after `beta`.

- Faster pages with large inventories: new indexes (`upper(vulnerability_id)`, `findings(package_name)` and, when the database user can create the `pg_trgm` extension, trigram indexes on package names) make the CVE page and the global search much faster (on a test inventory with 725,000 findings: CVE page 559 → 6 ms, searching a package 9.4 s → 0.23 s). The Activity list no longer counts every run on each refresh (158 → 18 ms with 200,000 runs), the vulnerability list fetches what it hides in parallel, and project statistics are cheaper. Responses are unchanged.
- The web app pauses its automatic refreshes while the tab is hidden and resumes them when you come back, the global search cancels outdated requests, and nginx now also compresses responses behind another proxy (`gzip_proxied any`, `gzip_vary on`).

### Fixed

- Tooltips no longer overflow the right edge of the page or get squeezed to one word per line next to it (e.g. "Certificado de la CA SSH" on the asset page, "Tiene log" in Activity, "Panel" and "Vulnerabilidades" in the project list): they keep their natural width and open on the first side where they fit, or are shifted inside the window.
- Security updates: `ws` 8.23.2 in the API and the worker (GHSA-37g9-w4hg-h9qr, memory exhaustion through automatic pong replies) and `cross-spawn` 7.1.2 through an override (GHSA-ghv9-86vm-4v8m, GHSA-w3gc-668g-rf8f; only reachable on Windows, pulled by `argon2`'s install script).
- `deploy/example/init.sh` now checks and fixes the owner and permissions of the existing files in `secrets/` (not only the ones it creates), so keys restored, copied or edited by hand no longer stop the containers from reading them: `1000:1000` and `400` for the files read by the API, worker and gateway, `440` for the Redis password (read by Redis through its group) and `100:1000` and `400` for the OpenBao unseal key. It also leaves `secrets/` with `700` and stops with a clear message when it cannot write there.
- The path of a domain that reaches a reverse-proxy container whose routes InfraWard cannot read yet (Caddy configured with a Caddyfile, HAProxy, Envoy, an nginx whose configuration was not read) no longer ends "complete" at the proxy, as if the proxy were the service: it is now cut there with the new reason `proxy_no_routes` ("Cortado"), so the proxy is no longer recorded as the asset that serves the name. A destination pinned by hand still wins. A proxy that another proxy already picked by name (e.g. a Caddy behind Traefik labels) is still the final destination.
- Domain paths on Podman hosts: a port published by Podman (`conmon` in rootful, `rootlessport`/`pasta` in rootless, as seen by `ss`) is now a confirmed hop instead of a deduced one, and a proxy upstream pointing to the gateway of one of the host's Podman or Docker networks (e.g. `10.89.0.1`, taken from the network's facts) or to `host.containers.internal` now leads to the host.

## [0.6.0] - 2026-11-01

### Added

- Accept the risk of a finding: from the CVE page, the vulnerability list (in bulk) or by CVE across a project, with a mandatory reason and an optional expiry date (up to one year). Accepted findings stop counting as open but still show as affected in the CVE search; when the expiry date passes they reopen automatically with a notification, and a scan that no longer sees them marks them fixed. Accepting and reopening are audited and need the new `findings.accept` permission (admin and editor).
- Outbound alerts: the notifications of the in-app bell can also go out by webhook (JSON POST, optionally signed with HMAC-SHA256) or email (the worker's SMTP), configured by admins in Settings › Alertas with a per-channel filter and a test button. The webhook URL and signing secret are kept in the secrets manager, and the worker protects against SSRF (HTTPS only by default, no loopback, link-local or private targets unless allowed, no redirects, connects to the validated address). Deliveries run on their own `alerts` queue (`ALERTS_CONCURRENCY`) with retries, and a notification is only marked as sent once its deliveries are queued.
- Log of every collection, discovery and scan, viewable from the asset page ("Recolecciones" tab): the steps, every command the worker ran (ssh, ansible-playbook, trivy…) with its duration and exit code, the Ansible tasks, the end of the stderr of whatever failed and the result. Secrets, keys and tokens are redacted before saving, each run's log is capped (`COLLECTION_LOG_MAX_KB`, 256 KiB) and logs are deleted after `COLLECTION_LOG_RETENTION_DAYS` (30 days). Failed runs are highlighted and a running job refreshes until it finishes. New endpoints `GET /assets/{id}/runs` and `GET /assets/{id}/runs/{runId}/log`; reading a log requires the `assets.operate` permission (admin, editor, operator), since it carries error output from the servers.
- Redesigned Activity page. Each run now says where it came from: a bulk operation, another task (a collection that triggered a discovery, a reconciliation that queued collections…), the periodic inventory check, a manual request or an enrollment, with a link to the task or bulk operation that launched it, and the list can be filtered by origin. Clicking a run opens its own page (`/activity/{id}`) with its timing, the tasks it launched and its log, also for runs without an asset. The asset's "Recolecciones" tab, the "Actividad reciente" widget and the bulk-operation result link to it. New endpoints `GET /jobs/runs/{id}` and `GET /jobs/runs/{id}/log` (the log requires `assets.operate`) and the `origin` filter on `GET /jobs`. Runs recorded before this version show no origin.
- Podman support (part of #10): hosts with Podman get the new `podman-host` role and their containers, images, volumes and networks are inventoried with the native `podman` CLI, without `podman-docker` or a root socket. Pods (the pod's infra container is skipped) and quadlet/systemd containers (`PODMAN_SYSTEMD_UNIT`) are shown on the container. Rootless Podman users are detected automatically with read-only signals (running containers, an active user socket, or container storage in their home) and listed in the new «Usuarios de Podman» card of the server; their containers are inventoried, through each user's own Podman socket and marked with their user, once the user is enabled. «Habilitar» shows a command to copy and run with sudo (it turns on linger and the user's `podman.socket` and adds the user to `/etc/infraward/podman-users`, which remains the server-side consent) or, if the server has the admin access and you can open a terminal, runs it as `infraward-admin` in a new read-only terminal where you see the command and its output without being able to type. The enrollment option `--podman-users=<user,…>` is kept as an optional override. Detected users that are not enabled, and enabled users without an active socket, raise a warning on the server. Images are scanned with `podman save --format docker-archive`, the web terminal opens in rootful Podman containers, and Docker and Podman can coexist on the same host. A read-only terminal action never runs when the page loads: it waits for you to press «Ejecutar». Queries to a rootless user's socket run as that user (`runuser`), never as root, and an image taken from a rootless user's store is only scanned if its config and every layer match the image ID. Requires sudoers v8: re-run the enrollment script on Podman hosts.

### Removed

- The Contributor License Agreement (`CLA.md`, `CLA.es.md`) and the CLA Assistant check on pull requests. Contributions are now accepted under the project's license (AGPL-3.0) without signing anything.

### Fixed

- A failed run's error was shown twice at the end of its log ("Fallo: …" and "Fallido: …").
- The web terminal never opened in production builds ("No se pudo cargar la terminal"): xterm.js is a CommonJS package and the production bundle only exposes it as a default export, so the terminal class was not found. "Reconectar" now also retries loading the terminal, and leaving the page to confirm your identity no longer triggers the browser's "leave site?" prompt while no session is open.
- Confirming your identity with an OIDC provider (step-up before opening a terminal and other sensitive actions) failed with authentik from the second time in the same provider session: authentik ignores `max_age=0` and does not ask for credentials again on later `prompt=login` requests, so the returned `auth_time` was stale. The request now uses `max_age=30`, which authentik enforces.
- A fully patched RHEL-family server (e.g. Rocky Linux 10) showed hundreds of open HIGH vulnerabilities with a patch available: dnf keeps the previous kernels installed (`installonly_limit`) and Trivy reports, for each package of each older kernel, every CVE fixed since then. Findings on kernels that are not running (and on kernel headers and tools) no longer count in the asset, inventory tree, project and dashboard summaries; the asset overview shows them apart, and the asset's Vulnerabilities tab now hides them by default like the main list, saying how many were left out, with an "Incluir lo oculto" toggle.

## [0.5.2] - 2026-10-31

### Added

- `CHANGELOG.md` with the changes of every version since 0.1.0. GitHub releases now take their notes from it.

### Fixed

- Collecting from a host failed with "Failed to create temporary directory" when the worker runs with a read-only root filesystem (as in the example compose file): Ansible's local temporary directory now lives in the job's tmpfs. The error shown for a failed collection is no longer cut off mid-word and recognises this case.

## [0.5.1] - 2026-10-29

### Fixed

- Publishing the web, API and worker images to `ghcr.io/infraward`: the registry login in the release pipeline failed (CI components updated to v1.1.1).

## [0.5.0] - 2026-10-29

First public release of the source code on GitHub.

### Added

- `REDIS_PASSWORD_FILE` for the API, worker and gateway, as an alternative to `REDIS_PASSWORD`. The example compose file now passes the Redis password as a secret (created by `init.sh`), so it no longer appears in any container's environment.
- `OIDC_ALLOW_UNVERIFIED_SIGNUP` for providers that verify email addresses but do not send the `email_verified` claim (such as Entra ID). It only allows sign-up, never linking to an existing local account.
- OCI labels (title, description, license, source and creation date) on the web, API and worker images.
- `SECURITY.md` with the vulnerability reporting policy, and `docs/SECURITY-NOTES.md` with the authorization model and a deployment checklist.
- `CONTRIBUTING.md` and an individual Contributor License Agreement (based on the Apache ICLA v2.2).

### Changed

- The project name is written as InfraWard in every text: web, API, worker, enrollment script and documentation. This includes the TOTP issuer; authenticators that are already set up keep their label. Lowercase identifiers (`infraward`, paths and keys) are unchanged.
- The API docs (`/docs` and `/openapi.json`) are off by default in production; set `DOCS_PUBLIC=true` to enable them.
- `PUBLIC_URL` must use HTTPS in production, except for loopback addresses.

### Fixed

- The web terminal no longer loses the output of commands that finish immediately.

### Security

- Patched vulnerable dependencies (including fastify, zod, fast-uri, body-parser, multer, undici and vite) and hardened the pnpm supply chain (minimum release age, no trust downgrades, no exotic sub-dependencies).
- Login is also rate-limited per account, not only per IP (`LOGIN_ACCOUNT_THROTTLE_*`, with counters in Redis via `THROTTLE_STORAGE`). Only failures count, a successful login resets the counter, and networks the account has recently signed in from are not blocked, so a single IP cannot lock out another account.
- Resetting or changing a password now also revokes the user's API tokens.
- Automatic OIDC sign-up requires a verified email address, so nobody can create an account with someone else's email.
- The enrollment script refuses a symlinked (or foreign-owned) `~/.ssh` or `authorized_keys` in the inventory user's home and writes them as that user, so it can no longer be tricked into overwriting root's keys.
- The OpenBao client never follows HTTP redirects, so AppRole credentials and tokens cannot be forwarded to another host.
- Scan exclusion patterns are matched without regular expressions, which removes a ReDoS on patterns with many `*`.
- The web terminal does not accept input until the API has recorded the session opening.
- The enrollment token is no longer written to the nginx access log.
- nginx sends X-Frame-Options, CSP `frame-ancestors`, HSTS, `nosniff` and Referrer-Policy on every location, and the production build no longer needs `script-src 'unsafe-inline'`.
- Container images: updated base images (nginx 1.31 on Alpine 3.24), npm and corepack removed from the API image, Trivy 0.76.1, and every image is scanned for fixable critical vulnerabilities before it is pushed. The worker runs on Ubuntu 26.04 for the OpenSSH client fix (CVE-2026-60002).
- Example compose file: Redis password, an internal network for PostgreSQL, Redis and OpenBao, `cap_drop: ALL`, `no-new-privileges`, read-only root filesystems and non-root users.

## 0.4.0 - 2026-10-23

### Added

- Multi-factor authentication with TOTP, and recent re-authentication (step-up) for sensitive actions.
- Credentials vault, and a warning when a server's sshd configuration needs attention.
- Customizable dashboards with widgets; the project summary is now a widget dashboard.
- Interactive web terminal through the worker's gateway mode, with access policies and immediate session cut-off.
- Worker parallelism and support for running several worker replicas.
- "Search for new vulnerabilities" in Vulnerabilities, using the Trivy database, and a "Data sources" panel.

### Changed

- Redesigned Profile, "Add server" and Projects (grid or list view).
- The vulnerability list is faster: it only aggregates the CVEs on the current page.

### Fixed

- Saving a dashboard after using its menu no longer fails with an overlap error.
- Vulnerability search finds tags with accented characters.
- The worker waits for the API to finish database migrations before taking jobs.
- A forced Trivy database download is no longer skipped.
- The last row of the web terminal is no longer cut off.

## 0.3.0 - 2026-10-21

### Added

- Search with filter syntax, bulk actions on vulnerabilities and inventory policy exclusions.
- Vulnerability prioritization using KEV, EPSS, noise and asset context.

## 0.2.0 - 2026-10-18

### Added

- Which service serves each domain.
- Bulk operations, export and API tokens.
- Users can change their own email address (local accounts, from a web session and with an attempt limit), and admins can change any user's email.
- The example deployment uses bind mounts under `./data`, and `init.sh` checks their permissions.

### Fixed

- An unrelated `Authorization` header no longer invalidates the cookie session.

## 0.1.0 - 2026-10-15

Initial release.

### Added

- Web app, API and worker connected through a job queue, with container images and an example compose deployment (OpenBao included and enabled by default).
- Asset inventory with relations, snapshots and a tree view; asset pages, a dashboard, an activity log of jobs, and global search across vulnerabilities and inventory.
- Server enrollment with one-time tokens, SSH host key pinning and an enrollment script with live progress (`--install-sudo` optional), using a single root helper in sudoers that also works with sudo-rs.
- Collection with Ansible and role detection, plus discoverers for Proxmox (containers via `pct exec`), Docker and Plesk.
- Duplicate server detection by machine-id that never overwrites data; clones that share a machine-id are tracked separately.
- Secrets with a local AES-256-GCM provider or OpenBao (AppRole, KV v2), and short-lived SSH certificates from the OpenBao SSH CA (the default for enrollment).
- Vulnerability scanning with Trivy, container images as assets with findings stored once per image, CycloneDX SBOMs and package lists, and periodic re-evaluation without connecting to the servers.
- CVE search with the tree of affected assets, Trivy details and newly found CVEs.
- Periodic reconciliation, inventory policy, snapshot diffs and notifications.
- User management, roles (viewer, editor, operator, auditor and admin), audit log, httpOnly cookie sessions, login rate limiting and OIDC login.
- Inventory organization: display names, colored tags, notes and projects.
- Relationship views: asset map, hierarchy and layered topology.
- Domain inventory with Cloudflare, RDAP, certificates and dangling DNS records.
- Light and dark theme.

[Unreleased]: https://github.com/InfraWard/infraward/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/InfraWard/infraward/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/InfraWard/infraward/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/InfraWard/infraward/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/InfraWard/infraward/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/InfraWard/infraward/releases/tag/v0.5.0
