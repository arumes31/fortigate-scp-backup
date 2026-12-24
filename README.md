# FortiSafe

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" alt="FortiSafe — Back up and audit FortiGate configurations." width="100%">
  </picture>
</div>

<p align="center">
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.27.5+-00ADD8.svg?style=flat-square&logo=go" alt="Go Version"></a>
  <a href="https://github.com/arumes31/fortigate-scp-backup/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/fortigate-scp-backup/ci.yml?branch=main&style=flat-square&logo=github" alt="CI Build Status"></a>
  <a href="https://github.com/arumes31/fortigate-scp-backup/pkgs/container/fortigate-scp-backup"><img src="https://img.shields.io/badge/Container-GHCR-blue?style=flat-square&logo=docker" alt="Docker Registry"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/arumes31/fortigate-scp-backup?style=flat-square" alt="License"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-features">Features</a> ·
  <a href="docs/readme-operations.md#️-configuration-reference">Configuration</a> ·
  <a href="docs/readme-operations.md#-modules--extensions">Extensions</a> ·
  <a href="#️-development--building-from-source">Development</a>
</p>

<p align="center">
  <img src="assets/readme/showcase.png" width="100%" alt="FortiSafe dashboard with fleet health, operations and storage cards, next to the audit page with compliance scores, a critical finding and a FortiOS upgrade path. Synthetic test data.">
</p>

## 📖 What it is

**FortiSafe** backs up FortiGate firewall configurations over SSH/SCP. Point it at your firewalls and set a schedule: it pulls each configuration, stores it encrypted at rest, keeps a set number of copies, and emails you when a run fails.

Every saved configuration then feeds the rest of the app: a security audit with live CVE matching, side-by-side diffs, full-text search across the fleet, a network topology map, and PDF reports. Optional extensions add VPN bundle generation, policy tools, and change tickets from Graylog.

<p align="center">
  <img src="assets/readme/workflow.svg" width="100%" alt="How it works: FortiSafe pulls sys_config from each FortiGate over SSH/SCP on a schedule, verifies the host key, encrypts it with AES-256-GCM, keeps the last N copies and mails on failure. The backups feed the audit with live CVEs, diff and config search, network topology, and PDF reports. Graylog is an optional second source.">
</p>

* **One process, one binary** — the web UI, the cron scheduler, and every extension worker run as goroutines in a single static Go binary. No task queue, application server, or sidecar.
* **Small container** — a distroless image with only the binary and root CA certificates. No CGO (`modernc.org/sqlite` for extensions).
* **Configured by environment** — every setting is an environment variable; there are no config files to template.
* **Same-origin by default** — UI, styles, and fonts are served by the app under a strict Content-Security-Policy; no CDNs are contacted at runtime.

FortiSafe needs a PostgreSQL database (bundled in the Compose files) and runs behind your own HTTPS reverse proxy.

---

## 🚀 Quick start

### 1. Prepare the FortiGate

<a name="1-prepare-the-fortigate"></a>

See the [FortiGate preparation guide](docs/fortigate-preflight.md) for the full guidance.

### 2. Deploy

FortiSafe is distributed as a container image on the GitHub Container Registry (GHCR). It listens on port **8521** and persists to `./backups` and `./data` by default.

#### Option 1 — Run the pre-built image from GHCR (recommended)

Set FORTISAFE_IMAGE_DIGEST to the immutable release digest shown on the package or release page before pulling:
```bash
docker pull "ghcr.io/arumes31/fortigate-scp-backup@$FORTISAFE_IMAGE_DIGEST"
```

Create the seven Compose secret files and apply the Linux `0:65532` / `0440`
ownership and mode documented in [`secrets/README.md`](secrets/README.md).
Before starting the stack, configure a trusted HTTPS reverse proxy on the same
host to forward to `http://127.0.0.1:8521`; the Compose listener is deliberately
bound to loopback and is not intended for direct client access.

The bundled Compose files therefore enable `TRUST_PROXY_HEADERS`. The edge
proxy must overwrite client-supplied forwarding headers instead of appending
to them. For nginx, the relevant location is:

```nginx
location / {
    proxy_pass http://127.0.0.1:8521;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Do not use `$proxy_add_x_forwarded_for` at this trust boundary: it retains an
attacker-supplied `X-Forwarded-For` value. Keep port 8521 loopback-only so only
the trusted same-host proxy can supply the client address.

On Linux, prepare the application bind mounts for the container's non-root UID/GID `65532:65532`. The recursive `chown` also repairs files from an existing installation:

```bash
mkdir -p ./backups ./data
sudo chown -R 65532:65532 ./backups ./data
sudo chmod 0750 ./backups
sudo chmod 0700 ./data
stat -c '%u:%g %a %n' ./backups ./data
```

The final command should report `65532:65532 750` for `backups` and `65532:65532 700` for `data`. When using absolute bind-mount paths, substitute those host paths in the commands above. Do not apply this ownership change to `pgdata`; the PostgreSQL container manages that directory with its own account.

Then start the stack:

```bash
export FORTISAFE_IMAGE_DIGEST='sha256:<digest>'
docker compose -f docker-compose.ghcr.yml up -d
```

The runtime image uses UID/GID `65532`, a read-only root filesystem, no Linux capabilities, and `no-new-privileges`. Ensure bind-mounted `backups/` and `data/` are writable by that UID. Keep the application port private behind the HTTPS proxy; the bundled `TRUST_PROXY_HEADERS=true` setting is safe only while direct access to that port remains blocked and the proxy overwrites forwarded headers as shown above.

> [!WARNING]
> The `db` service is pinned to `postgres:16-alpine`. PostgreSQL only opens a data directory created by the **same major version** — this applies to downgrades too: a `./pgdata` initialized by a newer major (e.g. `postgres:latest`, i.e. 17/18, used by earlier revisions of the bundled compose files) will not start under 16. Before switching images, check `cat ./pgdata/PG_VERSION`; if it differs from the image's major version, follow the dump/restore procedure documented in [`docker-compose.yml`](docker-compose.yml) (`pg_dump` of the `firewall_backups` database with the matching old version into a `backup.sql`, then restore it into a freshly initialized data directory).

Published tags remain convenient discovery aliases, but deployments should record and use the corresponding immutable digest. See [`docker-compose.ghcr.yml`](docker-compose.ghcr.yml) for the hardened example.

#### Option 2 — Build and run locally

[`docker-compose.yml`](docker-compose.yml) compiles the static binary inside a multi-stage Docker build and starts it alongside PostgreSQL:
Create the same seven secret files, prepare `./backups` and `./data` for UID/GID `65532:65532` with the commands in Option 1, and configure the same-host HTTPS reverse proxy before starting it. This Compose file also exposes the application only on `127.0.0.1:8521`.
```bash
docker compose up -d
```

> [!NOTE]
> By default the application maps the local `./backups` and `./data` directories for persistent storage.

<details>
<summary>Docker run with an existing PostgreSQL service</summary>

Use Compose for a fresh database. If you already administer PostgreSQL, start just the app using the same backup and data directories and correctly permissioned secret files from [the secret guide](secrets/README.md). Prepare an ignored `fortisafe.env` with `PORT=8521`, `BACKUP_DIR=backups`, `DATA_DIR=/app/data`, `PG_HOST`, `PG_USER`, `PG_DATABASE`, and `PGSSLMODE` appropriate for your existing database. Keep TLS for remote databases. Point `PG_PASSWORD_FILE`, `SESSION_KEY_FILE`, `ENCRYPTION_KEY_FILE`, and `BOOTSTRAP_ADMIN_PASSWORD_FILE` at their respective filenames below `/run/secrets`. On an existing installation retain the original session/encryption settings and data.

```sh
docker run -d --name fortisafe-app --restart unless-stopped \
  --network fortisafe-private -p 127.0.0.1:8521:8521 \
  --read-only --tmpfs /tmp:size=64m,mode=1777 --cap-drop ALL \
  --security-opt no-new-privileges:true --env-file ./fortisafe.env \
  --mount "type=bind,src=$PWD/backups,dst=/app/backups" \
  --mount "type=bind,src=$PWD/data,dst=/app/data" \
  --mount "type=bind,src=$PWD/secrets,dst=/run/secrets,readonly" \
  "ghcr.io/arumes31/fortigate-scp-backup@$FORTISAFE_IMAGE_DIGEST"
```

Set `FORTISAFE_IMAGE_DIGEST` first as in the Compose example, substitute the trusted database network, and use the same local-only HTTPS reverse-proxy setup. The published image index was verified for Linux AMD64 and ARM64.

</details>

### 3. First login

On a new database, FortiSafe creates the `admin` account with the value from `BOOTSTRAP_ADMIN_PASSWORD` or `BOOTSTRAP_ADMIN_PASSWORD_FILE`. There is no shared default password. The bootstrap value is ignored once the account exists and can then be cleared (the Compose secret file must still exist) after recording a tested recovery procedure.

You are required to change the password on first login. Enable `TOTP_ENABLED` and/or `RADIUS_ENABLED` to add multi-factor authentication.

The built-in local account has the `admin` role, while RADIUS accounts are
assigned the `operator` role. Both roles have the same authenticated application
permissions: operators can add and delete firewall connection definitions and
accept replacement SSH host keys. TOTP time steps are consumed atomically in
PostgreSQL, so a code cannot be replayed after an application restart or against
another replica sharing the database.

RADIUS logins can be restricted by the group values the RADIUS server returns
in the Access-Accept (`Filter-Id` or `Class` attribute, matched exactly):

* `RADIUS_REQUIRED_GROUP` rejects every Access-Accept that does not carry the
  group, so a broad NPS policy (for example "all domain users") no longer grants
  access by itself.
* `RADIUS_OPERATOR_GROUP` grants the full `operator` role only to members of the
  group. Every other accepted RADIUS user signs in as a read-only `viewer`, who
  can browse dashboards and reports but cannot change data, approve SSH host
  keys, create share links, search configurations, or download configuration backups, diffs, VPN
  exports and generated bundles (HTTP 403).

Without either variable, every identity the RADIUS server accepts keeps the
previous behaviour (full `operator` rights) and a startup warning is logged.
RADIUS users do not get the local TOTP step; enforce MFA on the RADIUS side.

Sessions are bound to a per-user generation stored in PostgreSQL. Signing out
or changing the password revokes every outstanding session of that user, so a
copied session cookie stops working immediately. A freshly bootstrapped
`admin` can only reach the password-change page until the bootstrap password
has been replaced.

---

## ✨ Features

- Schedule backups for multiple FortiGates, keep a configured number and get alerts on failures.
- Store configurations encrypted, then compare revisions and search across devices.
- Review hardening and CVE findings, track changes and map network topology.
- Add optional reports, Graylog overlays and a scoped MCP endpoint.

See [the full feature reference](docs/readme-operations.md#-features) for the capabilities, protections and optional dependencies.

## FortiSafe operations reference

<a name="️-network-topology"></a><a name="️-configuration-reference"></a><a name="general-configuration"></a><a name="postgresql-configuration-main-database-store"></a><a name="authentication--web-security"></a><a name="backup-engine--scp-defaults"></a><a name="smtp-mail-notification-settings"></a><a name="extension-fgt-adm-vpn-configuration"></a><a name="mcp-server-ai-clients"></a><a name="extension-automatic-firewall-reports"></a><a name="extension-fortigate-configuration-change-tail-conftail"></a><a name="security-auditing-live-cve-database"></a><a name="extension-graylog-device-data-topology-overlay"></a><a name="extension-live-ssh-diagnostics-topology"></a><a name="extension-fortigate-policy-generator-confgen"></a><a name="extension-fortigate-policy-split-advisor-polsplit"></a><a name="extension-configuration-conversions-confconv"></a><a name="-mcp-server"></a><a name="entra-id-sign-in-optional"></a><a name="-modules--extensions"></a><a name="fgt-adm-vpn-config"></a><a name="fortigate-configuration-change-tail-conftail"></a><a name="fortigate-policy-generator-confgen"></a><a name="fortigate-policy-split-advisor-polsplit"></a><a name="configuration-conversions-confconv"></a>

See the [operations reference](docs/readme-operations.md) for the full guidance.

## 🛠️ Development & Building from Source

Requires **Go 1.27.5+**. Because the application embeds its static assets and timezone data, CGO is disabled — you can build a native binary without a C toolchain:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o fortisafe ./cmd/fortisafe
./fortisafe
```

### Local Docker Build
```bash
docker build -t fortisafe:local .
```

### Tests & Code Quality
The same checks run in GitHub Actions:
```bash
# Build, vet, and test (with the race detector)
go build ./...
go vet ./...
go test -race ./...

# Formatting and linting
gofmt -l cmd internal extensions
golangci-lint run
```

---

## 🤝 Contributing

1. Fork this repository.
2. Create a feature branch: `git checkout -b feature/my-new-feature`.
3. Commit your changes with descriptive messages: `git commit -m 'feat: add support for X'`.
4. Push to your branch: `git push origin feature/my-new-feature`.
5. Open a Pull Request targeting `main`.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

The bundled JetBrains Mono font is licensed separately under the SIL Open Font License 1.1; see [`internal/web/static/fonts/OFL.txt`](internal/web/static/fonts/OFL.txt).
