# FortiSafe

<p align="center">
  <img src="assets/readme/hero.svg" width="100%" alt="FortiSafe: scheduled, encrypted backups of every FortiGate config, then audit, diff, search and map them.">
</p>

<p align="center">
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.27.5+-00ADD8.svg?style=flat-square&logo=go" alt="Go Version"></a>
  <a href="https://github.com/arumes31/fortigate-scp-backup/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/fortigate-scp-backup/ci.yml?branch=main&style=flat-square&logo=github" alt="CI Build Status"></a>
  <a href="https://github.com/arumes31/fortigate-scp-backup/pkgs/container/fortigate-scp-backup"><img src="https://img.shields.io/badge/Container-GHCR-blue?style=flat-square&logo=docker" alt="Docker Registry"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/arumes31/fortigate-scp-backup?style=flat-square" alt="License"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-features">Features</a> ·
  <a href="#️-configuration-reference">Configuration</a> ·
  <a href="#-modules--extensions">Extensions</a> ·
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

1. **FortiGate SSH & SCP Access** — enable SCP backups on the target FortiGate:
   ```txt
   config system global
       set admin-scp enable
   end
   ```
2. **SCP User Account & Profile** — create a dedicated profile and administrator with read access to the system configuration:
   ```txt
   config system accprofile
       edit "scp-profile"
           set comments "Access profile for FortiSafe backups"
           set secfabgrp read
           set ftviewgrp read
           set authgrp read
           set sysgrp custom
           set netgrp read
           set loggrp read
           set fwgrp read
           set vpngrp read
           set utmgrp read
           set wifi read
           set cli-diagnose enable
           set cli-get enable
           set cli-show enable
           set cli-exec enable
           set cli-config enable
           config sysgrp-permission
               set admin read-write
               set upd read
               set cfg read
               set mnt read
           end
       next
   end

   config system admin
       edit "scpuser"
           set accprofile "scp-profile"
           set password <YOUR_SECURE_PASSWORD>
       next
   end
   ```
3. **PostgreSQL** — a reachable PostgreSQL database for the main store. The bundled Compose files include one; point `PG_*` at your own if you already run Postgres.


### 2. Deploy

FortiSafe is distributed as a container image on the GitHub Container Registry (GHCR). It listens on port **8521** and persists to `./backups` and `./data` by default.

#### Option 1 — Run the pre-built image from GHCR (recommended)

Use a release image by immutable digest (shown on the package/release page):
```bash
docker pull ghcr.io/arumes31/fortigate-scp-backup@sha256:<digest>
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

- 🛡️ **Firewall Management**: Register and monitor multiple firewalls, each with its own credentials, SSH port, retention count, and backup schedule. Add them individually or in bulk via CSV.
- ⏰ **Automated Scheduling**: Cron or interval-based backups, with staggered runs on startup to avoid traffic spikes. Trigger any backup on demand and test connectivity from the UI.
- 🤖 **MCP Server**: Optional [MCP endpoint](#-mcp-server) so AI clients can search every configuration for port forwardings, run full-text searches, read audit, license, IPAM and backup data, and start backups.
- 🔐 **Hardened Security**:
  - **AES-256-GCM at rest**: Mandatory authenticated encryption for every stored backup, firewall SSH password and admin TOTP secret, including startup migration of legacy plaintext data.
  - **Persistent SSH identities**: Unknown FortiGate keys are learned on first use and stored in an application-managed OpenSSH `known_hosts` file. Changed keys require explicit acceptance in the firewall UI by default. Set `SSH_AUTO_ACCEPT_CHANGED_KEYS=true` to automatically accept, persist, and log changed keys, including HA failover and failback. Automatic acceptance also trusts unexpected replacement keys and does not protect against server impersonation through a changed key.
  - **Local passwords hashed with bcrypt**, plus a forced password change on first login.
  - **Session guard**: Signed sessions, 1 h idle and 12 h absolute timeouts, and X-Forwarded-For pinning.
  - **Multi-factor auth**: Optional TOTP and RADIUS (PAP). The login screen surfaces a mobile-approval hint and allows up to 60 s for push/MFA prompts. Access-Accepts must carry a valid Message-Authenticator (RFC 3579).
  - **Brute-force lockout**: Per-IP + username rate limiting with a configurable lockout window.
- 🔎 **Configuration Search**: Full-text, wildcard search across the newest saved configuration of every firewall, with a built-in library of example queries (hostnames, policies, VPN, admin/security review, and more).
- 🧾 **Configuration Change Sessions**: The optional `fgt_conftail` extension groups Graylog configuration events by registered firewall and exact administrator, then opens one Hookwise ticket after that administrator has stopped editing the firewall.
- 📊 **Dashboard & Activity Log**: At-a-glance health summary, failing-firewall shortlist, a **Graylog logging-issues** card (VPN devices whose logging is offline / errored / unconfigured, surfaced from the FGT ADM VPN Config module), a **blocked switch-ports** card (today's STP/BPDU/loop-/root-guard blocks across all firewalls, narrowed to the current calendar day and cleared automatically once a port recovers), with per-port **Check** / **Check All** buttons to re-verify live over SSH on demand (requires `FGT_DIAG_SSH_ENABLED`), and an audited activity trail with optional age-based pruning.
- 📡 **Real-time Updates**: Live status propagation to the UI via Server-Sent Events (SSE).
- 🔍 **Security Auditing & Insights**:
  - **Instant, cached audits**: The audit page renders immediately; per-firewall results are computed asynchronously, cached in SQLite, and pre-warmed right after each successful backup. A per-firewall "re-check" recomputes on demand.
  - **About 50 curated hardening checks** based on the Fortinet hardening guide and community best practices: admin access (2FA, trusted hosts, default account, idle timeout, maintainer account), protocol hygiene (Telnet, SSHv1, weak TLS, static ciphers), SSL-VPN exposure (default port, source restriction, TLS floor), SNMP default communities, USB auto-install, NTP, remote logging, any/any/ALL policies, and more.
  - **Exact config context**: Every finding points at the exact configuration block — the detected line ±3 lines with the block ending, rendered with a highlighted line and gutter numbers.
  - **Shadow Rule Finder**: Identifies firewall policies shadowed or blocked by preceding rules.
  - **Weak Crypto Policy Flags**: Scans IPsec VPN configurations for weak encryption/integrity settings (DES, 3DES, MD5, weak DH groups) and global outdated TLS settings.
  - **Security Fabric Audit**: Flags missing Fortinet Security Fabric (CSF) setups.
  - **CVE Correlation & Upgrade Paths**: Matches the detected FortiOS version against a **live CVE database** (NVD CPE search + CISA Known Exploited Vulnerabilities), refreshed with the audit page's "Refresh now" button or automatically when `CVE_AUTOUPDATE=true` (off by default) — see [Security Auditing (Live CVE Database)](#security-auditing-live-cve-database) — falling back to a small bundled offline list (e.g. CVE-2022-42475, CVE-2023-27997, CVE-2024-21762, CVE-2024-55591) until the first live refresh succeeds. Computes correct train-by-train upgrade paths (never a downgrade; up-to-date versions are reported as such).
  - **Compliance Scoring**: Derives PCI-DSS, CIS Benchmark, and HIPAA scores from the structured check results.
  - **Change Tickets & Exemptions**: Link configuration runs to change tickets, and log approved security exemptions (matched by stable finding keys, so dynamic finding texts stay exempt).
- 🗺️ **Interactive Network Topology** (dedicated page): A D3-powered, CDN-free collapsible tree with a **mirrored layout** — WAN uplinks and IPsec/SSL-VPN tunnels fan out to the *left* of a central Internet node, while the FortiGate, its FortiSwitch stack, VLANs, ports, and client devices grow to the *right*. Pan/zoom, search, filters, a right-click context menu, and:
  - **Device faceplates**: Clicking the firewall or a switch slides in an auto-generated schematic front panel with per-port coloring (WAN / FortiLink / VLAN parent / IP configured), a **VLAN color legend**, and per-port details.
  - **Maximize view**: A one-click ⛶ button (and `Esc`) hides all page chrome so the canvas fills the viewport.
  - **Debug popup**: A 🐞 button lists every query the page has made this load (topology + device data, manual refreshes, per-port diagnostics) with status, timing, and the raw response — for troubleshooting without opening browser devtools.
  - **Public share links**: Generate revocable, optionally expiring token URLs that expose a single firewall's topology read-only without login (firmware version and VPN remote gateways are redacted). Treat these URLs like passwords: exclude the path from proxy access logs and revoke any link that may already have appeared in logs.
  - **Live device & state overlay** (optional `graylog_device_data` extension) — derived purely from **config backups + Graylog logs**, with *no REST API and no SSH connection to the firewall* (the separate, opt-in [live SSH diagnostics](#extension-live-ssh-diagnostics-topology) do connect over SSH). For firewalls with managed FortiSwitches it adds, refreshed hourly (or on demand):
    - **Client devices** under their switch/VLAN with MAC, IP, and an OS/vendor **fingerprint**; devices sharing a MAC/IP are highlighted;
    - **Device → switch-port pinning** derived from FortiSwitch MAC-table events (add / move / delete) and NAC device events, with per-switch sighting analysis so a client is pinned to its true access port — never the uplink ports its frames transit;
    - **Automatic switch-tree detection**: switch↔switch wiring from the config's auto-ISL trunk bindings plus STP events — FortiSwitch names inter-switch trunks after the peer's serial, and a trunk's STP *root* role marks it as the uplink, orienting the tree (including access→access chains and dual-homed uplinks to an MC-LAG core pair, whose LAG legs come from trunk-membership events);
    - **Wireless clients** linked to their AP and SSID, with signal strength;
    - **Port link up/down** and **FortiSwitch STP / loop / root-guard** state — blocked ports blink orange on faceplates and mark their switch and interlinks;
    - **VPN tunnel up/down** and **HA member/role** status;
    - **MC-LAG ICL** peer detection between core switches.
  - **"Live" refresh button**: temporarily polls Graylog every ~minute (auto-stops after 10 min) with an automatically narrowed search window, for near-real-time device data while you watch.
- 🌐 **Bilingual UI (EN/DE)**: English by default, one-click toggle to German — including localized audit findings and upgrade paths.
- ✉️ **SMTP Alerts**: Failure notifications with STARTTLS enforced (plaintext delivery is refused).
- 🔌 **Modular Extension System**: A clean loader mounts self-contained extensions (such as the FGT ADM VPN configuration module) with their own routes, storage, and background workers.
- 📄 **Automatic Firewall Reports**: The **Reports / Berichte** tab generates forwarding/exposure, technical configuration, and Graylog traffic/security reports. Per-firewall profiles control content, filters, charts, branding, language, and optional schedules. Download PDF, HTML, CSV, JSON, or XML; only the latest successful set is retained, encrypted at rest. Each set identifies its backup, captured settings, observation window, and coverage. See [Reports and Graylog observations](runbooks/reports.md).
- 🖥️ **Terminal-style Web UI**: A full-width, keyboard-accessible interface with a self-hosted monospace typeface — no external fonts or scripts.

---

## 🗺️ Network Topology

The topology page renders a live map of each site **entirely from the two data sources FortiSafe already has — the config backup and Graylog logs.** It never calls the FortiGate REST API, and by default never opens an SSH session; only the opt-in [live SSH diagnostics](#extension-live-ssh-diagnostics-topology) (`FGT_DIAG_SSH_ENABLED=true`) connect to the firewall, in the background and when the topology page is opened. The structure (interfaces, VLANs, FortiSwitches, ports, VPN definitions, HA, FortiAPs) is parsed from the latest backup; the runtime overlay (device→port pinning, link/STP state, tunnel and HA up/down, wireless associations) comes from the `graylog_device_data` extension.

```mermaid
graph LR
    Peers([Remote VPN peers]):::ext

    %% Internet-facing branches render to the LEFT of the Internet node
    WAN["🌎 WAN uplinks<br/>wan1 · wan2"]:::cfg
    VPN["🔒 IPsec / SSL-VPN tunnels<br/><i>up ▲ / down ▼</i>"]:::live
    NET(["🌐 Internet"]):::ext

    Peers --- VPN
    WAN --> NET
    VPN --> NET
    NET --> FGT

    FGT["🛡️ FortiGate<br/><i>HA-cluster aware</i>"]:::cfg
    HA["⇄ HA members<br/>primary · secondary"]:::live
    APG["📶 FortiAPs"]:::cfg
    WCL["Wireless clients<br/>SSID · AP · signal"]:::live
    VLAN["VLANs<br/><i>color-coded</i>"]:::cfg
    CORE["FortiSwitch — core"]:::cfg
    CORE2["FortiSwitch — core peer"]:::cfg
    ACC["FortiSwitch — access"]:::cfg
    PORT["Ports<br/><i>link ▲/▼ · STP / guard</i>"]:::live
    DEV["Client devices<br/>MAC · IP · VLAN · fingerprint"]:::live

    FGT --> HA
    FGT --> APG
    APG --> WCL
    FGT --> VLAN
    FGT --> CORE
    CORE -. "MC-LAG ICL" .- CORE2
    CORE --> ACC
    ACC --> PORT
    PORT --> DEV

    classDef cfg fill:#0b3d5c,stroke:#22d3ee,color:#e6f6ff;
    classDef live fill:#4a3410,stroke:#f0b429,color:#fff6e0;
    classDef ext fill:#2b2b2b,stroke:#888,color:#eeeeee;
```

> **Legend** — 🟦 **blue** nodes are parsed from the **config backup**; 🟧 **amber** nodes are the **live Graylog overlay** (device pinning, link/STP state, VPN & HA up/down, wireless associations). Enable the overlay with `EXT_GRAYLOG_DEVICE_DATA=true` plus `GRAYLOG_URL` / `GRAYLOG_TOKEN`.

Each Graylog signal has its own tunable query template (`%s` is expanded to the firewall's Graylog `source`, resolved from the FGT ADM VPN Config module so HA clusters match **both** member hostnames). See the [extension configuration](#extension-graylog-device-data-topology-overlay) below.

---

## ⚙️ Configuration Reference

FortiSafe is configured entirely via environment variables.

### General Configuration
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `TZ` | `Europe/Vienna` | Timezone location used by the scheduler. |
| `PORT` | `8521` | HTTP port the application web server listens on. |
| `LOG_LEVEL` | `info` | Logging verbosity: `debug` \| `info` \| `warn` \| `error`. |
| `BACKUP_DIR` | `backups` | Storage directory for configuration backups. Holds a `.fortisafe-storage` marker; if it is missing and none of the recorded backup files are present (e.g. the volume is not mounted), backups fail instead of writing or pruning. Create the marker by hand only if the old backups are intentionally gone. |
| `DATA_DIR` | `/app/data` | Storage directory for SQLite extension data. |
| `ACTIVITY_LOG_RETENTION_DAYS` | `0` | Auto-prune the audited activity trail older than N days (0 = keep forever). |

Startup checks backup encryption with four bounded workers. Already-encrypted files require only a 34-byte envelope read; legacy plaintext files are still fully read and encrypted before the server starts. Truncated envelopes fail startup, and full authenticated decryption is performed whenever a backup is read. Startup logs report the duration of the `backup_encryption` phase.

### PostgreSQL Configuration (Main Database Store)
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `PG_HOST` | `localhost` | PostgreSQL host. |
| `PG_PORT` | `5432` | PostgreSQL port. |
| `PG_USER` | `your_user` | PostgreSQL user. |
| `PG_PASSWORD` / `PG_PASSWORD_FILE` | *(Required)* | PostgreSQL password (prefer a mounted secret file). |
| `PG_DATABASE` | `firewall_backups` | PostgreSQL database name. |
| `PGSSLMODE` | `prefer` | SSL connection mode. |
| `PG_MAX_CONNS` | `50` | Maximum connections allowed in the database pool. |
| `PG_CONNECT_RETRIES` | `10` | Database connection retry attempts on startup. |
| `PG_CONNECT_BACKOFF_SECONDS` | `3` | Time to wait between connection retry attempts. |

### Authentication & Web Security
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `TOTP_ENABLED` | `false` | Enable TOTP 2FA for the local admin account. |
| `TOTP_SECRET` / `TOTP_SECRET_FILE` | *(Required when enabled)* | Stable Base32 TOTP secret. |
| `RADIUS_ENABLED` | `false` | Enable RADIUS (PAP) authentication. |
| `RADIUS_SERVER` | `localhost` | RADIUS server address. |
| `RADIUS_PORT` | `1812` | RADIUS service port. |
| `RADIUS_SECRET` / `RADIUS_SECRET_FILE` | *(Required when enabled)* | RADIUS shared secret (minimum 16 bytes). |
| `LOGIN_MAX_ATTEMPTS` | `5` | Maximum login failures allowed before lockout. |
| `LOGIN_LOCKOUT_MINUTES` | `15` | Minutes a user is locked out after the limit is exceeded. |
| `SESSION_KEY` / `SESSION_KEY_FILE` | *(Required)* | Stable session signing secret, minimum 32 bytes. |
| `BOOTSTRAP_ADMIN_PASSWORD` / `BOOTSTRAP_ADMIN_PASSWORD_FILE` | *(Required for a new DB)* | Initial `admin` password, minimum 16 bytes; never has a built-in default. |
| `COOKIE_SECURE` | `true` | Set the `Secure` flag on session cookies. Keep this enabled behind HTTPS termination; set `false` only for explicit plaintext local development. |
| `ENABLE_HSTS` | `false` | Emit `Strict-Transport-Security` headers (requires HTTPS). |
| `TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` for client IP. The bundled loopback-only Compose deployments set this to `true` and require a trusted proxy that overwrites forwarded headers. |
| `TRUSTED_PROXIES` | loopback + RFC 1918 + `fc00::/7` | Comma-separated CIDRs/IPs of the reverse proxies whose `X-Forwarded-For` is honoured when `TRUST_PROXY_HEADERS=true`. Requests from any other peer use the connection address. Narrow this to your proxy's address (for example the Docker bridge gateway) when other hosts on a private network can reach the app port. |
| `RADIUS_REQUIRED_GROUP` | *(Unset)* | Reject RADIUS Access-Accepts that do not carry this `Filter-Id`/`Class` value. |
| `RADIUS_OPERATOR_GROUP` | *(Unset)* | Only RADIUS users carrying this `Filter-Id`/`Class` value get the `operator` role; all others become read-only `viewer`s. Unset keeps every RADIUS user an operator. |

### Backup Engine & SCP Defaults
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `ENCRYPTION_KEY` / `ENCRYPTION_KEY_FILE` | *(Required)* | Exactly 32 bytes encoded as hex/base64. Startup migrates legacy plaintext; a wrong key makes encrypted credentials and backups unreadable. Keep a protected offline recovery copy. |
| `SSH_KNOWN_HOSTS_FILE` | `DATA_DIR/ssh_known_hosts` | Writable, application-managed OpenSSH host-key store. Unknown hosts are learned on first use; replacement handling follows `SSH_AUTO_ACCEPT_CHANGED_KEYS`. |
| `SSH_AUTO_ACCEPT_CHANGED_KEYS` | `false` | Set `true` to automatically accept, persist, and log changed host keys for all firewall SCP and SSH connections, including HA failover/failback. Manual approval is required by default. Explicitly revoked keys and persistence failures remain blocked. |
| `DEFAULT_SCP_USER` | `fortisafe` | Default dedicated SSH username when none is specified. |
| `DEFAULT_SCP_PASSWORD` | *(Unset)* | Default SSH password when none is specified. |
| `FORTIGATE_CONFIG_PATH` | `sys_config` | Remote file path to download (typically `sys_config`). |
| `SCP_TIMEOUT` | `60` | SSH connection and transfer timeout in seconds. |
| `MAX_CONCURRENT_BACKUPS` | `10` | Semaphore cap limiting simultaneous SSH sessions. |
| `CSV_MAX_BYTES` | `5242880` | Maximum allowed size (in bytes) for CSV bulk uploads. |

### SMTP Mail Notification Settings
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `MAIL_SERVER` | `smtp.example.com` | SMTP host for backup failure notifications. |
| `MAIL_PORT` | `587` | SMTP port (STARTTLS is enforced). |
| `MAIL_USER` | `user@example.com` | SMTP authentication user. |
| `MAIL_PASSWORD` / `MAIL_PASSWORD_FILE` | *(Unset)* | SMTP authentication password. |
| `MAIL_RECIPIENT` | *(Same as user)* | Destination email address for error logs. |

Mail delivery requires STARTTLS and selects `AUTH PLAIN` or `AUTH LOGIN` from the mechanisms advertised by the server. It never falls back to plaintext or unauthenticated delivery.

### Extension: FGT ADM VPN Configuration
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_ADM_VPN_CONF` | `false` | Enable the FGT ADM VPN Config module. |
| `GRAYLOG_URL` | *(Unset)* | API endpoint for the Graylog cluster, shared by Graylog-backed features including reports. |
| `GRAYLOG_TOKEN` | *(Unset)* | Graylog authentication token. |
| `GRAYLOG_SEARCH_TIMEFRAME` | `86400` | Device status log scan timeframe in seconds. |
| `HOOKWISE_URL` | *(Unset)* | Webhook endpoint for HookWise up/down transition logs. |
| `HOOKWISE_TOKEN` | *(Unset)* | Bearer authentication token for HookWise webhook. |
| `ADM_VPN_DSV_TOKEN` / `ADM_VPN_DSV_TOKEN_FILE` | *(Unset)* | Required to enable `/fgt-adm-vpn-conf/graylog_dsv`. Send it as `Authorization: Bearer <token>`. |
| `ADM_VPN_DSV_ALLOWED_CIDRS` | *(Unset)* | Comma-separated CIDRs/IPs allowed to read the DSV feed (client IP resolved like the login limiter). |
| `ALLOW_INSECURE_HTTP_INTEGRATIONS` | `false` | `GRAYLOG_URL`, `HOOKWISE_URL` and `FGT_CONFTAIL_HOOKWISE_URL` must use `https://`; set `true` to permit plain `http://` (API tokens are then sent in cleartext). |

### MCP Server (AI clients)
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `MCP_ENABLED` | `false` | Serve the MCP endpoint at `/mcp` and show the **MCP access** page, where each operator creates personal tokens and finds the setup guide. |
| `MCP_WRITE_TOOLS` | `true` | Offer the action tools (`trigger_backup`, `retry_failed_backups`, `test_connection`, `refresh_licenses`, `refresh_ipam`). Set `false` to make MCP strictly read-only. |
| `MCP_GRAYLOG_TOOLS` | `false` | Offer the Graylog tools (`find_device`, `get_client_history`, `get_user_history`, `list_network_issues`, `get_config_changes`, `trace_ip`, `get_log_events`, `summarize_logs`, `search_logs`). Needs `GRAYLOG_URL` and `GRAYLOG_TOKEN`. `search_logs` can read every log the Graylog token can read, so give the token only the streams MCP users may see. |
| `MCP_ALLOWED_CIDRS` | *(Unset)* | Comma-separated CIDRs/IPs allowed to call `/mcp` (client IP resolved like the login limiter). |
| `MCP_PUBLIC_URL` | *(Unset)* | External `https://` base URL of this instance (no path). Shown in the setup guide; required for Entra sign-in. |
| `MCP_ENTRA_TENANT_ID` | *(Unset)* | Microsoft Entra tenant GUID. With `MCP_ENTRA_CLIENT_ID`, enables OAuth sign-in with the Entra user. |
| `MCP_ENTRA_CLIENT_ID` | *(Unset)* | Application (client) ID of the Entra app registration; it is the required token audience. |
| `MCP_ENTRA_SCOPE` | `mcp.access` | Delegated scope a token must carry (exposed as `api://<client-id>/<scope>`). |

### Extension: Automatic Firewall Reports

| Variable | Default | Description |
| --- | --- | --- |
| `EXT_FGT_REPORTS` | `true` | Automatically generate the latest report set per firewall and show Reports to administrators/operators. |
| `REPORTS_LANGUAGE` | `en` | Default report language, `en` or `de`, for firewalls without a saved profile. A saved profile controls its own report language; the web page follows the signed-in user's preference. |

**Reports / Berichte** provides three report types:

- **Port Forwarding & Exposure**: VIP/virtual-server inventory, ordered policy traces, and preceding geographic restrictions from the saved configuration.
- **Technical Configuration**: allowlisted inventory, findings, recommendations, selected count charts, and evidence.
- **Traffic & Security Observations**: bounded Graylog observations of received forward-traffic, application, address, policy, UTM, and VPN records, plus reported terminal-session byte counters and a 12-bucket record-count trend.

All three have **PDF, HTML, CSV, JSON, and XML** exports. Downloads use the saved snapshot and captured profile; they do not run fresh Graylog searches.

**Report settings** supports content/section/chart selection and order, VDOM/type/outcome/priority filters, EN/DE, cover and contents pages, portrait/landscape, logo/color branding, plain-text placeholders, and portable profile JSON import/export/copy/reset. Daily, weekly, or monthly schedules supplement automatic generation after every new backup. The schedule page shows the next occurrence and time zone; a single background worker processes queued work, so the selected time is not a completion guarantee.

Traffic reporting reuses `GRAYLOG_URL` and `GRAYLOG_TOKEN` / `GRAYLOG_TOKEN_FILE`; no new Graylog settings are required. It reads the existing FGT ADM VPN Config mapping for firewall/HA source identities, including original and lowercase hostname spellings as in ConfTail, then uses the captured hostname/registered short name when no mapping exists. Ambiguous mappings fail closed. The traffic overview shows the actual queried hostnames, their mapping origin, VDOM scope, and a copyable query for diagnosing missing logs. Source identity, VDOM filters, and the profile's rolling last-24-hour/7-day/30-day window stay attached to every query. Graylog must extract the canonical FortiGate fields; see [source attribution and field requirements](runbooks/reports.md#graylog-source-attribution-and-field-requirements).

Traffic counts are received log records, **not unique sessions, attacks, bandwidth, uptime, or billing measurements**. Missing fields, no matching records, bounded group results, and collection errors are distinguished. Configuration-only reporting remains available without Graylog; the traffic report states its readiness. The catalog marks SD-WAN/system performance, security ratings, endpoint/Fabric/other-product analytics, and other families requiring additional integration. Arbitrary SQL datasets, automatic distribution, and combined fleet reports are explicitly not implemented; this is not a claim of full FortiAnalyzer parity.

Every successful backup queues its newest configuration. Startup backfills missing sets; minute-based reconciliation recovers missed notifications and scheduled work. The assessment, captured profile, and three PDFs replace the prior set atomically. A total generation or telemetry failure keeps the previous complete set; useful partial observations can publish with explicit limitations. There is no report history, and missed schedule occurrences coalesce into one latest-source job.

Storage is private `DATA_DIR/fgt-reports.db`; profile documents, assessments, and PDFs are encrypted with the shared application cipher. Viewer accounts cannot access report pages, settings, data, or downloads. No live firewall connection, external renderer, or LLM is required. [Full reporting runbook, limits, dataset definitions, and verification](runbooks/reports.md).

### Extension: FortiGate Configuration Change Tail (ConfTail)

To ignore an administrator globally, open a complete session timeline, choose **Ignore globally…** on one of that administrator's events, select **Exact administrator (case-sensitive)**, and confirm. The stored administrator name is matched exactly across all firewalls, including future events whose administrator is recovered later. Unattributed events cannot create an administrator rule. Like other global ignores, this permanently removes matching local history and suppresses future matches; deleting or disabling the rule does not restore removed messages. Existing external tickets are unchanged.

When `EXT_FGT_CONFTAIL=true`, FortiSafe polls the existing Graylog connection for FortiGate configuration-change events from registered firewalls and normalizes configured HA node aliases to their logical firewall. Sessions are independent for each exact administrator and firewall. An event without a user is correlated to an unambiguous event from the same firewall and transaction within five minutes; otherwise it is retained in a separate `[unattributed]` session rather than discarded.

By default, after 30 minutes without another change for that administrator and firewall, FortiSafe sends one immutable, redacted summary to a dedicated Hookwise endpoint. The payload includes the structured ConfTail metadata plus Hookwise-compatible `source` and `message` fields, so ConnectWise can render the redacted session header and ordered change timeline directly instead of showing `Unknown Source` or `No message`. This is a create-only handoff: Hookwise must return HTTP `202 Accepted` with JSON containing `"status":"queued"` and a non-empty `"request_id"`. FortiSafe records that request ID but never closes, updates, comments on, or requests callback/status information for the downstream ticket. The authenticated operations page at `/fgt-conftail` can also clear all unaccepted Hookwise deliveries while retaining their configuration-change history.

Enabled global ignore rules permanently delete matching stored messages from Conf Tail history, search, and exports, and suppress future matches across every firewall. Applying or re-enabling a rule updates session counts and time bounds and removes empty sessions with their queued deliveries. Disabling or deleting a rule does not restore removed messages; retained identity tombstones prevent collector replay within the retention window. Upgrading an existing database performs this cleanup once for all enabled rules. Dashboard reads use the maintained session aggregates without rescanning ignore rules. Existing external Hookwise tickets are unchanged; mixed sessions retain their frozen delivery snapshots for retry idempotency.

Collection checkpoints are independent for each firewall and survive restarts. Each pass collects recent changes first, then recovers older history in up to four bounded windows per firewall. Up to eight firewalls are processed concurrently; each firewall has a 15-second budget and each database write has a three-second deadline. Failed windows shrink on retry, independently for recent collection and history. Recent changes therefore continue to be recorded while an older range or another firewall is failing. Quiet sessions seal only after their firewall's relevant range has been collected. Historical changes arriving after a newer session was sealed retain the existing late-session behavior. The dashboard keeps the previous failure visible during retries and reports historical catch-up separately. Existing installations automatically seed firewall checkpoints from their last saved global checkpoint without clearing history or queued tickets.

The application log records each ConfTail Graylog query start/completion, including firewall ID and time range, and each authenticated dashboard/session query with its result counts and request ID where applicable. Configured Graylog queries are identified by a SHA-256 fingerprint and byte length; query text, tokens, source aliases, filter values, and response payloads are not logged.

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_FGT_CONFTAIL` | `false` | Enable configuration-change collection, session tracking, and Hookwise ticket creation. |
| `GRAYLOG_URL` | *(Required when enabled)* | Existing shared Graylog API endpoint. |
| `GRAYLOG_TOKEN` / `GRAYLOG_TOKEN_FILE` | *(Required when enabled)* | Existing shared Graylog API access token. A non-empty direct value takes precedence over the file. |
| `FGT_CONFTAIL_HOOKWISE_URL` | *(Required when enabled)* | Dedicated Hookwise webhook endpoint for creating configuration-change tickets. |
| `FGT_CONFTAIL_HOOKWISE_TOKEN` / `FGT_CONFTAIL_HOOKWISE_TOKEN_FILE` | *(Required when enabled)* | Dedicated bearer token. A non-empty direct environment value wins over the `_FILE` fallback. |
| `FGT_CONFTAIL_POLL_SECONDS` | `900` | Graylog polling cadence in seconds (15 minutes). |
| `FGT_CONFTAIL_IDLE_SECONDS` | `1800` | Quiet period in seconds before sealing the current administrator + firewall session (30 minutes). |
| `FGT_CONFTAIL_OVERLAP_SECONDS` | `3600` | Look-back horizon in seconds for late Graylog indexing; periods exceeding the recent query window are swept in bounded pieces and overlapping events are deduplicated. |
| `FGT_CONFTAIL_RETENTION_DAYS` | `365` | Days to retain sealed, terminal history after Hookwise acceptance or a manual queue clear. `0` disables pruning; active or still-queued work is never pruned. |
| `FGT_CONFTAIL_TICKET_MAX_BYTES` | `60000` | Maximum UTF-8 byte length of the generated Hookwise ticket description. |
| `FGT_CONFTAIL_GRAYLOG_QUERY` | `type:event AND subtype:system AND (logid:0100044544 OR logid:0100044545 OR logid:0100044546 OR logid:0100044547)` | Base Graylog query override. FortiSafe adds bounded source filters for registered firewall/HA aliases. |

### Security Auditing (Live CVE Database)

The audit page's CVE correlation is backed by a live dataset (NVD CPE search + CISA Known Exploited Vulnerabilities), cached in SQLite and refreshed on a schedule and/or on demand via the audit page's "Refresh now" button (which always works regardless of `CVE_AUTOUPDATE`). Until the first live refresh succeeds, a small bundled offline list is used instead.

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `CVE_AUTOUPDATE` | `false` | Enable the background job that refreshes the CVE dataset on `CVE_REFRESH_HOURS`. |
| `CVE_REFRESH_HOURS` | `24` | Background refresh interval in hours (only relevant when `CVE_AUTOUPDATE=true`). |
| `NVD_API_KEY` | *(Unset)* | Optional NVD API key; raises the keyless rate limit (5 req/30s) to 50 req/30s. |

### Extension: Graylog Device Data (Topology Overlay)

Powers the live device & state overlay on the [topology page](#️-network-topology). Requires `GRAYLOG_URL` / `GRAYLOG_TOKEN` (above). Each signal is a separate query template; `%s` is expanded to the firewall's Graylog `source` (resolved from the FGT ADM VPN Config module, so HA clusters match both member hostnames).

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_GRAYLOG_DEVICE_DATA` | `false` | Enable the Graylog switch-device inventory extension (topology device data). |
| `GRAYLOG_DEVICE_INTERVAL` | `3600` | Background refresh interval in seconds for all signals below. |
| `GRAYLOG_DEVICE_RANGE` | `86400` | Seconds of log history scanned per background fetch for the device/MAC/wifi/VPN/HA signals. (The topology "Live" button overrides this with a narrower window, clamped to 60–3600 s.) |
| `GRAYLOG_TOPO_RANGE` | `2592000` | Seconds of history for the sparse switch-interlink (topology) query — wider than the device window, since stable uplinks emit STP events rarely. |
| `GRAYLOG_LINK_RANGE` | `2592000` | Seconds of history for the latest-per-port link-state aggregation (wide, like the topology window). |
| `GRAYLOG_DEVICE_QUERY` | `source:"%s" AND (mac:* OR srcmac:* OR macaddr:*)` | Client-device logs (MAC/IP/VLAN + OS fingerprint). |
| `GRAYLOG_MAC_QUERY` | *(FortiSwitch MAC-table add/move/delete + NAC device add/delete logids)* | Device-to-switch-port pinning from FortiSwitch MAC-table events (requires `set mac-event-logging enable` under `config switch-controller global`) and NAC device events. |
| `GRAYLOG_STP_QUERY` | *(FortiSwitch spanning-tree / port-status / link / BPDU / loop- & root-guard filter)* | FortiSwitch STP / loop- / root-guard state (blocked ports blink on faceplates). |
| `GRAYLOG_TOPO_QUERY` | *(trunk-named FortiSwitch spanning-tree events only)* | Switch-to-switch interlink (topology) detection — trunk-named STP events whose *root* role orients the switch tree; scanned over the wider `GRAYLOG_TOPO_RANGE` window. |
| `GRAYLOG_LINK_QUERY` | *(FortiSwitch port up/down status carrying `switchphysicalport`)* | Feeds a server-side aggregation returning the latest link status per switch+port, so one row per port survives even when a few flapping ports dominate event volume. |
| `GRAYLOG_WIFI_QUERY` | `source:"%s" AND subtype:"wireless" AND stamac:* AND (ssid:* OR ap:*)` | Wireless client ↔ AP ↔ SSID associations with signal strength. |
| `GRAYLOG_VPN_QUERY` | `source:"%s" AND subtype:"vpn" AND tunnelid:*` | IPsec / SSL-VPN tunnel up/down status. |
| `GRAYLOG_HA_QUERY` | `source:"%s" AND subtype:"ha"` | HA member / role events. |

### Extension: Live SSH Diagnostics (Topology)

An optional authoritative supplement to the log-derived topology overlay. When enabled alongside `EXT_GRAYLOG_DEVICE_DATA`, a background worker opens an SSH session to each firewall using its **stored per-firewall credentials** and queries the FortiGate CLI directly for per-switch-port link state, STP role/state, and interlink trunks — data the Graylog logs only reveal partially. Only one query per device runs at a time.

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `FGT_DIAG_SSH_ENABLED` | `false` | Enable the live SSH diagnostics collector (requires `EXT_GRAYLOG_DEVICE_DATA` and stored per-firewall SSH credentials). |
| `FGT_DIAG_SSH_BACKGROUND_SECONDS` | `3600` | Background sweep cadence per device, in seconds (hourly by default). |
| `FGT_DIAG_SSH_VIEW_SECONDS` | `1200` | Minimum spacing between queries triggered by opening the topology page, in seconds (≥20 min). |
| `FGT_DIAG_SSH_FLOOR_SECONDS` | `2` | Hard rate floor between query starts, in seconds (one query per device runs at a time regardless). |
| `FGT_DIAG_SSH_TIMEOUT_SECONDS` | `180` | Overall SSH session timeout per device, in seconds. |

### Extension: FortiGate Policy Generator (ConfGen)
| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_FGT_CONF_GEN` | `false` | Enable the FortiGate Policy Generator extension. |

### Extension: FortiGate Policy Split Advisor (PolSplit)
Requires `GRAYLOG_URL` / `GRAYLOG_TOKEN` (above) — the analysis runs as server-side Graylog aggregations over the firewall's traffic logs.

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_FGT_POLSPLIT` | `false` | Enable the Policy Split Advisor extension. |
| `GRAYLOG_POLSPLIT_QUERY` | `source:"%s" AND policyid:%s AND _exists_:srcip AND _exists_:dstip` | Traffic-log query template; `source:"%s"` is expanded to the firewall's Graylog source (HA-aware) and `policyid:%s` to the analyzed policy ID. |
| `POLSPLIT_WAN_INTERFACES` | *(Unset)* | Extra interface names to treat as internet-facing (comma-separated), merged with auto-detection (`set role wan`, SD-WAN members, `virtual-wan-link`). Policies whose destination interfaces are all internet-facing keep `dstaddr "all"` instead of enumerating rotating internet IPs. |
| `POLSPLIT_ANALYZE_TIMEOUT` | `55` | Seconds; hard cap on one analyze request so it fails with a clean error instead of a raw reverse-proxy 504. Windows longer than 12h are loaded in parallel chunks — 1-hour steps by default, grown so a run never exceeds 48 chunks (e.g. a 30-day window uses 15-hour chunks); raise this (and the proxy read timeout, e.g. nginx `proxy_read_timeout`) for very busy policies, or `0` to disable the cap. |

### Extension: Configuration Conversions (ConfConv)

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `EXT_FGT_CONFCONV` | `false` | Enable the Configuration Conversions extension. |

---

## 🤖 MCP Server

FortiSafe ships a built-in [Model Context Protocol](https://modelcontextprotocol.io) server (Streamable HTTP, stateless) so AI clients can query the fleet. Set `MCP_ENABLED=true` to turn it on. Tools read fleet data or start safe operations (backup, connection test, data refresh); none can add, change or delete a firewall. Set `MCP_WRITE_TOOLS=false` to remove the action tools. Each call is written to the activity log under the calling user.

**Access is per user.** Admins and operators open **MCP access** in the navigation, follow the built-in setup guide, and either

- create a **personal access token** (shown once, stored as a SHA-256 hash, valid 30/90/365 days, revocable; admins see and revoke everyone's), or
- **sign in with Microsoft Entra ID** (OAuth), when configured.

Read-only viewers cannot use MCP; a user who signs in as a viewer (for example after losing `RADIUS_OPERATOR_GROUP`) has their tokens revoked.

| Tool | Purpose |
| :--- | :--- |
| `list_firewalls` | Managed firewalls with id, status and last backup. |
| `search_port_forwardings` | Port forwardings / virtual IPs (DNAT) across all newest configs: external address and port, backend, referencing policies, effective outcome. |
| `search_configs` | Full-text search (`*` wildcard) over all newest configs. |
| `get_firewall_inventory` | Parsed interfaces, routes, policies, zones, VPNs, addresses, DHCP, SD-WAN, HA, switches, APs, SSIDs of one firewall. |
| `get_audit_findings` | Hardening findings, CVEs, compliance scores and upgrade path of one firewall. |
| `list_backups` / `compare_backups` | Stored backups of a firewall and a line diff between two of them. |
| `list_backup_errors` | Firewalls whose last backup failed. |
| `list_licenses` | FortiGuard entitlement expiry, serial, model and firmware per firewall. |
| `find_ip` | Where an IP, subnet or name is used across the fleet (IPAM). |
| `find_device` | **Graylog:** where a MAC, IP, hostname or 802.1X user is connected (firewall, switch, port or AP/SSID). Stored inventory first, live logs otherwise. |
| `get_client_history` | **Graylog:** connection log of one client MAC or IP (switch-port, Wi-Fi, DHCP, authentication events), up to 30 days. |
| `get_user_history` | **Graylog:** connection log of one user (VPN, 802.1X, firewall authentication), up to 30 days. |
| `list_network_issues` | **Graylog:** blocked ports, port errors, flapping ports, guard events and VPN tunnels that are down. |
| `get_config_changes` | **Graylog:** what was changed in the configuration, when and by whom (per firewall name or fleet-wide). |
| `trace_ip` | **Graylog:** whether an IP reached any firewall: message counts per firewall and action, with last-seen time. |
| `get_log_events` | **Graylog:** events by topic: `vpn`, `ssl_vpn`, `ipsec`, `vpn_issues`, `admin_logins`, `user_auth`, `auth_failures`, `config_changes`, `traffic`, `denied_traffic`, `security`, `ips`, `antivirus`, `webfilter`, `app_control`, `dns`, `email_filter`, `dlp`, `waf`, `system_issues`, `critical`, `interface`, `routing`, `wifi`, `sdwan`, `ha`, `dhcp`, `switch`. |
| `summarize_logs` | **Graylog:** counts grouped by one to three log fields (top talkers, top denied sources, most blocked applications, logins per user) for a topic or a free query. |
| `search_logs` | **Graylog:** free Graylog query, up to 30 days and 500 messages. |
| `trigger_backup` | **Action:** start a backup of one firewall now. |
| `retry_failed_backups` | **Action:** start a backup for every firewall whose last backup failed. |
| `test_connection` | **Action:** test SSH connectivity and credentials to one firewall. |
| `refresh_licenses` | **Action:** re-read license data from one firewall. |
| `refresh_ipam` | **Action:** recompute the fleet IPAM snapshot. |

Encrypted secrets (`ENC …` values) are redacted from search and diff output; other configuration content (addresses, names, SNMP communities, comments) is sent to the connected AI client as-is, so only connect clients you trust with it.

### Entra ID sign-in (optional)

One app registration serves as both the API and the public client:

1. **Entra admin center → App registrations → New registration** (single tenant).
2. **Expose an API**: set the Application ID URI to `api://<client-id>` and add the scope `mcp.access` (admins and users can consent).
3. **Manifest**: set `requestedAccessTokenVersion` to `2` (FortiSafe only accepts v2 tokens issued by your tenant).
4. **Authentication → Add a platform → Mobile and desktop applications**: add the redirect URI your MCP client uses, e.g. `http://localhost:8765/callback` for Claude Code with `--callback-port 8765`.
5. In **App roles**, create an enabled role with value `FortiSafe.MCP.Operator` and member type **Users/Groups**. In the matching **Enterprise application**, enable **Assignment required** and assign only the intended MCP operators to that role.
6. Set `MCP_ENTRA_TENANT_ID`, `MCP_ENTRA_CLIENT_ID` and `MCP_PUBLIC_URL`, then restart.

FortiSafe validates the Entra token signature, tenant issuer, audience and expiry, then requires both the configured delegated scope and the `FortiSafe.MCP.Operator` role claim. Scope or application access alone does not grant MCP access. Before upgrading an existing Entra setup, assign the role and sign in again to obtain a new access token. Personal FortiSafe tokens are unaffected. See [Microsoft's app-role setup guide](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps).

## 🔌 Modules & Extensions

### FGT ADM VPN Config

An optional module (`EXT_ADM_VPN_CONF=true`) for managing customer-specific VPN configurations and device status.

* **Independent storage** — keeps entries in its own SQLite database (`fgt-adm-vpn-conf-db.db`) under the data directory, without bloating PostgreSQL.
* **Config generation** — produces ready-to-apply FortiGate configuration bundles (ZIP) per customer/site, including IPsec phase1/phase2, loopback interface, firewall services/policies, static routes, RADIUS users/groups, and admin profiles.
* **Guided teardown** — deleting an entry opens a modal listing the exact FortiGate CLI needed to remove everything that entry created, gated behind a confirmation checkbox so the device is cleaned up before the entry is deleted.
* **Status DSV endpoint** — `/fgt-adm-vpn-conf/graylog_dsv` serves raw status data (`Firewallname;Remote_IP;Status`) for external metrics collectors. The feed denies all requests unless `ADM_VPN_DSV_TOKEN` is configured and the collector sends it in the `Authorization: Bearer` header. An optional CIDR allowlist adds a second restriction. If an existing collector uses a query token or a CIDR alone, configure the bearer header before upgrading and rotate any token previously carried in a URL.
* **Input validation** — customer, site, firewall, cluster-host and interface names are limited to letters, digits, `.`, `_` and `-`, and PSKs to printable ASCII without spaces, quotes or backslashes, so no field can inject extra FortiOS CLI commands into a generated bundle. Existing entries that violate these rules must be edited before their bundle or removal commands can be generated.
* **Encrypted PSKs** — manually entered IPsec PSKs are encrypted with `ENCRYPTION_KEY` (AES-256-GCM) in the module's SQLite database; existing plaintext values are encrypted on startup. **Export All to CSV (Backup)** leaves PSKs blank (re-importing such a file keeps the stored PSKs); use **Export All incl. PSKs** for a full backup and protect that file. Exported cells beginning with `=`, `+`, `-` or `@` are prefixed with `'` to prevent spreadsheet formula execution and are restored on import.
* **Graylog integration** — checks the Graylog API to assert status. A firewall is `online` when logs are found within `GRAYLOG_SEARCH_TIMEFRAME` (default 24 h).
* **HookWise alerting** — sends HTTP webhooks on transition states (`online` ↔ `offline`).

**Connectwise Company Name** is required when adding, editing, or importing an entry. Enter the ConnectWise company **identifier** used by Hookwise (for example, `Acme-Europe`); letters, spaces, and punctuation are supported. The webhook sends this value as `company`: configure Hookwise's JSONPath mapping as `"customer_id": "$.company"`. CSV files use the required `Connectwise Company Name` header. CID form fields, CSV headers, and webhook fields are no longer supported. On upgrade, the database column is renamed and saved identifiers are preserved; missing mappings and the old `000000` disabled marker remain blank until an operator supplies a company. Such incomplete entries do not send Hookwise alerts. Graylog is checked by default for new entries; editing an existing entry preserves its saved monitoring setting.

### FortiGate Configuration Change Tail (ConfTail)

An optional module (`EXT_FGT_CONFTAIL=true`) that turns FortiGate configuration logs into reviewable, create-only Hookwise tickets.

* **Per-administrator sessions** — orders changes into independent timelines per registered firewall and exact administrator, including HA member normalization.
* **No silent loss** — safely correlates missing users when possible and otherwise creates a visible `[unattributed]` session.
* **Durable handoff** — seals a session after its configured quiet period, redacts sensitive values, and retries the same immutable payload until Hookwise accepts it.
* **Company routing** — newly sealed tickets include `company` from the matching Graylog-enabled ADM VPN entry's **Connectwise Company Name**. Configure the ConfTail Hookwise webhook mapping as `"customer_id": "$.company"`. The mapping is frozen with the ticket; existing queued payloads are not rewritten. Missing or conflicting ADM company mappings omit `company`, leaving any Hookwise default routing in effect.
* **Operational visibility** — `/fgt-conftail` separates Graylog collector, session, and Hookwise health; refreshes only when collector state changes; offers firewall autocomplete plus source/device/serial/action and exact transaction/log-ID filters; and lets operators switch displayed timestamps between UTC and the browser time zone. Operators can clear every unaccepted Hookwise delivery after confirmation without deleting configuration-change history. Source coverage is available only with ADM VPN Config, includes only Graylog-enabled firewalls, and stays collapsed by default. Accepted ticket lifecycle actions remain in Hookwise/ConnectWise.
* **Resilient collection** — transient Graylog failures are retried with bounded backoff, `Retry-After` is honored for throttling, and malformed rows are quarantined without discarding valid rows from the same page.
* **Concurrent dashboard reads** — dashboard, status, health, and export reads use a separate read-only SQLite pool so they can show committed data while a Graylog poll is being saved. Filter-driven index maintenance is coalesced in memory and processed every minute in the background; it waits for the writer independently of page requests and retains failed work for retry. Pending usage observations are recreated by subsequent filtered requests after a restart.
* **Operational health** — `/healthz` remains an HTTP 200 liveness endpoint and exposes bounded Graylog, catalog, ConfTail store, and Hookwise component states without error details.

### FortiGate Policy Generator (ConfGen)

An optional module (`EXT_FGT_CONF_GEN=true`) for managing templates and generating firewall policies.

* **Database Configuration Integration** — allows selecting any firewall to load and parse its latest successful backup automatically (decrypting it on-the-fly).
* **Multi-User Isolation** — saves templates per-user by default, with an optional checkbox to save/edit globally.
* **Link Shortener** — generates unguessable shortened URLs (`/fgt-confgen/s/<shortCode>`, 64-bit random codes) to share templates with other signed-in users.

### FortiGate Policy Split Advisor (PolSplit)

An optional module (`EXT_FGT_POLSPLIT=true`) that helps restrict overly-open firewall policies by splitting them into smaller, tightly-scoped ones based on the traffic they actually carry.

* **Log-driven analysis** — pick a firewall and a policy ID, choose a window (30 m – 30 d or a custom range), and the module aggregates the policy's Graylog traffic logs server-side into source/destination/service tuples — complete even for month-long windows on busy policies.
* **Split strategies** — recommendations per service, per destination, and a hybrid strategy that clusters services flowing between strongly overlapping host sets into shared policies; the lowest-footprint strategy is flagged as recommended.
* **Path-based policy naming** — split policies are named after their interface path plus service, e.g. `VL1>VL51 (RDP)`; multiple interfaces sharing a prefix collapse to `XX` (`VL1>VLXX (RDP)`).
* **Object & group reuse, gap list** — existing address/service objects *and* address/service groups from the latest config backup are referenced on exact match (including exact port-range objects); everything missing is listed explicitly ("objects to create"); new address objects/groups are generated under a configurable name prefix, while new services carry plain protocol names (`TCP443`, `UDP53`, `TCP8080-8082`) or the service name seen in the logs (`RDP`). Adjacent single ports consolidate into range objects.
* **Subnet rollup** — optionally collapses many observed hosts in the same subnet (threshold and mask configurable) into one subnet object.
* **Baseline comparison** — optionally compares the analysis window against a preceding baseline window, flagging **new** flows and listing **stale** baseline-only flows that the recommendations would not cover.
* **Internet-aware destinations** — WAN-bound policies (auto-detected from interface roles/SD-WAN membership, operator-extensible) keep `dstaddr "all"` for public destinations instead of enumerating rotating internet IPs; private destinations stay explicit. Vendor-recognized destinations additionally get Internet-Service (ISDB) object suggestions.
* **Traffic-pattern intelligence** — port scans are excluded, RPC endpoint-mapper spreads collapse to one dynamic range, passive-FTP data channels fold into FTP, pairs using ≥100 real ports collapse to a range with a review warning; local-in flows (to the firewall's own addresses) are excluded; well-known ports get readable names; DNS-style tcp+udp pairs merge into dual-protocol objects; recognized bundles (Active Directory, infrastructure services) are tagged.
* **UTM awareness** — destinations whose sessions were blocked by UTM inspection under the analyzed policy are listed for review before being re-allowed.
* **FQDN suggestions** — optional best-effort PTR resolution of observed destinations, offered as candidate FQDN objects (never applied automatically).
* **Ready-to-paste CLI** — emits the full FortiGate configuration in dependency order (addresses → groups → services → policies), clones the original policy's interfaces/NAT/UTM profiles, allocates free policy IDs, wraps multi-VDOM output in the correct `config vdom` context, moves the splits above the original and finally disables (not deletes) it. An optional change-ticket ID is embedded in every generated policy's comments, and an optional explicit **fallthrough deny+log policy** can be placed directly above the disabled original so missed traffic logs loudly instead of dying silently.

### Configuration Conversions (ConfConv)

An optional module (`EXT_FGT_CONFCONV=true`) for restructuring a firewall's configuration — pick one or more migration recipes, run them as a chained pipeline against the latest config backup, and get back a reviewable FortiGate CLI script. Nothing is applied to the device automatically.

* **Interface(s) → FortiLink** — convert physical port(s) into a FortiLink-managed aggregate/hardware-switch interface, moving any interfaces that carried IP/DHCP config directly onto VLANs stacked on the new FortiLink.
* **WAN interface(s) → SD-WAN** — bundle WAN interfaces into `config system sdwan` members and a zone, repointing policies and consolidating static routes.
* **Interface-based → zone-based policies** — group interfaces into a named zone and repoint policies at it.
* **SD-WAN static routes → SD-WAN rules** — upgrade plain default routes on SD-WAN members into proper SD-WAN Service Rules.
* **Chained pipeline** — selected recipes run in a fixed dependency order against one in-memory config model, so later recipes see earlier ones' changes (e.g. the routes→rules recipe sees members a WAN→SD-WAN recipe just created in the same run).
* **Core-traffic-path auto-rewrite, everything else flagged** — policies, static routes, and zone membership are rewritten automatically; anything else referencing a touched interface (VIPs, IPsec, DHCP, HA/SNMP/syslog, admin access) is surfaced as an explicit warning instead of guessed at.
* **FortiOS 7.4+ only** — backups below 7.4 are rejected per-recipe with a clear message rather than emitting best-effort old-syntax CLI.


---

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
