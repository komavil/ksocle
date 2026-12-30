# ksocle-immuable-app

Repository: <https://github.com/komavil/ksocle-immuable-app>. The Python package and the wheel are named `ksocle`.

Common Python library of the k\* applications (kbmc, kassette, kigrate, kastel, kstore-vcenter, kyslog, kisk,
automation, kstore). One implementation, versioned, that every application embeds at a fixed version.

*Version française : [README.fr.md](README.fr.md).*

## Contents

| Module | Role |
|---|---|
| `ksocle.kbak` | `.kbak` v1 application backup file: `KBAK1\n` + JSON header + tar/zstd encrypted with AES-256-GCM (key from scrypt N=2^18 r=8 p=1 since 0.5.0, 256 MiB per derivation; files written with N=2^15 still read, parameters taken from the header; header line as AAD). Streaming API (files of any size), folder API and in-memory API. Reading is bounded: only the scrypt parameters of the standard are accepted (checked before key derivation) and the uncompressed size is capped (`limite` parameter, `KBAK_MAX_DECOMPRESSE`, default 8 GiB, and never more than half the free space of the working folder). |
| `ksocle.destinations` | Backup destinations: local folder, SMB 2/3, NFS v3 (libnfs, no mount, no root), SFTP. Two engines: `cli` (smbclient, sftp + sshpass — Debian appliances) and `python` (smbprotocol, paramiko with pinned host key — containers). Bounded time: a silent destination gives a readable error. |
| `ksocle.appbackup` | Settings, schedule (daily / weekly), retention, plus everything above under one name. |
| `ksocle.acces` | TOTP (RFC 6238) with replay protection, otpauth URI, QR code (SVG), first-start enrolment code, account rules. |
| `ksocle.sceau` | Sealed access settings (appliances on the immutable base, both profiles): complete copy of the accounts, TOTP secrets, API tokens and OIDC / Active Directory settings kept on the system disk, compared at start-up and at every sign-in. A change made on the data disk while the machine is off is undone and reported; a change made in the application is sealed before the response is sent, or cancelled. SQLite store or application-defined store, root engine or direct access. Does nothing outside an appliance. |
| `ksocle.maj` | Update check (GitHub / GitLab releases, HTTP server), download, update package check (SHA256SUMS, paths). |
| `ksocle.conteneur` | Installation mode (`appliance`, `docker`, `kubernetes`, `autre`), update command for that mode, release image announcement (`<app>-<version>-image.json`: image, version, digest) and HTTP client of the ksocle-maj update service (token read from a file on every call, never from an environment variable). |
| `ksocle-maj/` | **ksocle-maj** (separate image `ghcr.io/komavil/ksocle-maj`, standard library only): the only holder of Docker access, through its own filtering socket proxy (same image; checks method, path, query and body for one project, one repository and its services), in the `maj` profile of the application's compose file (disabled by default). It only moves the containers of one compose project to a newer version of the same image (same repository, newer SemVer, digest announced by the release), waits for the health check and rolls back on failure. Reference compose block: `ksocle-maj/compose-exemple.yml`. Details: [docs/integration.md](docs/integration.md#updates-in-docker-ksocle-maj). |
| `ksocle.apropos` | About data: version, authors, licence, slogan FR/EN. |
| `ksocle.cache` | `Cache-Control: no-cache` on `/static/*` and the entry page (`installer_cache(app)`, pure ASGI middleware): after an update the browser revalidates every UI file (ETag / Last-Modified, quick 304) instead of running a heuristically cached old script. A `Cache-Control` already set by a route is kept. |
| `ksocle.assistant` | Progress of the appliance setup wizard opened by the **Setup** button of the top bar after the first sign-in: common steps (network, time/NTP, DNS, access & TOTP, application backup, syslog, e-mail alerts, updates) plus the application's own steps, "3/7" badge (done / total), resume where it was left, optional steps that can be skipped, automatic check of the real state, end then relaunch from the menu. Pure Python (both profiles), state in a JSON file (0600, atomic write) or in the `ksocle.admin` database. |
| `ksocle.cve` | CVE of the embedded packages (both profiles): Debian version comparison (dpkg algorithm), PEP 440 / semver, inventory (dpkg, Python, CycloneDX SBOM: deb, PyPI, crates.io, npm…), Debian Security Tracker JSON (downloaded whole, compared locally, streamed), OSV.dev (`querybatch`: only ecosystem, name and version are sent; https only) or an offline OSV export, CVSS v3.x score and CVSS v4.0 score (`ksocle.cvss4`, port of the FIRST reference calculator), CVSS scores of Debian CVEs from OSV, CycloneDX VEX and OpenVEX, summary, blocking threshold. Build tool: `tools/scan-cve-sbom.py`. |
| `ksocle.coupure` | Automatic shut-off of the administration interface on CVEs in login modules (PyJWT, httpx, h11, ldap3, qrcode + the app's own list), **disabled by default**: exact embedded version compared with OSV `ECOSYSTEM` ranges (PEP 440), high or critical CVE confirmed by a 2nd check 30 min later, e-mail to two addresses then 503 on the interface (outermost ASGI middleware) and TCP reset on its ports (nftables, root); the service itself and declared machine channels keep running; turned back on **from the console only** (y/N question at each login, `SOCLE_COUPURE` hook of the immutable base); state on the data disk, root part out of reach of the web service. Doc: [docs/admin.md](docs/admin.md) "Coupure automatique", review [docs/securite/coupure-cve-0.5.0.md](docs/securite/coupure-cve-0.5.0.md). |
| `ksocle.appliance` | Common root engine of the two-image appliances: signed configuration, first boot, console, update activation, shut-off, systemd units and the "Immutable system" page. The app only ships a declaration; `ksocle.appliance.controle` rejects any copy. Doc: [docs/appliance.md](docs/appliance.md). |
| `ksocle.aide` | Help menu of the top bar (both profiles, no dependency): addresses of the *website*, *Requirements*, *Documentation* and *Knowledge base* entries for each language, public repository of the application by default (`https://github.com/komavil/<app>`), other base, per-entry override (`{langue}` / `{appli}` templates, one address per language) or hidden entry; https only, anything else refused with a clear error at start-up. |
| `ksocle.ports` | Ports page: diagrams and flow table (`schema`, `logos`; colours of the common dark and light themes, WCAG AA), shared test set (`essais`). |
| `ksocle/web/` | Shared web pieces: `charte/` (common style sheet, dark and light themes, example page; rules in `docs/charte.md`), `ports-view.js`, and `socle/` (screens: login, setup wizard, access & security with one tab per feature — local accounts, two-factor authentication, OIDC, Active Directory, API tokens, sessions and passwords —, only the features the application offers, ARIA tabs with arrow keys, open tab kept in the address `#/access?onglet=…`; system, updates, security (CVE of the embedded packages with severity, fixed version, status, VEX justification, filters, daily check, consent, offline import; hardening state), configuration, alerts, audit log, About, application backup; left menu with an **Infrastructure** group holding Ports, then Administration; light/dark theme detected from the system, French/English), plus `socle/aide.js` + `aide.css` (stand-alone **help menu** opened from the application logo and name followed by a chevron: website, Requirements, Documentation, Knowledge base in a new tab; opens on hover with intent and exit delays, on click, on tap and from the keyboard — arrows, Home / End, first letter, Escape returns focus, Tab closes —, ARIA menu button, light / dark menu, French / English; mounted automatically by `socle.js` with the addresses of `/api/v1/auth/methods`, or declaratively with `data-ks-aide`), `socle/setup.js` + `setup.css` (stand-alone **Setup** button with a soft breathing halo — none with `prefers-reduced-motion` —, keyboard reachable, `aria-label`, hidden once every step is done, and the setup wizard in the same `.wiz` frame as the first-start wizard; example `charte/setup-exemple.html`; menu and tabs example `charte/acces-exemple.html`). |
| `ksocle.admin` | Full administration layer for FastAPI apps used on our own network ("local" profile): local accounts, standard OIDC sign-in (Keycloak, Microsoft Entra ID, authentik, Authelia, Pocket ID, Zitadel, Okta, Google, Dex or any OpenID Connect provider; authorization code + PKCE, "Test sign-in" round trip, "Sign in with …" button below the login form), Active Directory, API tokens, roles, access features chosen by the application (`Appli.acces`: features it does not offer are refused by the API and have no tab), session and password rules returned by the API, "Close all sessions" (`POST /api/v1/access/sessions/close`), Security page (`/api/v1/security*`: CVE check with the administrator's consent, disabled by default; alert on new critical or high CVEs; hardening hook `socle.securite.durcissement`; OIDC `code` / `state` masked in the uvicorn access log), chained audit log, configuration export/import, e-mail alerts, backup scheduling and restore wizard, setup wizard (`GET` / `PUT /api/v1/setup/progress`, `#/setup` screen, Setup button, "Setup wizard" entry of the Administration menu), help menu addresses (`Appli.aide_base` / `<APP>_AIDE_BASE`, `Appli.aide`, `<APP>_AIDE_MASQUER`; public `aide` key of `/api/v1/auth/methods` and `/api/v1/about`). |

Profiles: `local` = everything; `client` = everything except `ksocle.admin` (light base for applications used at a
customer's site, e.g. kigrate). `ksocle.modules('client')`, `ksocle.exiger(profile, module)`.

| `ksocle.setup` | Setup file of an appliance (`<app>-setup.yaml` on a USB key or a second CD drive labelled `<LABEL>-CFG`): strict reading (YAML 1.2 types, no alias, no duplicate key), validation, decryption, answers for the unattended installer. The file is prepared by the offline page built from `ksocle/page_setup/`. |

## Embedding in an application

`python3 tools/construire-wheel.py` builds a reproducible wheel (standard library only, same bytes for the same
tree). `python3 tools/integrer.py <app>/<package>/_vendor` extracts it inside the application's own package, which
puts `_vendor/` first on `sys.path`: the same frozen copy is used by tests, OVA / ISO builds, update archives and
container images, offline, without pip. `ksocle.integrite()` checks every file against the wheel's RECORD.
Details: [docs/integration.md](docs/integration.md).

## Requirements

Python ≥ 3.11, `cryptography`. Optional: `zstandard` (otherwise the `zstd` command), `qrcode`, `smbprotocol` and
`paramiko` (python engine), `smbclient` / `sftp` / `sshpass` (cli engine), `libnfs` (NFS), and for `ksocle.admin`:
`fastapi`, `httpx`, `PyJWT[crypto]`, `ldap3`, `PyYAML`.

## Tests

```
python3 -m pytest tests
KSOCLE_NAS_ENV=/path/to/nas.env python3 -m pytest tests   # + real SMB / NFS / SFTP round trip
```

`tests/test_ksocle_maj.py` covers ksocle-maj with Docker simulated (update, failed health check and rollback, refused image, other repository or older version, token, size limits, reference compose block); `tests/test_ksocle_maj_revue.py` the fixes from the security review (socket proxy rules, full update and rollback through the proxy, interrupted update repaired at start-up, bounded server, pinned images and actions); `tests/test_conteneur.py` the installation mode, the announcement and the client side (button, refusals, audit); `tests/test_maj_page.py` the Updates page in the browser (appliance, Docker with and without the service, Kubernetes, rollback).

`tests/test_croise.py` reads `.kbak` files written by the implementations published before ksocle (one per
lineage, `tests/donnees/`) and checks that the frozen reference implementations read the files written by ksocle.
`tests/test_assistant.py` covers the setup wizard (Python, API, `setup.js` under node when available).
`tests/test_acces_onglets.py` covers the access features, session rules, "Close all sessions", the Infrastructure
menu and the access tabs (`socle.js` under node). Browser check and screenshots: `tools/captures-acces.py`.
`tests/test_onglets_largeur.py` checks the tab bar in the browser at 1280 and 1024 px (single row, scrolls with a
fade on the hidden side, tab chosen from the keyboard or the address brought into view, no width shift when selected).
`tests/test_cve.py`, `tests/test_securite.py` and `tests/test_securite_page.py` cover the CVE engine, the Security page API and screen, and
`tools/scan-cve-sbom.py` without any network access (simulated databases); screenshots: `tools/captures-securite.py`.
`tests/test_coupure.py` covers the automatic shut-off without network (simulated OSV, throw-away local SMTP server, simulated nftables, systemctl and console), with one regression test per review finding; `tests/test_coupure_page.py` the tab and banner in the browser; screenshots: `tools/captures-coupure.py`.
`tests/test_aide.py` and `tests/test_aide_page.py` cover the help menu (addresses, refusals, API key, `aide.js` under node and in the browser: hover, click, tap, keyboard, contrast); screenshots: `tools/captures-aide.py`.
`python3 tools/captures-setup.py` takes screenshots of the Setup button and wizard (light / dark, French / English,
reduced motion) with Playwright and checks keyboard access and the hidden button at the end.

## Licence

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`), see [LICENSE](LICENSE).
Authors: Gregory Roche, Claude Code.
