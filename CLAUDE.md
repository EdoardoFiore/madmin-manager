# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**MADMIN Manager** is the central management for MADMIN instances (the routers in the virtual data centers): inventory with address history, backups, temporary support access (superuser UI and root SSH through tunnels opened by the instance), module licenses. Same stack and security principles as MADMIN; UI in Italian.

The previous attempt is in `../madmin-hub-legacy` (reference only, do not copy from it: see the design notes below for what it got wrong).

## Workflow

- **No test commands are run locally.** Tested on a separate test server.
- **Claude may commit and push** (Conventional Commits, one logical change per commit). Work on a feature branch, never directly on `main`.
- **Every pushed block of work bumps the version** (SemVer, `MANAGER_VERSION` in `backend/config.py`: patch = fixes, minor = features/schema steps/API), with an entry in `CHANGELOG.md` and an annotated tag `vX.Y.Z` pushed with it. Same rule in the MADMIN repo (`MADMIN_VERSION`, its `CHANGELOG.md`); a change to the agent protocol touches both. Not every version is released, every version is tracked.
- DB schema: `init_db()` runs `create_all` (new tables), then the numbered steps in `backend/core/migrations/NNNN_<name>.py` (any change to an existing table: column, type, index). A new column needs both the model field and a step (`ADD COLUMN IF NOT EXISTS ...`); steps are forward only and idempotent.

```bash
sudo MADMIN_MANAGER_ADMIN_PASSWORD='...' bash scripts/setup-manager.sh --host manager.example.com [--ip 10.0.0.5] --ui-allow 10.0.0.0/24
# update: git pull, then (keeps names, UI filter, users; no password)
sudo bash scripts/setup-manager.sh
```

## Architecture

```
backend/
  main.py            app, lifespan (background tasks), /api/ui/menu
  config.py          Settings (.env): DATABASE_URL, SECRET_KEY, DATA_DIR
  core/              copied from MADMIN: auth (JWT, TOTP, lockout; roles instead of MADMIN's permissions), audit, secrets (Fernet/HKDF),
                     concurrency, http, sdnotify; settings (one SystemSettings row)
  manager/
    models.py        every table (Instance, InstanceAddress, AgentCertificate (scope full | repo), EnrollmentToken,
                     Command, Backup, License, SupportSession, SupportRequest, InstanceGroup)
    pki.py           agent CA, endpoint certificate, SSH CA, license key; CLI python -m manager.pki
    uicert.py        certificate of the UI port (DATA_DIR/ui-tls, own or links to the endpoint's);
                     nginx reload through madmin-manager-nginx-reload.path; CLI python -m manager.uicert
    certwatch.py     daily: endpoint certificate re-issued under 60 days and loaded by nginx; e-mails
                     for the CA and an own UI certificate near their end
    agents/          protocol.py (IDENTICAL to madmin/backend/core/manager/protocol.py),
                     auth (client cert), report (POST /agent/report, WSS /agent/session),
                     registry (what the reports said + sessions, in memory), dispatcher (commands),
                     reconcile (report.state), router (the other /agent/* endpoints)
    groups.py        hierarchy (manager) -> customer | (manager) -> partner -> customer, subtree_ids
    scope.py         what a user may see: filters every instance/backup/license/user query
    registration.py  optional fields (name, group, labels, external_ref) applied at enrollment
    enrollment/      tokens, shared identity issuing (service.py), token-less requests (requests.py)
    apikeys/         provisioning API keys (scoped, CIDR, hashed); provisioning/ = /api/provisioning/*
    instances/ backups/ licenses/ support/ (tunnels.py: listeners + /agent/tunnel;
                     opening asks a fresh TOTP code, max 4 open sessions per user)
    keys/            users' SSH public keys for support, approved by another superuser (CLI python -m manager.keys)
    releases/        signed MADMIN releases, instance updates, rescue; index.py (signed release index),
                     repo.py (/repo/: index, listed releases, repository certificate renewal;
                     without a certificate only with repo_access = public), autohold.py (automatic
                     suspension), fleet.py (view Aggiornamenti)
frontend/            MADMIN SPA shell; views: dashboard, instances (detail tabs), support, licenses,
                     enrollment, users, logs, settings; views/manager-common.js
docs/PROTOCOL.md     wire protocol (the contract with MADMIN)
docs/API.md          provisioning API (for the system that creates instances)
scripts/setup-manager.sh        install (--ui-allow: nginx source filter on the UI)
scripts/manager-backup.sh       encrypted backup of the manager (DB, DATA_DIR, SECRET_KEY)
scripts/manager-restore.sh      restore onto a freshly installed manager
```

## Design rules (do not regress)

- **Identity = client certificate** (CN = instance_id, key generated on the instance, CSR only). Checked by nginx (`ssl_verify_client`) + one indexed lookup of the sha256 fingerprint (`manager/agents/auth.py`). Never a bearer token, never in a query string, never an O(N) hash loop.
- **CA pinned by the token** (`f` = sha256 of ca.pem). Never disable TLS verification on either side.
- **Enrollment only from the instance's root CLI** (`python -m core.manager enroll`): MADMIN exposes no bootstrap endpoint.
- **The manager never names hosts, ports or shell commands** for the instance: commands are an allowlist with validated arguments; tunnel targets are symbolic (`ui`, `ssh`); backups go only to/come only from this manager.
- **No socket stays open.** The instance sends a report (`POST /agent/report`) every `next_in` seconds and gets its commands in the answer; the session channel (`WSS /agent/session`) is opened by the instance only when an answer asks for it (support), and closed by the manager when nothing needs it. Online = reports arriving (or a session), in memory only (`registry.py`), never a persisted flag. A report touches one row: capabilities and facts travel by digest, the state is reconciled when it changes, the Command table is read only for instances with commands not finished (`dispatcher._pending`).
- **Support only with the customer's consent.** The instance reports `state.support.consent` (1–24 h) and `standing` ("sempre consentita"), kept in `Instance.support_consent_json`; `support/service.allowed_minutes` refuses (409, before the 2FA code) and clips to the consent's end. Operators without consent send a `SupportRequest` (one open per instance, 1 h), carried in every answer as `support_request`. Never a way for the manager to grant itself access.
- **Link modes are the customer's choice.** `report.mode` = `managed` | `presence` (`Instance.link_mode`, reconciled from the report, never set by the manager). Presence: report every `presence_interval`, facts cut to `protocol.PRESENCE_FACTS`, only `PRESENCE_COMMANDS` (licenses, relocate: `dispatcher.check_capability` with the instance row, `deliver` fails the others), no support/session/backups/rollouts; entering it runs `instances.service.forget_managed_data`. Leaving: `/agent/unenroll` → `decommissioned`, or with `keep_repo` → `disconnected` + a certificate of scope `repo` (`AgentCertificate.scope`), which `auth.authenticate` refuses everywhere unless the caller passes `scopes=("repo",)` (the `/repo/` endpoints only). Licenses are deactivated when an instance leaves.
- **No restore from the manager.** The manager keeps the archives (`GET /agent/backups`, `/agent/backups/{id}`); the instance restores them itself (MADMIN page Manager, CLI, `setup-madmin.sh --manager-restore`). Never add a command that writes a configuration on the instance.
- **403 `revoked`** stops the agent (support access removed), **403 `suspended`** keeps everything. Newest session wins (4409 to the old one).
- **Commands are persisted** and delivered in the answers; one the next report neither runs nor answers is sent again; the agent dedupes by id. Credentials in results (tickets) are returned to the caller and redacted before storage (`dispatcher._redact`). `queue_command` never waits; `run_command`/`send_ephemeral` use the session.
- **One protocol file**, copied identically, with capability negotiation: the UI/API refuses (409) commands the agent's last report does not advertise.
- Single uvicorn worker (registry, waiters, support listeners in process). Service runs as user `madmin-manager` with `ProtectSystem=strict`.
- nginx: the UI server returns 404 for `/agent/` and `/repo/` and blanks `X-SSL-Client-*`; the agent server serves only `/agent/` and `/repo/`. `/repo/` lets requests without a certificate through to the backend, which refuses them unless `repo_access` is public; a certificate presented but not valid is never served as anonymous.
- **The manager never signs releases or the release index.** It exports the index draft, an operator signs it offline (MADMIN `scripts/sign-index.sh`), the upload is verified with the settings' release keys (`releases/index.py`) and needs a higher serial; once there is an index it decides the channel of a release (copied to `Release.channel` at upload, PATCH refused). Release + index are signed together (`sign-release.sh --index`) and uploaded together. `/repo/` serves only releases the current index lists and has not withdrawn; updates and rescue installs outside the index are refused (409), the instance would refuse them anyway.
- **Automatic updates are the instance's.** It picks the security / end-of-support release from the signed index and installs it in its night window; the manager only sends `updates {ring, hold}` (ring from `update_rings` and the `canary` label, hold ≤ 7 days after publication, enforced by the instance). Never a way for the manager to stop a security update for good or to push a release outside the index. Failures in rings 0-1 hold a release automatically (`releases/autohold.py`, once per release, same 7-day cap).
- **Two server certificates**: the agent server always uses the one of the manager CA (`pki/server.pem`); an operator's certificate goes only on the UI server (`ui-tls/`). The service never gets the right to run nginx or systemctl: it writes `ui-tls/reload` and a root path unit reloads.

## Enrollment paths

- Token from the UI or from `POST /api/provisioning/tokens`, which is single-use and idempotent on `external_ref` (it re-enrolls when the instance is known).
- `--manager-url` on the instance: an EnrollmentRequest, approved from Enrollment > In attesa with the same fields a token carries.
- All fields are optional. API keys work only on `/api/provisioning/*` (`require_scope`). The UI JWT dependencies never accept one. They are never installed on instances.

## Groups, roles and scope

Partners are top-level groups with customers under them; customers can also sit at the top level.

Users have a `role` (superuser | partner | customer), an `access` (rw | ro) and, for partners and customers, one `group_id` of the matching kind. Capabilities are derived, never stored (`core.auth.models.capabilities_for`): `scope.view`, `scope.manage`, `users.view`, `users.manage`, `manager.view`, `manager.manage`. `require_permission(<capability>)` checks the role; **every route on instances, backups, licenses and users must also filter by scope** (`manager/scope.py`: `group_ids`, `filter_instances`, `get_instance`, `check_group`). Out of scope = 404, never 403.

- partner/customer rw: edit their instances (not `external_ref`), backups (run, download, delete), users of their subtree (never superusers).
- superuser only: support, enrollment, licenses (issue/revoke), groups, settings, API keys, logs, revoke/delete instances, clone suspects. `ro` superuser sees all of it, changes nothing.
- Nobody changes their own role, access or group; a change revokes the target's sessions.

## Data

`DATA_DIR/pki/` (CA and endpoint keys; private keys other than the endpoint's encrypted with the data key), `DATA_DIR/ui-tls/` (UI certificate and key, in clear: nginx reads them), `DATA_DIR/backups/<instance_id>/<backup_id>.bin` (archives encrypted by the instance with its passphrase, `Instance.backup_passphrase_enc`). Rotating `SECRET_KEY` makes the PKI and the passphrases unreadable.

## Not done yet

See `docs/ROADMAP.md`. Phases 0 and 1 are done (protocol v1 frozen, releases, updater, rescue); left before the first deployment: the release key ceremony, the manager's own schema migrations (10.5), and the support access hardening (10.4).
