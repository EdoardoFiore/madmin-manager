# Changelog

All notable changes to MADMIN Manager. Versions follow [Semantic Versioning](https://semver.org/):

- **patch** (1.1.1): fixes only;
- **minor** (1.2.0): new features, schema steps, new API;
- **major**: a break of compatibility with the agents (never while protocol v1 lasts) or of the provisioning API.

Every block of work that is pushed bumps the version (`MANAGER_VERSION` in `backend/config.py`), adds an entry here and is tagged `vX.Y.Z`. The manager is updated by rerunning `setup-manager.sh` from a checkout of the version (schema steps run at startup). The wire protocol has its own versioning (`docs/PROTOCOL.md`), the MADMIN instances theirs (MADMIN `CHANGELOG.md`).

## [1.22.4] - 2026-12-21

### Fixed

- Upload of the signed index: an index signed with Ed25519 and ML-DSA was refused ("String should have at most 2000 characters"). The release uploaded with it stayed out of the index. The limit is now the one of the signature files, as for releases.

## [1.22.3] - 2026-12-21

### Changed

- **License: Apache License 2.0** (`LICENSE`, `NOTICE`): until now the repository did not state one.

## [1.22.2] - 2026-12-20

Security audit run-1 (v1.22.1) hardening. The audit found the manager strongly
defensive: 0 confirmed findings, 2 needs_validation (both availability/low),
plus hardening. Verified with `pytest tests/unit tests/db` (262 passed) + new
regressions, and a live deploy smoke test on the manager test VM.

### Security
- **Availability (audit lead 1):** `record_addresses` now prunes the per-instance
  `instance_address` history to `_MAX_HISTORY` (oldest non-current rows dropped),
  so a managed instance can no longer grow the shared DB without bound or force an
  ever-larger per-report re-read. Current rows are always kept.
- **Availability (audit lead 2):** the OSV cache is now bounded — `_prune_osv_cache`
  deletes `OsvQuery` rows not refreshed within `OSVQUERY_TTL` (7 days) after each
  full scan, and `_targets` clips the distinct OSV target set per instance to
  `_MAX_TARGETS`. A managed instance rotating fabricated package inventory can no
  longer grow the cache/egress without end. (`Advisory`/`UbuntuVex` were already
  bounded by real vuln-ids.)

### Hardening
- Operator password minimum raised from 8 to 12 characters (fleet control plane;
  matches the MADMIN instance policy). Complexity rules unchanged.
- nginx template adds `Strict-Transport-Security` (HSTS) to the response headers.
- A `provisioning.enroll` API key may no longer be created with a default-route
  allowed CIDR (`0.0.0.0/0` / `::/0`), which would void its required allowlist.

## [1.22.1] - 2026-12-13

### Docs
- Removed `docs/TEMP-stato-lavori.md`: a temporary summary of phases 0-5 (2026-11-13), meant to go once the work was on `main`. The current sources are `docs/ROADMAP.md`, `docs/OPERATIONS.md` and `docs/PROTOCOL.md`; the old text stays in git history.

## [1.22.0] - 2026-12-13

Post-quantum: hybrid release signatures (Ed25519 + ML-DSA) and the TLS key exchange of each instance; the manager on Ubuntu 26.04. Schema step 0016. Pairs with MADMIN 2.52.0 (protocol copy, signing scripts). Rerun `setup-manager.sh` (nginx passes the TLS group of the reports).

### Added
- Release signing keys may be ML-DSA (ML-DSA-44/65/87, FIPS 204) besides Ed25519 (Settings → Aggiornamenti). A signature file holds one or more signatures (`MADMIN-SIG 1` container, `protocol.check_signatures`): with keys of both algorithms configured, a release and the index are accepted only with a valid signature of each algorithm, so forging one means breaking both. A single Ed25519 signature keeps its raw 64-byte form: existing releases and indexes stay valid.
- Instance page: Canale TLS, the key exchange group of the agent channel as nginx negotiated it (`X25519MLKEM768` = hybrid post-quantum, `X25519` = classic); dashboard: Canale post-quantum, the online instances with an ML-KEM exchange. In memory only, from the last report (`tls` in `GET /api/instances`).
- Ubuntu 26.04: install and e2e tests on both 24.04 and 26.04. On 26.04 (OpenSSL 3.5) both nginx servers negotiate X25519MLKEM768 by default with clients that offer it. OPERATIONS: moving the manager to a new machine (backup, restore, new endpoint certificate, Cambia indirizzo del manager), tested from 1.20.0 on 24.04 to 26.04.

### Changed
- Schema step 0016: `release_index.sig_b64` and `system_settings.release_keys` longer (an ML-DSA-87 signature is 4627 bytes, a public key 2592).
- Signature files up to 16 KiB (`protocol.SIG_MAX`).

## [1.21.0] - 2026-12-13

Fixes of a release from the vulnerability scans; one reading of the `canary` label. Pairs with MADMIN 2.51.0 (`build-release.sh`, `sign-release.sh`, `sign-index.sh`).

### Added
- The index draft (`GET /api/releases/index/draft`) carries the MADMIN venv vulnerabilities of the active instances that need a release (`suggested_fixes`: one per CVE, else advisory, and package; the most severe record, the highest fixed version, how many instances). MADMIN `sign-release.sh --index` gives the new release the ones it fixes (the python versions of its manifest) and the security level they call for, so a release fixing a critical or high vulnerability is installed automatically. A stored release not listed yet gets them in the draft itself.
- Release page: the vulnerabilities waiting for a release, as the draft will carry them (`GET /api/releases/pending-fixes`).

### Fixed
- The `canary` label was read two ways: the rollouts took only `true`/`1`/`yes`/`si`, the rings of the automatic updates any value but empty/`0`/`false`/`no`. `canary=on` put an instance in ring 0 but not first in a rollout. Both use `protocol.is_canary` now (`off` is not a canary either).

### Security
- An index upload that still carries `suggested_fixes` is refused: the fleet's findings stay on the manager, never in what the instances or a public repository get.

### Changed
- Docs: PROTOCOL (draft `suggested_fixes`, `is_canary`), OPERATIONS (release steps with the index, build on Ubuntu 26.04, canary), README.

## [1.20.0] - 2026-12-13

Release repository access, automatic suspension, fleet view of the updates. Schema step 0015. Rerun `setup-manager.sh` (nginx `/repo/`).

### Added
- Setting **Repository delle release → Accesso** (`repo_access`): *Solo istanze registrate* (default) or *Pubblico*. Public: `/repo/index.json`, `.sig` and the listed releases without a client certificate (a standalone MADMIN that chose this repository); anonymous downloads logged with the address. A certificate presented but not valid gets 403, never the anonymous answer; `/repo/renew` always needs the repository certificate.
- **Automatic suspension** (`update_auto_hold_percent`, default 10 %, 0 = off): when at least that share of the instances of rings 0–1 that tried a release report its automatic update rolled back or failed, the release is held for 7 days (`hold_by auto`, badge "diffusione sospesa (automatica)") and the operators get an e-mail. Once per release: after Riprendi it is not held again.
- View **Aggiornamenti** (`GET /api/updates/fleet`, scope-filtered): instances supported / expiring / past the end of support / outside the index, security releases not installed yet, automatic updates planned and failed, releases on hold, instances per version.

### Changed
- nginx: `/repo/` passes requests without a certificate to the backend (which decides) and allows 4 parallel connections per address.
- Docs: PROTOCOL `/repo/` public access and the layout of a custom repository; ROADMAP 6.4.2 tested, 6.4.3a.

## [1.19.0] - 2026-12-13

Automatic updates of the instances (MADMIN 2.49.0). Schema step 0014.

### Added
- Answer to every report: `updates {ring, hold}` (protocol "Automatic updates"). Instances labelled `canary` are ring 0 (the first night after a release), the others spread over the other rings, one night apart.
- Setting **Turni** (`update_rings`, 1–8, default 4) in Impostazioni → Aggiornamenti.
- **Release → Sospendi diffusione** (1–7 days) and **Riprendi**: the instances do not install that release automatically meanwhile (at most 7 days after its publication). API `PUT/DELETE /api/releases/{id}/hold`.
- `report.state.autoupdate` stored on the instance (`Instance.autoupdate_json`) and shown in its detail ("Aggiornamento automatico").
- Docs: PROTOCOL "Automatic updates".

## [1.18.1] - 2026-12-13

### Fixed
- Deleting a release the signed index lists: the index keeps listing it (an instance running it keeps its end of support) but the file is gone; this was not visible. The index card now marks it **file eliminato** (`stored` in `GET /api/releases/index`), the delete dialog explains it (withdraw a faulty release instead; uploading the same file again makes it installable without a new index), and deleting the newest stable release of the index, the one the instances update to, is refused (409).

## [1.18.0] - 2026-12-13

Simpler release publishing. Pairs with MADMIN 2.48.0 (`sign-release.sh --index`).

### Added
- **Carica release** takes the `.release` together with `index.json` and `index.json.sig` (signed in one step by `sign-release.sh --index` from the draft the same window offers): one upload, the release listed at once. Without the index, a warning when an index exists (the release would not be installable).
- **Promuovi a stable** and **Ritira** with an index: the draft comes already changed (`GET /api/releases/index/draft?promote=<id>` / `?withdraw=<id>`), signed by `sign-index.sh`, uploaded in the same window. Releases outside the index or withdrawn are marked in the list.
- E-mail to the superusers 30, 14, 7, 3 and 1 day before the signed index expires, and every day after (daily check with the certificates).
- README: how a release is published, with the link to MADMIN `docs/PUBBLICARE-RELEASE.md`.

### Changed
- Once there is an index, it decides the channel of a release: an upload copies it to the release list, and changing the channel from the list is refused (409).

## [1.17.0] - 2026-12-13

Signed release index. Pairs with MADMIN 2.47.0 (older instances ignore the index).

### Added
- **Release → Indice firmato**: *Esporta bozza* (`index.draft.json`: the current entries, the stored releases not listed yet with defaults, serial + 1, expiry in 120 days) to check and sign offline with MADMIN `scripts/sign-index.sh`; *Carica indice firmato* accepts it only when one of the release keys of the settings verifies it, it is not expired and its serial is higher than the current one. The manager never signs. Table `release_index`. API `GET /api/releases/index`, `GET /api/releases/index/draft`, `POST /api/releases/index`.
- `GET /agent/index.json` and `.sig` for the instances.
- **Release repository** `/repo/` on the agent server: the index, the releases it lists and has not withdrawn, `POST /repo/renew` for the repository certificate of an instance that left keeping the security updates (also usable by enrolled instances). Rate-limited per address (nginx zone `manager_repo`), 404 on the UI server. Downloads are logged with the instance.

### Changed
- Once an index exists, updating an instance, a rollout target or a rescue install to a release the index does not list (or has withdrawn) is refused (409, rollout targets skipped): the instance would refuse it.

## [1.16.1] - 2026-12-13

### Fixed
- A command still queued when an instance left (a license install, say) was delivered after the instance enrolled again: a license the manager had already deactivated got installed. Leaving or revoking an instance now fails the commands still waiting, and the state reconciliation revokes on the instance any license it holds that is no longer active here. Found in the link-mode test on the test server.

## [1.16.0] - 2026-12-13

Link modes (MADMIN 2.46.0). Schema step 0013 (`instance.link_mode`, `instance.left_at`, `agent_certificate.scope`).

### Added
- **Presence only**: an instance whose customer chose it (report `mode: presence`) shares name, hostname, version, kernel and address, reports every `presence_interval` (15 minutes) and runs only licenses and relocation. On entering it the manager drops what only a managed instance shares: facts beyond those, machine-id, stats and their history, inventory and its changes, findings, interface addresses, the support consent. Backups, support (requests and access), OS actions, updates and rollouts are refused with 409 or skipped by the schedulers; a command queued before the change fails with `precondition`. Badge «Solo presenza», a status filter, and a detail limited to overview, addresses, licenses and commands.
- **Leaving keeping the repository**: `POST /agent/unenroll {keep_repo: true, csr}` marks the instance `disconnected` («Scollegata») and answers with a certificate of scope `repo`, refused everywhere under `/agent/` (for the release repository of 6.4). Without `keep_repo` the instance is decommissioned as before. Both drop the same data as presence only and record when the instance left.

### Changed
- Licenses of an instance that leaves or is revoked are deactivated, and the renewal skips instances no longer active.
- A new enrollment of a known instance resets its link mode and revokes a repository certificate.

## [1.15.1] - 2026-12-13

### Fixed
- Moving to another page while the previous one was still loading (the dashboard, say) could show the previous page in place of the new one: the slower view wrote over the page that followed. Each route now renders into an element of its own, as in MADMIN. Seen as an intermittent failure of the SPA test that opens an instance right after the dashboard.

## [1.15.0] - 2026-12-13

### Changed
- The reason of a support access is given once. The customer's consent carries one (MADMIN 2.45.0: prefilled with the operator's request, or written by the customer when consenting on their own), kept from the report with the consent. Opening UI or SSH access under it fills the reason in: the field is optional and prefilled, required only when the consent has none (for example «sempre consentita»); 422 before the 2FA code otherwise.
- The instance's support state (`support.reason`) carries the consent's reason.

## [1.14.0] - 2026-12-12

Support access only with the customer's consent, no restore from the manager. Needs MADMIN 2.44.0 on the instances for support (`support.ui.open` and `support.ssh.grant` at version 2): an older instance is refused with 409.

### Changed
- Support access needs the customer's consent, given in MADMIN (page Manager → Assistenza): UI and/or SSH for 1–24 hours, or «sempre consentita». The instance reports it with every state change; without it opening UI or SSH access is refused (409, before the 2FA code is checked) and a new UI link too. Under a consent the duration is cut to its end. When the customer withdraws or the consent ends, the instance removes the access and the manager closes the sessions and their tunnels.
- The manager no longer restores backups: the restore button and `POST /api/backups/{id}/restore` are gone. The manager keeps the archives; the instance lists and downloads its own (`GET /agent/backups`, new) and restores them itself (MADMIN page Manager, `python -m core.manager restore`, `setup-madmin.sh --manager-restore latest`).

### Added
- Support requests: instance → Supporto → «Richiedi assistenza» (UI, SSH, reason). One open request per instance, valid 1 hour, shown on the instance as a banner until the customer allows or refuses it (or an operator cancels it). Supporto lists the open requests, the instance tab all of them.
- Consent shown in the instance list and in the instance's Supporto tab ("fino alle HH:MM", "sempre", "non concesso", "richiesta in attesa").
- Schema step 0012: `instance.support_consent_json`; new table `support_request`.

## [1.13.1] - 2026-12-12

No change to the manager itself.

### Tests
- Test suite run by GitHub Actions, laid out as MADMIN's (`tests/README.md`):
  - `ci.yml`: lint, `protocol.py` identical to MADMIN's (branch in the repository variable `MADMIN_REF`, default `feat/madmin-2`), unit tests (Python 3.12 with `requirements.lock`, 3.14 without), database tests on a PostgreSQL 16 service (schema steps from nothing and twice over the current schema, command delivery, agent authentication, scope, the report through the app);
  - `e2e.yml`: `setup-manager.sh` on a clean runner, then the installed system (service hardening, file modes, nginx), every GET route by role, enrollment and the report with a fake agent holding a real client certificate (commands, session channel, suspension, revocation, rate limit), the provisioning API, a rerun of the setup; then the SPA in Playwright.

## [1.13.0] - 2026-12-12

Protocol v1 rewritten in place (no manager was in production): **instances before MADMIN 2.43.0 no longer talk to this manager**. The MADMIN 1.5.x line moves to MADMIN 2 by replacing the VM; test instances enroll again.

### Changed
- No socket stays open between an instance and the manager. The always-open control WebSocket (`/agent/ws`, `hello`, `heartbeat`, events) is replaced by a report: the instance posts its state to `POST /agent/report` (mutual TLS, as before) every `next_in` seconds and gets the commands queued for it in the answer. `next_in` is the report interval (setting, 60 s) when nothing is going on, 10 s while the instance has commands queued or running, its page is open on the manager or a session is wanted, 5 s when the manager asks for data it lacks. See `docs/PROTOCOL.md`.
- A report costs one row: capabilities and facts travel only when their digest changes, the state (support access, licenses, running commands, CAs, updater journal, kernel trial) is compared only when it changes (and every 10 minutes), the Command table is read only for instances with commands not finished. "Online" is in memory: the last report within three times its `next_in` (after a restart of the manager, instances are offline until their next report). nginx limits reports to 30 a minute per certificate.
- Commands are only queued: they go in the answer to the next report, and one that the next report neither runs nor answers is sent again. Results come in the reports until acknowledged. No more events: what they carried is in the state of every report.
- Support access and tunnels use a session channel (`WSS /agent/session`), opened by the instance only when an answer asks for it and closed by the manager when nothing has needed it for a minute. Opening a support form asks for it in advance; opening the access waits up to 75 s for it.
- Instance page: the resource history comes from the reports (24 hours at 15-minute resolution, sent every 15 minutes); the minute-by-minute one is asked for with the next report and replaces it when it arrives. "Aggiorna dati" asks the instance for all its facts with its next report.
- Settings, Agent delle istanze: "Heartbeat ogni" becomes "Report ogni" (`agent_report_interval`, schema step 0011).
- `scripts/agent-compat-check.py` rewritten for the report and the session.

### Fixed
- Licenses: tokens are renewed once a third of their life has passed (was two thirds). A manager down for more than a third of the validity (10 days by default) left licensed modules unloaded at the next restart of MADMIN; now it takes 20 days.

## [1.12.4] - 2026-11-19

### Fixed
- Instance, tab Sistema: after "Installa sicurezza" the vulnerabilities fixed by the upgrade stayed listed as "da correggere" until the page was reloaded. The page redrew when the commands ended, but the scan of the new packages ran up to a minute later and was not watched. The page now also follows the scan of the instance (`GET /api/instances/{id}/scan-state`) and redraws when it ends. Until then it says "Ricalcolo in corso", from the end of the upgrade (result hook on `os.upgrade`) to the scan of the new packages. An instance whose packages changed is scanned within 15 seconds (was 60).
- Vulnerabilities: after installing a fix the security feed did not know yet (it lags hours behind the Ubuntu tracker), the finding stayed listed as "stale" (Ubuntu assessed an older version). For those CVEs the live tracker is asked too (at most every 6 hours per CVE): a fix not newer than the installed version drops the finding.

## [1.12.3] - 2026-11-19

### Fixed
- Instance, tab Sistema: an instance whose package lists are not refreshed by themselves (`apt-daily.timer` stopped or `APT::Periodic::Update-Package-Lists` off) never sees a new fix, and nothing said so. It is now shown as an alert, and the tile "Automatici" reads "Non attivi". The same applies when the automatic security updates are off (`unattended_upgrades`). Needs MADMIN 1.4.4 for `os_status.apt_lists_refresh`.

## [1.12.2] - 2026-11-19

### Fixed
- Vulnerabilities: a CVE whose fix Ubuntu had already published was shown as "Senza correzione", and the update did not list it under "Corregge". OSV and the VEX documents come from the same Canonical feed, which lags hours behind the live Ubuntu tracker. Example: nginx 1.24.0-2ubuntu7.20 was in noble-security with USN-9159-1 while both still said "needed" for CVE-2026-123007. Now, when an instance is offered a security update for a package whose CVEs still look unfixed, the manager asks the live tracker (`ubuntu.com/security/cves/<cve>.json`, at most once an hour per CVE) and its verdict wins. Only those CVEs are asked, not the whole feed.

## [1.12.1] - 2026-11-19

### Fixed
- Vulnerabilities: a CVE published for a package version already installed stayed invisible for up to a day, even after "Scansiona ora". The installed version does not change, and the OSV answer for it was reused for 20 hours. Every full scan (now every 6 hours instead of daily) and "Scansiona ora" now ask OSV again about every package version. The scans after an inventory change reuse answers younger than 6 hours. The Ubuntu status of a CVE (VEX) is fetched again as soon as one of its advisories changes (fix published, verdict changed), and anyway after 24 hours.
- Updates of an instance: the list is computed from the instance's apt lists, refreshed by Ubuntu twice a day. A security fix already published by Ubuntu could be missing from the list, and from the automatic updates, for hours. "Aggiorna dati" re-reads the list, but does not refresh the apt lists. Now, when the manager sees a fix published by Ubuntu that the instance does not offer yet, it refreshes that instance's apt lists (`os.refresh`, at most once every 6 hours per instance). "Scansiona ora" also refreshes the lists older than an hour on the connected instances. The tab Sistema shows how old the apt lists are next to the list of updates.

## [1.12.0] - 2026-11-17

### Fixed
- LDAP: an account disabled in Active Directory (`userAccountControl`) stayed active in the manager with its open sessions (only a removal from the directory or from the mapped groups counted): the sync disables it and ends its sessions, and the login refuses it.
- LDAP: a search that failed (directory busy, timeout, wrong base) read as "user not in the directory", and the sync disabled the users; a failed search now stops the sync with nothing changed. A user disabled by the sync (`disabled_by` = `ldap`, shown as "Disabilitato dalla directory") comes back at its next login when the directory lets it in again; one disabled by an administrator does not.
- LDAP: the manager username was what was typed at login, so `MRossi` and `mrossi` became two users (two 2FA setups), and a name with characters not allowed in usernames was stored as is. It is now the directory's login name (`sAMAccountName`, else `uid`) in lower case, checked like any username; a user renamed in the directory is disabled (the next login creates the new name). "Prova un login" shows the resulting name.

### Schema
- Step 0010: `user.disabled_by`; existing LDAP usernames lowered. Where two LDAP users differ only by case, the ones not in lower case are disabled (data kept, sessions revoked).

## [1.11.1] - 2026-11-17

### Fixed
- LDAP / Active Directory: users and groups added with "Cerca nella directory" were only in the table until "Salva" was pressed, and were lost on reload. They are now saved as soon as they are added (the other fields of the section keep their own unsaved changes); if the saving fails, they are taken out again and the error is shown.

## [1.11.0] - 2026-11-17

### Added
- LDAP / Active Directory: StartTLS on `ldap://` can be turned off, for a controller that has no certificate ("startTLS failed"). The connection is then in clear: the passwords of the service account and of the users travel unencrypted at every login. On by default and for existing installs (schema step 0009, `ldap_starttls`); `ldaps://` is always encrypted.

## [1.10.0] - 2026-11-17

### Added
- LDAP / Active Directory: "Verifica il certificato del server" can be turned off (a self-signed certificate, or an address in the URL). The connection stays encrypted (ldaps, or StartTLS) but the server is not authenticated. On by default and for existing installs (schema step 0008, `ldap_verify_cert`).

## [1.9.0] - 2026-11-16

### Changed
- LDAP / Active Directory, "Cerca nella directory": choose the **folder** (a DN under the search base) and search inside it, or list everything in it (up to 2000, in pages). Tick several users (or groups) and give them role, access and manager group in one go; disabled accounts are marked. `POST /api/settings/ldap/search` takes `base`, `query` and `everything`.

## [1.8.0] - 2026-11-16

### Added
- LDAP / Active Directory: the access rules can name a single **user** as well as a group, each with role, access (read and write, or read only) and manager group. A rule for the user wins over the rules for groups. Rules are edited as a table in Settings, with "Cerca nella directory" to pick users and groups (`POST /api/settings/ldap/search`, at most 10 users and 10 groups, with the saved connection). Existing group rules keep working as they are.

### Changed
- Settings reorganised: a menu of sections (Generale, Certificati, Notifiche e-mail, LDAP / Active Directory; Connessione, Registrazione senza token, Aggiornamenti, Backup e licenze), each saved on its own with only the fields that changed, a mark on the sections with unsaved changes, and real controls (selects, units, time zones, colour) instead of free text. The tests (e-mail, LDAP login) work on the saved settings and are disabled while the section has unsaved changes.

## [1.7.0] - 2026-11-16

### Added
- The certificate of the agent port renews by itself: under 60 days left the service re-issues it with the names it has and the same CA (the instances pin the CA: nothing changes for them) and has nginx reloaded. Every day the certificate the agent port presents is compared with the file, and a reload is asked for while they differ; an e-mail if nginx does not take it.
- E-mails for what does not renew by itself: the manager CA (365, 180, 90, 60 days, daily under 30) and an own UI certificate (30, 14, 7, 3, 1 days, daily once expired). Settings → Certificato della UI also shows the end of the agent port certificate and of the CA.

### Changed
- The agent port certificate never ends after its CA. `AGENT_PORT` is written to `.env` (rerun `setup-manager.sh`).

## [1.6.0] - 2026-11-16

### Added
- Certificate of the UI, separate from the agent port's: Settings → Certificato della UI installs an own certificate (certificate, key, optional CA bundle), checked before use (key matches, validity, chain put in order, valid for the name in use), with a fresh 2FA code, and removed again with "Torna a quello interno". `GET/POST/DELETE /api/settings/ui-certificate`. The agent port (8443) keeps the certificate of the manager CA.
- nginx is reloaded by a root path unit (`madmin-manager-nginx-reload.path`) that the service asks by writing a file; the change is confirmed by reading the certificate nginx presents, otherwise the previous one is put back.
- `python -m manager.uicert reset` to go back to the internal certificate from the shell.

### Changed
- **Rerun `setup-manager.sh` to update**: the UI server of nginx now reads `DATA_DIR/ui-tls/` and the reload units are installed by it. `UI_PORT` is written to `.env`.

## [1.5.0] - 2026-11-15

### Changed
- `setup-manager.sh` rerun over an existing manager (the update): `sudo bash scripts/setup-manager.sh` with no options. The administrator password is asked only when the database has no user yet (before, every rerun needed one, then ignored it). Without `--host`/`--ip` the endpoint certificate is reissued with its current names; given ones must include all of them, else the script stops before changing anything (`--replace-names` drops a name on purpose): before, a name left out was dropped and the instances using it stopped connecting.

### Fixed
- README: the update section still said there were no schema migrations.

## [1.4.2] - 2026-11-15

### Fixed
- Instances: on a wide screen the search block of the tree panel took half of its height, leaving an empty space above "Tutte le istanze"; it keeps its own height and the tree takes the rest.

## [1.4.1] - 2026-11-15

### Fixed
- An update to an older release (or to one whose `min_from` is above the installed version) was sent to the instance, whose updater then refused it: the manager now applies the same rule (`allow_downgrade_from`, `min_from`). `POST /api/instances/{id}/update` answers 409, a rollout skips that instance with the reason (not counted as a failure), and "Aggiorna MADMIN" lists only the releases the instance accepts. The release summary of `GET /api/releases` carries `allow_downgrade_from`.

## [1.4.0] - 2026-11-15

Fixes from the security audit of 2026-11-15 (findings F1-F15).

### Security
- An anonymous POST to `/api/releases` (up to 1 GB) was read into memory by the audit middleware before the route refused it: only JSON or form bodies up to 50 KB are read for the log now (F1).
- Login: the block on a target username no longer escalates (it locked a chosen account, its owner's correct password included, from any address); 5 wrong 2FA codes suspend the 2FA for 15 minutes and mail the superusers, instead of a permanent lock and the revocation of every session (F2).
- The TOTP replay guard is one atomic UPDATE: two concurrent requests with the same code both passed (F4).
- Support: a new UI ticket asks a fresh 2FA code and is given only to the operator of the session (F5); the SSH certificate principal is `madmin-support-<instance id>`, named by the manager, never taken from the instance's answer (F6).
- Values reported by instances (resource line, update result, rescue free disk) are escaped on the instance page; heartbeat stats keep numbers only (F3).
- nginx sets `X-Forwarded-For` on the agent server (the client's own header reached uvicorn's access log) (F7).
- A first install needs `--ui-allow` (or `--ui-allow-any` for a test manager); a reinstall with an open UI warns (F8).
- A new password or a 2FA reset for another superuser, and a new API key, take the caller's fresh 2FA code (F9); an API key with `provisioning.enroll` needs allowed networks (F10).
- Token-less registration: at most 20 pending requests per source address; mail subjects without control characters (F11).
- At most 64 interface addresses per report, and none from facts too large to keep (F12).
- A command result resolves the waiting call only when it comes from the instance the command was sent to (F13).
- The installer keeps passwords out of process arguments; `-p/--password` is gone (F14).
- Manager backups start with an HMAC-SHA256 of the encrypted payload, checked by `manager-restore.sh` before decrypting; older archives are restored with a warning (F15).

### Changed (API)
- `POST /api/support/{id}/ticket` takes `{"totp": "..."}`; `POST /api/apikeys` takes `totp`; `DELETE /api/auth/users/{u}/2fa` takes `{"totp": "..."}` when the target is a superuser; `PATCH /api/auth/users/{u}` takes `totp` when it sets another superuser's password.

## [1.3.3] - 2026-11-14

### Fixed
- Menu counts (badges) stayed until a page reload after an action (an SSH key approved, a request handled): they are fetched again after every change made from the UI, and every 30 s (was 60 s).
- Instance detail: the tab shown is redrawn in place as soon as a command changes state (a backup appears when it is done, packages after an upgrade, progress on Panoramica and Comandi), polled every 3 s while a command runs, 15 s otherwise.
- Rollouts: progress and the open detail follow by themselves while a rollout runs or waits, without the spinner.
- Vulnerabilità: after "Scansiona ora" (or while a scan runs) the page shows the results when the scan ends.
- Automatic redraws wait while a modal or a menu is open or a field has the focus.

## [1.3.2] - 2026-11-14

### Fixed
- Forced 2FA setup at login: the page was cut at the top when taller than the window; now a wider card in three numbered steps (scan, save the backup codes, enter the code), with a text that fits superusers too.

## [1.3.1] - 2026-11-14

### Fixed
- `python -m core.auth reset-2fa` failed on the user table's foreign keys (manager models not loaded); `python -m core.settings agent-url` prints a one-line error.

## [1.3.0] - 2026-11-14

### Added
- TOTP mandatory for every superuser: the login asks to set it up, sessions of a superuser without it are refused, a superuser cannot turn it off. Root CLI `python -m core.auth reset-2fa <user>` for a lost authenticator.
- A fresh TOTP code to add an SSH key (owner), to approve one (approver), to create or promote a superuser (caller).
- E-mail to every superuser (and the Settings addresses) at every SSH key change and at every new superuser or superuser password/2FA reset, never throttled.
- A new superuser (UI or LDAP), or one whose password or 2FA another user reset, approves SSH keys only after 24 h (schema step 0007, `user.key_approval_after`).
- Root CLI `python -m core.settings agent-url`: the installer no longer logs in to write the agent URL.

## [1.2.3] - 2026-11-13

### Fixed
- The "Azioni" menu of the Sistema tab was covered by the table headers (sticky headers above dropdowns).

### Changed
- The automatic updates are described as what they are: only the security updates of the installed Ubuntu release (tile, system details, Settings, OPERATIONS.md).

## [1.2.2] - 2026-11-13

### Changed
- Sistema tab reorganised: four status tiles (vulnerabilities to fix, reboot, updates, automatic updates), one suggested action and an "Azioni" menu; vulnerabilities, available updates, system details, installed packages and recent changes in collapsible sections; explanations moved to tooltips.
- Instance page: rarely used actions (change manager address, re-enroll token, suspend, resume, revoke) in a "…" menu.

### Fixed
- Vulnerabilità page: Internal Server Error on the advisories list (a parameter named like the helper it called).

## [1.2.1] - 2026-11-13

### Fixed
- A different running kernel (after a reboot) did not trigger a vulnerability scan: findings and "riavvio consigliato" stayed those of the previous kernel until the daily scan.

## [1.2.0] - 2026-11-13

### Added
- Reboot worth it: findings of the running kernel fixed by a kernel already installed get the status "Corretta, serve riavvio" (not counted as fixable); "riavvio consigliato" when the reboot fixes critical/high findings or the microcode changed (Sistema tab, Vulnerabilità card and column, badge on Istanze, e-mail once per installed kernel). Ubuntu's "riavvio richiesto" stays informative.
- Time of the automatic security updates: Settings (default 03:00 Europe/Rome, random delay) and per group (inherited from the partner), applied to each instance with `os.autoupdate.set` and reconciled at every connection and change.
- Services running outdated libraries (from the instance) with "Riavvia servizi" now or at a time (`os.services.restart`).
- Rollouts: action "Riavvio servizi", filters by state (services to restart, reboot recommended/required), start at a chosen time; recurring schedules (days and time) that create rollouts.
- Sistema tab: the preview of the updates, the freshness of the data and the automatic update time.

### Fixed
- `instances.js` had been emptied by the 1.1.0 change (the instance pages did not load in 1.1.0–1.1.2): restored with the Sistema tab changes.

## [1.1.2] - 2026-11-13

### Fixed
- Updates preview: a CVE listed twice keeps the higher severity of the two records.

## [1.1.1] - 2026-11-13

### Fixed
- Updates preview counted a CVE twice when Ubuntu's record and its USN both list it.

## [1.1.0] - 2026-11-13

First tracked version after 1.0.0 (the work below was developed while the version stayed 1.0.0).

### Added
- Rename hub → manager; protocol v1 frozen: revisions, versioned capabilities, structured errors, long commands, state reconciliation, close codes, `manager.relocate`, CA rotation.
- Signed releases: upload, channels candidate/stable, update of an instance, rescue actions.
- Schema migrations (`backend/core/migrations/`, steps 0001–0005); `manager-backup.sh` / `manager-restore.sh`.
- Support hardening: TOTP at every opening, SSH only to the user's approved keys (`manager.keys`), at most 4 open sessions per user; `setup-manager.sh --ui-allow`.
- Inventory and vulnerabilities: OSV scan, Ubuntu tracker status of each finding (Canonical VEX), Vulnerabilità page, Sistema tab, CSV export; only fixable critical findings alert.
- Preview of the OS updates (what "Aggiornamenti di sicurezza" and "Aggiorna tutto" install, with the findings each package fixes), "Come funziona" panel.
- OS actions from the manager (refresh, upgrade, reboot with kernel on trial, cancel).
- Rollouts (canary, concurrency, stop threshold, maintenance windows), notifications (menu badges, e-mail), LDAP/AD users.
- One form kit for every modal (required/optional marks, hints, inline errors, coloured consequences, typed confirmations).

### Fixed
- Python findings are fixed by a MADMIN release, not by OS updates (status "Serve release MADMIN").
- SMTP port validator shadowed; LDAP user committed before the login answer; users API without `auth_source`.

## [1.0.0]

MADMIN Hub renamed: inventory, backups, support access, licenses, enrollment.
