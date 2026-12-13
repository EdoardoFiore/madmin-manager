# MADMIN ↔ MADMIN Manager protocol (v1)

`protocol.py` is identical in both repositories:
`madmin/backend/core/manager/protocol.py` and `madmin-manager/backend/manager/agents/protocol.py`.
Any change updates this document and is copied to the other side in the same change.

v1 was rewritten in Manager 1.13.0 and MADMIN 2.43.0, before any manager was in production: the always-open control WebSocket (`/agent/ws`, `hello`, `heartbeat`, events) became the periodic report and a session channel opened only for support. Agents of earlier releases (MADMIN 1.5.x, 2.42.x) do not talk to this manager; their instances are enrolled again.

## Compatibility rules (normative)

Instances are updated after the manager and can stay on an older release for a long time. These rules let any manager talk to any agent released since protocol v1 was frozen, and they apply to both sides.

- `v` in every report, answer and session frame is the **major** version (`PROTOCOL_VERSION`). It is never bumped; a different `v` is refused (HTTP 400 `protocol`, close 4400 on the session).
- Each side speaks a range of **revisions** (`PROTOCOL_REVISION_MIN`..`PROTOCOL_REVISION`). Every report carries the agent's range, the answer's `revision` is the highest one both speak. With no common revision the manager answers 400 `protocol`.
- An unknown **field** in a report, an answer, a frame, a payload, `config`, `want` or the facts is ignored.
- An unknown session **frame type** is ignored (logged), never a reason to close.
- An unknown session **close code** means: the session ended (the next answer that asks for one opens a new one).
- **Commands are versioned one by one.** `report.capabilities` maps every command the agent implements to its version (`{"backup.run": 1, ...}`). A command's version is bumped when its arguments or its result change; the manager keeps the older shapes and never sends an argument the agent's version does not know. Command arguments stay strict on the agent (unknown fields are rejected): a silently dropped argument could change the meaning of a privileged action.
- **Features** are abilities that are not commands. The agent lists its own in `report.features`, the manager in the answer's `features`; a side uses a feature only if the other announced it.
- Nothing is removed while an enrolled instance still advertises it.

## Transport and identity

| Endpoint (manager, agent port 8443) | Client certificate | Purpose |
|---|---|---|
| `GET /agent/ca.pem` | no | manager CA; the instance accepts it only if its sha256 matches the token |
| `POST /agent/enroll` | no | token + CSR → certificate (rate limited) |
| `POST /agent/register` | no | CSR + facts (+ `ca_pinned`) → `request_id`, `request_secret`, `key_fingerprint`, `poll_interval` |
| `GET /agent/register/{id}` | no (`X-Request-Secret`) | `status` pending \| approved \| rejected \| expired; when approved, the same fields as the enroll response |
| `POST /agent/renew` | yes (a suspended instance too) | CSR → `cert_pem` (at 2/3 of the lifetime), `ca_bundle`? during a CA rotation |
| `POST /agent/unenroll` | yes (a suspended instance too) | the instance leaves: `{}` (or no body) → decommissioned; `{keep_repo: true, csr}` → disconnected, answer `{cert_pem}` of scope `repo` (Link modes) |
| `POST /agent/report` | yes (a suspended instance gets its refusal) | the report: state in, commands out (below) |
| `WSS /agent/session` | yes | session channel, opened only when an answer asks for it (support) |
| `WSS /agent/tunnel/{conn_id}` | yes | one support tunnel (binary frames) |
| `POST /agent/backups` | yes | backup upload (`X-Content-SHA256`, `X-Command-Id`, `X-Archive-Name`) |
| `GET /agent/backups` | yes | this instance's backups, newest first: [{`id`, `created_at`, `size`, `sha256`, `origin`, `label`}] (for the local restore) |
| `GET /agent/backups/{id}` | yes | backup download (only this instance's, `X-Content-SHA256`) |
| `GET /agent/releases/{release_id}` | yes | a `.release` file the manager holds (`madmin.update`) |
| `POST /agent/rescue` | yes | report of `madmin-rescue` (MADMIN down or not connected) → `{"action": null \| {id, action: restart \| rollback \| install, release_id?, sha256?}}` |

- Nothing stays open between reports and nothing listens on the instance: the instance reaches the manager, never the other way round.
- Identity: X.509 client certificate issued by the manager CA, CN = `instance_id`, 90 days. The private key (ECDSA P-256) never leaves the instance.
- nginx verifies the chain (`ssl_verify_client optional`) and passes `X-SSL-Client-Verify` and `X-SSL-Client-Cert`. The manager looks up the sha256 fingerprint: unknown or revoked certificate, a certificate of scope `repo`, or instance not `active`, means refusal.
- The instance trusts only the manager CA (pinned at enrollment) and checks the hostname.

## Enrollment token

`MMGR1-` + base64url(JSON) with these fields:

- `u`: agent URL (`https://host:8443`)
- `f`: sha256 of the manager CA (DER, hex)
- `i`: token id
- `s`: secret

The manager stores only `sha256(s)`. A token can be single-use or multi-use. It has an expiry, an optional group, and it can be revoked. A *re-enroll* token is tied to an existing `instance_id`: the instance keeps its identity, backups and licenses, and its old certificates are revoked.

Enrollment response: `instance_id`, `cert_pem`, `ssh_ca_pub` (OpenSSH), `license_pub` (Ed25519 raw, base64), `backup_passphrase`.

A token can carry optional fields that are applied to the instance when it enrolls: `name`, group, `labels`, `external_ref`. It can also have a `bind_ip`. When a token has an `external_ref` that already belongs to a live instance, it re-enrolls that instance. See `docs/API.md`.

## Registration without a token

1. The instance runs `register --url` with an optional `--ca-sha256`. Without the fingerprint, the CA is trusted on first use, and `ca_pinned=false` tells the manager so.
2. The instance sends its CSR and its facts.
3. It keeps `pending_key.pem` and `pending.json` (request id, secret).
4. It polls every `poll_interval`.
5. The operator compares the key fingerprint with the one printed on the instance, then either:
   - approves the request, giving the token fields, or optionally an existing instance to re-enroll; or
   - rejects it.
6. Once approved, the instance downloads its identity, which stays available for 1 day after the first download, and connects.
7. If the request is rejected or expires, the agent stops polling.

The manager side has these limits:

- the feature can be turned on or off;
- source networks can be restricted;
- the number of pending requests is capped;
- each request expires (14 days by default);
- the rate limit is per source IP and is reset by every accepted call.

## Link modes

The customer chooses on the instance what it shares:

| mode | reports | what the manager gets | what it can do |
|---|---|---|---|
| `managed` (default) | every `next_in` (above) | everything below | every command the instance advertises, support with consent, backups |
| `presence` | every `presence_interval` (`config`, 15 minutes by default; sooner while commands are pending) | `mode`, `caps_digest`, `facts` restricted to `PRESENCE_FACTS` (`hostname`, `version`, `build`, `layout`, `os`, `os_id`, `kernel`), `state` {`licenses`, `commands`, `ca`, `update`, `kernel`}, `results`; no stats, no history, no support | `PRESENCE_COMMANDS` only: `agent.ping`, `license.install`, `license.revoke`, `manager.relocate`; the UI and API refuse the others with 409, a command queued before the change fails with `precondition`; no session (`open_session` is never sent, the session channel is closed at once) |

A command queued for a presence-only instance waits for its next report (up to `presence_interval`), then the reports come every 10 s until it is done. The report carries `mode` (missing or unknown = `managed`). When an instance goes `presence` the manager drops what only a managed instance shares: facts beyond `PRESENCE_FACTS`, machine-id, stats and their history, inventory and its changes, findings, interface addresses, the support consent. Name, group, labels, source addresses and last contact stay. Back to `managed`, the manager asks for the facts again.

Leaving the manager is `POST /agent/unenroll` (the instance refuses while a license is active; the manager deactivates any left):

- no body or `{}`: the instance is `decommissioned`, every certificate revoked;
- `{keep_repo: true, csr}`: the instance is `disconnected`, its certificates revoked and a new one issued for the CSR with scope `repo` (same CA, CN = `instance_id`, 90 days). It is refused everywhere under `/agent/` (as revoked) and is good only for the release repository (`/repo/`, Phase 6.4) while the instance stays `disconnected`. A new enrollment (token with `reenroll_instance_id`) revokes it.

Both drop the same data as `presence`. A standalone instance (never enrolled, or left without `keep_repo`) has no link with any manager.

## Report (`POST /agent/report`)

The agent sends a report every `next_in` seconds, as the last answer said, with ±20 % jitter so a fleet does not report in step. The manager sets `next_in`:

| situation | `next_in` |
|---|---|
| nothing going on | `report_interval` (setting, 60 s by default) |
| commands queued or running for the instance, a page about it open on the manager (2 minutes), a session wanted | 10 s |
| the manager asked for something it lacks (`want`) | 5 s |

A finished command or a change the manager must know (support access expired, an OS action done, a new CA trusted) sends the next report early, at least 3 s after the previous one. nginx limits reports to 30 a minute per certificate (burst 10). Body: JSON, at most 2 MB; the agent puts at most 1 MB of command results in one report and keeps the rest for the next.

Report (agent → manager):

| field | when | content |
|---|---|---|
| `v`, `instance_id`, `revision_min`, `revision_max` | always | `instance_id` must be the certificate's |
| `mode` | always | `managed` \| `presence` (Link modes) |
| `caps_digest` | always | `protocol.caps_digest(capabilities, features)` |
| `capabilities` {command: version}, `features` [names] | first report of the agent process, and when wanted | |
| `stats` | always | `cpu_percent`, `mem_percent`, `disk_percent` (numbers only) |
| `facts_digest` | always | sha256 of the facts (checked every `facts_interval`, and after an OS action) |
| `facts` | when the digest is not the one the manager stored, and when wanted | see below |
| `stats_history` | every 15 minutes | the last 24 hours, at most 96 points: `hours`, `system` {`t`, `cpu`, `ram`, `disk` (%), `ram_total`, `disk_total`}, `network` {iface: {`t`, `rx`, `tx` (bytes/s)}} |
| `stats_detail` | when wanted (`{"hours": 1–24}`) | the same, a point a minute, at most 240 points; kept in memory by the manager |
| `state` | always | below |
| `results` [{`id`, `result`}] | finished commands, until acknowledged | `result` = `{ok, data}` or `{ok: false, error}` |
| `progress` [{`id`, `progress`}] | the last progress of running commands since the previous report | `state` (`running`), `step`?, `percent`? (0–100), `message`? |

Answer (manager → agent, HTTP 200):

| field | content |
|---|---|
| `v`, `revision`, `server_time`, `manager_version`, `features` | |
| `config` | agent settings (below) |
| `next_in` | seconds to the next report (clamped to 5–3600 by the agent) |
| `ack` {`results`: [ids]} | stored: the agent does not send them again |
| `commands` [{`id`, `name`, `args`, `operator`, `exp`, `timeout`?}] | to run (below) |
| `want`? | `capabilities`: true, `facts`: true, `stats_detail`: {`hours`}: to put in the next report |
| `open_session`? | true: open `WSS /agent/session` now |
| `support_request`? | {`id`, `operator`, `reason`, `kinds` [`ui`\|`ssh`], `expires_at`}: an operator asks the customer for support access (below) |
| `update_confirm`? | release id: the update being verified reached the manager |
| `kernel_confirm`? | kernel release: the kernel on trial came up and reached the manager |
| `updates`? | {`ring`, `hold` [release ids]}: automatic updates (below) |
| `ca_bundle`? | PEM, during a CA rotation, while the instance does not trust the new CA |

Refusals:

| answer | meaning | agent behaviour |
|---|---|---|
| 403 `{"code": "revoked"}` | certificate unknown or revoked, instance not active | **stops**, marks itself revoked, removes the support access (accounts, SSH grant, sshd CA), waits for a new enrollment |
| 403 `{"code": "suspended"}` | instance suspended by the manager | keeps everything (identity, support access, licenses) and reports again in 15 minutes; certificate renewal and unenroll keep working |
| 400 `{"code": "protocol"}` | wrong major, no common revision, `instance_id` not the certificate's | retries with backoff |
| 429 (`Retry-After`) | rate limit (nginx) or manager busy | waits that long (5–3600 s, 60 when missing) |
| anything else (another status, a 403 from nginx without that JSON, a network error) | – | retries after 5–10 s, doubling up to `backoff_max` |

### State

`report.state` is what the manager must not lose track of. There are no events: the manager compares the state when it changes (and every 10 minutes).

```json
"state": {
  "support": {"ui": ["mgr-..."], "ssh": {"open": true, "expires_at": 1730000000},
              "consent": {"ui": true, "ssh": false, "until": 1730003600, "request_id": "...", "reason": "..."},
              "standing": {"ui": false, "ssh": false}, "rejected": ["<request id>"]},
  "licenses": ["<license id>"],
  "commands": {"running": ["<cmd id>"]},
  "ca": ["<sha256 of a trusted CA>"],
  "update": {"update_id": "...", "release_id": "1.3.0+abc", "from_release": "1.2.0+def", "step": "health",
             "result": "running | verifying | ok | rolled_back | failed", "detail": "...", "updated_at": "...",
             "log_tail": "... (rolled_back / failed only)"},
  "kernel": {"kernel": "...", "previous": "...", "result": "pending | confirmed | failed", "...": "..."},
  "autoupdate": {"planned": {"release_id": "...", "reason": "security | eol", "at": "<ISO>"} | null,
                 "last": {"release_id": "...", "reason": "...", "at": <unix>, "result": "started | ok | rolled_back | failed"} | null}
}
```

- `support`: open sessions the instance no longer has, or of a kind the customer no longer allows, are closed as expired (not those opened in the last 2 minutes: the report may predate them). `consent` and `standing` are stored on the instance (what the operators may open, see Support consent); an open request is closed as allowed when a consent names it (`request_id`) or covers its kinds, as rejected when its id is in `rejected`.
- `licenses`: the licenses installed and valid now; an active license missing there gets a fresh token (unless an install is pending or finished in the last 2 minutes).
- `commands.running`: the commands running now. Built in the same step as `results`: a command the agent received is in one of the two.
- `ca`: the CAs the agent trusts, stored by the manager (readiness of a CA rotation).
- `kernel`: the kernel trial (`/opt/madmin/state/kernel-trial.json`). When `result` is `pending` and the stored `facts.kernel` is the trial kernel, the answer carries `kernel_confirm`: the agent makes it the GRUB default (`madmin-update kernel-confirm`). Without a confirmation within 15 minutes of the boot, `madmin-boot-check.timer` reboots into the previous kernel. An instance without a manager confirms it locally (MADMIN healthy and the interfaces that were up before the reboot up again for 5 minutes).
- `update`: the journal of the updater (`/opt/madmin/state/update.json`). When `result` is `verifying` the answer carries `update_confirm` with the `release_id`: the agent writes it to `state/update-confirm` and the updater's health gate can pass. A new release that cannot reach the manager is therefore rolled back.
- `autoupdate`: the automatic update the instance planned and the last one (Automatic updates), stored on the instance (`Instance.autoupdate_json`) and shown in its detail.
- A missing section means "unknown": the manager does nothing for it.

### Agent settings

`config` tunes the agent. The values come from the manager settings; the agent clamps each one to its range (`protocol.CONFIG_LIMITS`) and keeps it until the next answer or a restart of MADMIN:

| key | range (s) | default | meaning |
|---|---|---|---|
| `report_interval` | 30–600 | 60 | `next_in` when nothing is going on |
| `presence_interval` | 300–3600 | 900 | `next_in` of a presence-only instance when nothing is pending |
| `facts_interval` | 60–3600 | 300 | seconds between facts checks (facts are sent only when changed) |
| `backoff_max` | 30–900 | 60 | longest wait after a failed report, and between two registration polls after an error |

### Facts

`facts` contains:

- `version` (semver), `build` (git commit, `-dirty` with local changes, `dev` without a manifest), `release_id` (`<version>+<build>`), `layout` (on-disk layout: 0 = flat install without the updater), read from `manifest.json` next to `backend/`
- `hostname`, `machine_id`, `os`, `kernel`, `boot_time`
- `interfaces` [{name, mac, is_up, ipv4 ["a.b.c.d/mask"], ipv6}]
- `ssh_ports`
- `modules` [{id, version, enabled}]
- `os_id` (`ubuntu-24.04`), `os_status` {`restart_services` [services running outdated libraries, from `needrestart -b`], `kernel_outdated`, `microcode_outdated`, `autoupdate` {`time`, `tz`, `randomize_minutes`, `next_run`}, `running_kernel`, `newest_kernel`, `kernels` [installed], `reboot_required`, `reboot_packages`, `unattended_upgrades`, `apt_updated_at` (epoch of the last `apt-get update`), `pending_updates`, `pending_security`}
- `sections` {`packages`: sha256, `python`: sha256, `upgrades`: sha256}: digests of the heavy sections. When one differs from the copy it holds, the manager asks for the section with `inventory.get` (persistent, re-sent until answered; a newer digest arriving meanwhile is fetched after it).

## Session channel (`WSS /agent/session`)

Opened by the agent when an answer carries `open_session`, for what cannot wait for the next report: commands whose caller is waiting (support access) and `tunnel.open`. The manager asks for it while one of its support listeners for the instance is open, while a caller waits, and for 3 minutes after an operator starts a support form; it closes the session (4000) when nothing has needed it for a minute. There is no reconnection loop: a session that drops is opened again by the next answer that asks for it.

Frames are JSON text, at most 1 MB:

```json
{"v": 1, "id": "<uuid>", "type": "...", "ts": 1730000000, "payload": {}}
```

| type | direction | payload |
|---|---|---|
| `cmd` | manager → agent | `name`, `args`, `operator`, `exp` (unix), `timeout`? (seconds) |
| `cmd_progress` | agent → manager, same `id` as the cmd | `state` (`running`), `step`?, `percent`? (0–100), `message`? |
| `cmd_result` | agent → manager, same `id` as the cmd | `ok`, then `data` or `error` {`code`, `message`} |

Progress and results of a command received on the session go back on it, never in the reports.

| close code | meaning |
|---|---|
| 4000 | the manager no longer needs the session |
| 4400 | malformed frame, wrong major |
| 4401 | certificate unknown/revoked, instance not active (the next report gets the refusal) |
| 4403 | instance suspended |
| 4409 | replaced by a newer session of the same instance (the newest wins) |

## Commands

The manager persists commands with these states: queued → sent → [running →] done | failed | expired. `queue_command` only stores a command: it goes in the answer to the next report. A command the next report neither lists in `state.commands.running` nor answers is sent again (the answer that carried it was lost, or MADMIN restarted while it ran). Commands whose caller waits for the result (opening support access) go on the session channel instead.

- `exp` is the delivery deadline: the agent does not start a command after it (`expired`), and the manager marks a command not started by then as expired.
- `timeout` is how long the execution may take. The agent lowers it to its own limit for that command, never raises it; without it the agent's limit applies.
- A command listed in `state.commands.running` (or with progress) is running: from then on `exp` no longer applies, the manager waits for the result until the execution timeout plus 5 minutes (1 hour plus 5 minutes without a timeout), then fails it with `timeout`. Long commands (`backup.run`, the OS actions, `madmin.update`) report their steps in `progress`. The agent deduplicates by `id`: a repeat gets the cached result, never a second run. Commands that restart MADMIN keep their result on disk and report it again after the restart; `os.upgrade` sent again after a restart attaches to the job still running. Every command runs on the instance under an allowlist and Pydantic validation (unknown fields are rejected). Each command is written to the local audit log as `manager:<operator>`, method `MANAGER`, path `manager://<name>`.

All the commands below are at version 1, except `support.ui.open` and `support.ssh.grant` (version 2: only with the customer's consent, see Support consent). The manager refuses (409) these two to an agent that advertises version 1.

| name | args | result |
|---|---|---|
| `agent.ping` | – | `pong` |
| `inventory.refresh` | – | `facts` |
| `backup.run` | – | `backup_id`, `size`, `sha256` (upload to `/agent/backups`) |
| `support.ui.open` | `minutes` 5–1440, `username`? (new ticket) | `username`, `ticket`, `ticket_ttl`, `expires_at`, `login_path` |
| `support.ui.close` | `username`? | `closed` [usernames] |
| `support.ssh.grant` | `minutes` 5–1440 | `user`, `principal`, `expires_at` |
| `support.ssh.revoke` | – | – |
| `tunnel.open` | `conn_id`, `target` `ui`\|`ssh` | – (session only, not persisted, not audited) |
| `license.install` | `token` | `license_id`, `feature`, `exp` |
| `license.revoke` | `license_id` | `removed` |
| `manager.relocate` | `url` (https://host:port) | `url`, `changed` |
| `madmin.update` | `release_id`, `sha256` (of the .release file), `deadline`? 60–3600 s | `release_id`, `unit`, `started` (persistent result; the outcome is `state.update`) |
| `os.refresh` | – | `os_status` (`apt-get update`; long command) |
| `os.upgrade` | `scope` `security`\|`all` | `scope`, `changed`, `changes` [{name, from, to}], `new_kernels`, `reboot_required`, `reboot_packages`, `started_at`, `finished_at` (long command, persistent result) |
| `os.reboot` | `delay_minutes` 0–1440, `reason` | `delay_minutes`, `at` (epoch), `kernel_trial` (kernel booted on trial, or null), `kernel` (running now) — persistent result |
| `os.reboot.cancel` | – | `cancelled` |
| `os.services.restart` | `services`? [`<name>.service`] (default: all listed) | `restarted` [names], `skipped` [not listed], `unit` — only services `needrestart` lists now; MADMIN last, in a transient unit; persistent result |
| `os.autoupdate.set` | `time` `HH:MM`, `tz` (IANA), `randomize_minutes` 0–180 | `os_status.autoupdate` — the daily time of unattended-upgrades (`apt-daily-upgrade.timer` drop-in) |
| `inventory.get` | `section` `packages`\|`python`\|`upgrades` | `section`, `digest`, `items`: packages [{name, version, arch, source, source_version}] (installed only, `source` = Debian source package), python [{name, version}] (the venv MADMIN runs in), upgrades [{name, arch, installed ("" = new package), candidate, security_version, security (installed by `os.upgrade security`), all (installed by `os.upgrade all`), origin `security`\|`mixed`\|`updates`, reason ""\|`phased`\|`held`\|`kept`, phased (percent), reboot}] — not audited |

`support.ui.open` and `support.ssh.grant` go on the session channel.

There is no restore command: the manager keeps the archives, it never writes a configuration on the instance. The restore runs on the instance (MADMIN page Manager, `python -m core.manager restore`, `setup-madmin.sh --manager-restore`), from `GET /agent/backups` and `GET /agent/backups/{id}`.

### Support consent

The customer decides, on the instance (MADMIN page Manager, superusers, password and 2FA again):

- `consent`: UI and/or SSH for 1–24 hours (`SUPPORT_CONSENT_HOURS_MAX`), withdrawn at any time, with an optional `reason` (at most `SUPPORT_REASON_MAX` = 500; the request's by default). The operator who opens access under it does not give a reason again: the manager uses this one unless the operator writes another;
- `standing`: UI and/or SSH allowed until changed ("sempre consentita").

`protocol.support_allowance(state.support, kind)` gives, on both sides, until when a kind is allowed: infinity with `standing`, the consent's `until`, or nothing. Without it the manager refuses to open (409, before the operator's 2FA code is checked) and the agent refuses `support.ui.open` / `support.ssh.grant` (`precondition`). Under a consent the account and the SSH grant expire with it at the latest: the manager clips the minutes, the agent too. When the consent ends (expiry, withdrawal, a narrower consent) the agent removes the accounts and the grant of the kinds no longer allowed, closes the session channel if nothing is left, and reports at once; the manager closes the support sessions and their tunnels.

An operator without consent sends a request (`POST /api/instances/{id}/support/requests`, one open per instance, valid `SUPPORT_REQUEST_TTL` = 1 hour). Every answer carries it as `support_request` (and `next_in` stays short) until it is closed: allowed, rejected, cancelled by an operator, expired. The agent shows it to its superusers (banner and page Manager) unless its id is in `state.support.rejected` (the last `SUPPORT_REJECTED_KEEP` refused); "Consenti" gives a consent with `request_id`.

`manager.relocate` moves the instance to another address of the same manager. The agent checks that the address presents a certificate under the CA it already trusts and serves `/agent/ca.pem`, saves it as `manager_url_next` and answers. Its next report goes there: an answer from the new address makes it the `manager_url`; any failure before that drops it and the agent stays where it was. The old address must stay reachable until the move is confirmed.

The OS actions name a category, never a package or a command line, and need the updater (layout 1, else `precondition`). `os.upgrade` runs `madmin-update os-upgrade` in a transient systemd unit (a package upgrade may restart MADMIN, the upgrade goes on) and follows its job file `state/os-<command id>.json`; a re-sent command attaches to it. `security` runs `unattended-upgrade` (the security pocket, as configured on the instance), `all` runs `apt-get upgrade --with-new-pkgs` (held packages untouched, local configuration files kept). It takes the updater's lock: `busy` while a MADMIN update runs, and vice versa. `os.reboot` is refused (`precondition`) while an update or a restore runs. With a kernel newer than the running one installed it boots once on trial (`grub-reboot`, the running kernel stays the default with `grub-set-default`), see `state.kernel`. The instance's facts carry `os_status.reboot_scheduled_at` and `os_status.kernel_trial`.

`madmin.update` is refused (`precondition`) on an installation without the updater (layout 0) and when the release is already installed, (`busy`) while an update runs. The agent downloads `/agent/releases/<release_id>` from its own manager, checks the sha256 and runs `madmin-update verify` (signature by a key the instance trusts, OS, layout, `min_from`, no downgrade, schema), then starts `madmin-update install` in a transient systemd unit and answers. See the MADMIN repository, `scripts/madmin-update` and `docs/RELEASING.md`.

### Errors

A failed command answers `{"ok": false, "error": {"code": "...", "message": "..."}}`. The manager acts on the code only; the message is for the operator (in Italian) and is stored with the command.

| code | meaning | manager HTTP status (calls on the session) |
|---|---|---|
| `unsupported` | the agent does not implement the command | 409 |
| `invalid_args` | the arguments were refused by the command's model | 502 |
| `expired` | received after its `exp` | 504 |
| `busy` | a limit is reached (for example too many tunnels): retry later | 409 |
| `timeout` | the execution took longer than the command allows | 504 |
| `precondition` | the instance is not in a state where the command makes sense (not enrolled, no open support access, …) | 409 |
| `failed` | attempted and did not succeed (see the message) | 502 |
| `internal` | unexpected error on the agent | 502 |

An unknown code is treated as `failed`.

## Support tunnels

1. The operator connects to `manager:<session port>`. Only the IP given when the session was opened is accepted.
2. The manager sends `tunnel.open {conn_id, target}` on the session channel (wanted for as long as the support session's listener is open).
3. The agent dials the local endpoint: `ui` → `127.0.0.1:7443`, `ssh` → `127.0.0.1:<sshd port>`. A target is served only while the matching access is open.
4. The agent opens `WSS /agent/tunnel/{conn_id}`. The `conn_id` is single-use, valid for 20 s and bound to the certificate's instance.
5. Bytes are copied both ways. The manager never terminates TLS or SSH.

- UI access: a hidden temporary superuser, entered with a one-time ticket (`/login.html#manager-ticket=…` → `POST /api/auth/token/manager-ticket`).
- SSH access: an OpenSSH user certificate from the manager SSH CA with principal `madmin-support-<instance_id>`, `source-address=127.0.0.1` and validity equal to the session. The instance lists the principal for root only while the grant is open (`expiry-time`, `from="127.0.0.1"`).

## Rescue

`madmin-rescue` (MADMIN repository, `scripts/madmin-rescue`, standard library only) runs every 5 minutes from `/opt/madmin/updater/`. While MADMIN runs and its reports are answered (`status.json`, rewritten at least every 5 minutes) it does nothing. Otherwise it recovers an interrupted update, then posts to `/agent/rescue` (client certificate): unit state, the last 200 journal lines of `madmin.service`, current and previous release, the update journal, free disk, the outcome of its last action. The answer carries at most one action, queued by a superuser on the instance page and sent once: `restart`, `rollback` (`madmin-update rollback`) or `install` (a release the manager holds, downloaded from `/agent/releases/` with the index from `/agent/index.json` when there is one, and installed by `madmin-update --from-repo` like any update). The rescue never opens a shell, a tunnel or support access.

## Release index and repository

The manager distributes a **signed release index** (`protocol.py`, "Release index"): `index.json` with `format`, `serial`, `issued_at`, `expires` and `releases[]` (`release_id`, `version`, `file_sha256`, `file_size` of the whole `.release`, `channel` stable | candidate, `security` none | high | critical, `fixes[] {id, component madmin | os | python:<pkg>, severity}`, `published_at`, `supported_until`, `withdrawn`), and `index.json.sig`, the signature of its exact bytes (protocol "Release signatures": the raw 64-byte Ed25519 signature of one key, or the `MADMIN-SIG 1` container with one `<alg> <key id> <base64>` line per key, `ed25519` / `ml-dsa-44|65|87`, at most `SIG_MAX` = 16 KiB). The same format signs `manifest.json` inside a `.release`. Every verifier (the instance's updater and backend, the manager at upload) applies `check_signatures`: for every algorithm it has trusted keys of, one signature of that algorithm must verify, so Ed25519 + ML-DSA keys require both signatures (hybrid, post-quantum). It is signed offline (MADMIN `scripts/sign-index.sh`, one or more keys) from a draft the manager exports; the manager accepts an upload only when its configured release keys verify it by that rule, it is not expired and its serial is higher than the current one. It never signs one.

The draft also carries `suggested_fixes` [{`id`, `component` python:<name>, `severity`, `fixed_version`, `instances`}]: the vulnerabilities of the MADMIN venv the manager's scans found on the active instances (status "Serve release MADMIN"). `sign-release.sh --index` turns those the new release carries at `fixed_version` or newer (`manifest.python`, written by `build-release.sh`) into the `fixes` of its entry (`protocol.fixes_for`) and, by default, sets its `security` from them (`protocol.security_for`: critical or high when one of them is); a stored release not listed yet gets them in the draft itself. `suggested_fixes` is never part of a signed index: both signing scripts drop it and the manager refuses an upload that carries it, so the fleet's findings never reach the instances or a public repository.

- `GET /agent/index.json`, `GET /agent/index.json.sig` (full certificate): the current index, 404 before the first upload.
- `/repo/` on the agent server (full certificate, or one of scope `repo` of a `disconnected` instance): `GET /repo/index.json`, `GET /repo/index.json.sig`, `GET /repo/releases/<release_id>.release` (only a release the current index lists and has not withdrawn), `POST /repo/renew {csr}` → `{cert_pem}` (scope `repo` only: a new repository certificate; the previous one stays valid until it expires). Rate-limited per address (requests and parallel connections); not reachable through the UI server. With the manager setting `repo_access = public` the three `GET` work without a client certificate too (a standalone MADMIN that chose this repository); a certificate presented but not valid is refused (403), never served as anonymous; `POST /repo/renew` always needs the repository certificate. Any repository with the same layout (`<url>/index.json`, `<url>/index.json.sig`, `<url>/releases/<release_id>.release`) works for a standalone instance: integrity comes from the signatures only.

The agent fetches the index every 6 hours, verifies it with its own release keys (never because of the server) and ignores a serial lower than the one it holds. The `madmin.update` command and the rescue put it next to the release and `madmin-update --index --from-repo` checks, as root, before the archive is opened: the whole file's size and sha256 against an entry, not withdrawn, a candidate only on instances whose `/etc/madmin/channel` says so, the serial not lower than the last accepted, the index not expired. Once an instance has accepted an index, a release from a repository without one is refused. The manager refuses (409) to send an update or a rescue install of a release the current index does not list or has withdrawn.

## Automatic updates

An instance with a repository (managed, presence, disconnected) installs by itself, from the signed index:

- **security**: the newest release with `security` ≠ `none` it may install (listed, not withdrawn, newer than its own, of its channel), in the first night window on or after `published_at` + `ring` days;
- **end of support**: from `supported_until` + 14 days (`EOL_GRACE_DAYS`), the newest release it may install, in the first window on or after that date + `ring` days. The customer can postpone it once per release by 14 days (`EOL_POSTPONE_DAYS`), from 30 days before `supported_until` (`EOL_WARN_DAYS`, when the instance starts warning).

The night window is the time of the instance's automatic OS updates (the `apt-daily-upgrade` drop-in the manager writes, 03:00 local time without one) plus 0–59 minutes derived from the instance and release ids. A window missed by more than 6 hours (the machine was off) moves to the next night, never to the middle of the day. A release that failed or was rolled back is not tried again; a release the repository does not serve (404) is skipped for a day. The installation is the one of `madmin.update` (`madmin-update --index --from-repo`, the health gate waits for `update_confirm`).

The answer to every report carries `updates` {`ring`, `hold`}:

- `ring`: `protocol.update_ring(instance_id, rings, canary)`: 0 for instances with the label `canary` (`protocol.is_canary`: any value but empty, `0`, `false`, `no`, `off`; the same instances go first in a rollout), the others spread over 1 … `rings` − 1 (setting `update_rings`, 1–8, default 4). An instance without it (disconnected, older manager) uses `update_ring(instance_id)`.
- `hold`: releases on hold ("Sospendi diffusione", `PUT /api/releases/{id}/hold {days 1–7}`): not installed automatically while listed, and never longer than `UPDATE_HOLD_MAX_DAYS` (7) after their `published_at`: a hold delays a security fix, it cannot stop it. Rollouts and the update of a single instance are not affected.

The customer can also install a newer release of the index at once, or upload a signed `.release` (installed like by hand: no index, a health gate that does not wait for the manager), from MADMIN.

## CA rotation

The agent trusts every CA in its `ca.pem`: usually one, two during a rotation. It adds a CA only from a `ca_bundle` (in the answer to a report or in the renewal answer) that holds the new CA, self-signed, together with a cross certificate for the same subject and key issued by a CA it already trusts. A manager therefore cannot make an instance trust a CA the current one did not vouch for. Expired CAs are dropped, never the last valid one. The agent reports its CAs in `report.state.ca`.

On the manager, `python -m manager.pki rotate-ca`:

1. `prepare`: the next CA and its cross certificate are created and offered in the answers to the instances that do not trust it yet. Nothing else changes.
2. `status`: the instances that do not report the next CA yet.
3. `activate` (refused while some instance is not ready, unless `--force`): the next CA signs new agent certificates, the server certificate and the tokens; nginx keeps accepting client certificates of the previous CA (`ca_trust.pem`). The bundle stays offered for latecomers.
4. `retire` (refused while a valid agent certificate of the previous CA exists, at most 90 days): the previous CA goes.

After `activate` and `retire`: `systemctl reload nginx && systemctl restart madmin-manager`.

## Licenses

The token is `base64url(payload).base64url(ed25519 signature of the first part)`, with payload `{lid, iid, feature, iat, nbf, exp}` (exp = license_validity_days, by default 30). The manager renews it once a third of its lifetime has passed, while the license is active, so a manager unreachable for up to two thirds of it costs no module. On the instance, a module whose manifest has `"license": {"feature": "..."}` is activated and loaded only with a valid token. An expired token never deactivates a module.
