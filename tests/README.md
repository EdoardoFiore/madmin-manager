# Tests

Run only in GitHub Actions, never on a workstation or on the test server.

| Folder | What | Workflow |
|---|---|---|
| `unit/` | pure code: protocol, report input checks, registry, PKI (temporary DATA_DIR), validators, release checks, secrets and tokens | `ci.yml` (Python 3.12 with the lock, 3.14 without) |
| `db/` | the backend against PostgreSQL 16: schema steps (idempotent, 0011 from a 1.12 schema), command delivery, agent authentication, scope, `POST /agent/report` through the app | `ci.yml` |
| `e2e/` | `setup-manager.sh` on clean Ubuntu 24.04 and 26.04 runners: units and sandbox, file modes, what nginx exposes on each port, every GET route with each role, the agent protocol through nginx with a fake agent (enrollment pinned by the token, reports over mTLS, commands, session channel, rate limit, suspension, revocation), provisioning API keys, the update path | `e2e.yml` |
| `frontend/` | Playwright on the SPA of the installed manager (after `e2e/`): login with 2FA, every menu route and the instance tabs without errors or CSP violations | `e2e.yml` |

`ci.yml` also checks that `backend/manager/agents/protocol.py` is identical to MADMIN's
`backend/core/manager/protocol.py` (branch `feat/madmin-2`, or the repository variable `MADMIN_REF`).

Every security fix gets a regression test here.

`e2e/` and `frontend/` need a running install: `MANAGER_URL` (the `--host` name, in `/etc/hosts`),
`MANAGER_E2E_USER`, `MANAGER_E2E_PASSWORD`, `MANAGER_E2E_STATE` (see `e2e.yml`), DEBUG on for
`/api/openapi.json`, passwordless sudo. The superuser's 2FA is set up by the first login and its
secret kept in the state file; a TOTP code is accepted once per 30-second step, so the tests wait
for a fresh one (`manager_client.fresh_code`).

What CI cannot do (by hand on the test VMs): a real MADMIN agent against the manager
(`scripts/agent-compat-check.py`), support tunnels end to end, a reboot, a release rollout.
