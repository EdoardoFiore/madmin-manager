"""Playwright tests of the SPA served by the installed manager (e2e.yml,
after tests/e2e: the superuser's 2FA secret is in the state file).

Every page collects uncaught errors, console errors and CSP violations: a
test fails if any appear (the strict CSP forbids inline scripts, a view
that breaks it shows up here)."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "e2e"))

from manager_client import UI, admin_login  # noqa: E402

IGNORED_CONSOLE = ("favicon",)


@pytest.fixture(scope="session")
def browser_context_args(browser_context_args):
    return {**browser_context_args, "ignore_https_errors": True,
            "viewport": {"width": 1400, "height": 1000}, "locale": "it-IT"}


@pytest.fixture
def errors(page):
    found = []
    page.on("pageerror", lambda e: found.append(f"pageerror: {e}"))

    def on_console(msg):
        if msg.type == "error" and not any(i in msg.text for i in IGNORED_CONSOLE):
            found.append(f"console: {msg.text}")
    page.on("console", on_console)
    # an API call refused as unauthenticated sends the SPA back to the login
    page.on("response", lambda r: found.append(f"http {r.status}: {r.url}") if r.status in (401, 500) else None)
    return found


@pytest.fixture(scope="session")
def api_token():
    """One token for the whole run (the e2e run's, if still valid)."""
    return admin_login()


@pytest.fixture
def app(page, errors, api_token):
    """A logged-in page on the dashboard (the token where login.js puts it)."""
    page.context.add_init_script(f"localStorage.setItem('madmin_token', {json.dumps(api_token)});")
    page.goto(UI + "/#dashboard")
    page.wait_for_selector("#nav-menu a.nav-link[href='#settings']")
    return page
