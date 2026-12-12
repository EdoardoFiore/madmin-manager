"""SPA smoke: the login with 2FA, every menu route and the instance detail
without errors or CSP violations."""
import time

from manager_client import PASSWORD, UI, USER, api, fresh_code


def test_login_page(page, errors):
    page.goto(UI + "/login")
    page.wait_for_selector("#login-form")
    assert not errors, errors


def test_login_with_2fa(page, errors):
    """The only test that logs in through the form (the others reuse one token)."""
    page.goto(UI + "/login")
    page.fill("#username", USER)
    page.fill("#password", PASSWORD)
    page.click("#login-btn")
    page.wait_for_selector("[id='2fa-section']:not(.d-none)")   # an id starting with a digit
    page.fill("#otp-code", fresh_code())
    page.click("#verify-2fa-btn")
    page.wait_for_url(lambda u: "login" not in u, timeout=20000)
    page.wait_for_selector("#nav-menu a.nav-link[href='#settings']")
    assert not errors, errors


def test_wrong_password_shows_an_error(page, errors):
    page.goto(UI + "/login")
    page.fill("#username", USER)
    page.fill("#password", "wrong-Password-1")
    page.click("#login-btn")
    page.wait_for_selector("#login-alert", state="visible")
    # the 401 of the login itself is the expected answer here
    assert not [e for e in errors if "/api/auth/token" not in e and "401" not in e], errors


def test_every_menu_route(app, errors):
    routes = app.eval_on_selector_all(
        "#nav-menu a.nav-link[href^='#']",
        "links => [...new Set(links.map(a => a.getAttribute('href')).filter(h => h.length > 1))]")
    assert len(routes) >= 8, routes
    for route in routes:
        app.goto(UI + "/" + route)
        app.wait_for_load_state("networkidle")
        time.sleep(0.3)
        assert not errors, f"{route}: {errors}"


def test_instance_detail_tabs(app, errors, api_token):
    instances = api("GET", "/api/instances", api_token, expect=200)[1]
    assert instances, "tests/e2e enrolls fake instances first"
    target = next((i for i in instances if i["status"] == "active"), instances[0])
    app.goto(UI + f"/#instances/{target['id']}")
    app.wait_for_selector(".nav-tabs a.nav-link")
    tabs = app.eval_on_selector_all(".nav-tabs a.nav-link", "els => els.map(e => e.getAttribute('href'))")
    assert len(tabs) >= 3, tabs
    for tab in tabs:
        app.goto(UI + "/" + tab)
        app.wait_for_load_state("networkidle")
        time.sleep(0.5)
        assert not errors, f"{tab}: {errors}"
