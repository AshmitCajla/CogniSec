"""The real console in a real browser, against the real API. No responses are faked, except to
cause outages and delays. Enforcement is simulated here; tests/enforcement covers the kernel."""
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

import pytest

from ngfw.security.mfa import totp

pytestmark = pytest.mark.skipif(os.getenv("CS_FRONTEND_LAB") != "1",
                                reason="BLOCKED BY ENVIRONMENT: run scripts/frontend_lab.sh")
if os.getenv("CS_FRONTEND_LAB") == "1":
    from playwright.sync_api import expect, sync_playwright

BASE = "http://127.0.0.1:8077"
PW = "Console-Test-Phrase-42"
PAGES = {"overview": "Security overview", "network": "Live network", "threats": "Threat detection",
         "analytics": "Threat analytics", "investigation": "Investigation", "firewall": "Firewall", "devices": "Devices", "access": "Zero Trust",
         "model": "AI model", "response": "Response (SOAR)", "audit": "Audit and compliance",
         "health": "System health", "backups": "Backup and recovery", "users": "Users and roles",
         "config": "Configuration"}
SCANNER = "198.51.100.66"
SECRET = "j" * 48


def call(path, body=None, key=None, token=None, method=None):
    h = {"Content-Type": "application/json", **({"X-API-Key": key} if key else {}),
         **({"Authorization": f"Bearer {token}"} if token else {})}
    req = urllib.request.Request(f"{BASE}/api/v1{path}", json.dumps(body).encode() if body is not None else None, h,
                                 method=method or ("POST" if body is not None else "GET"))
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


@pytest.fixture(scope="module")
def product(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("product")
    env = {**os.environ, "NGFW_STATE": "sqlite", "NGFW_STATE_PATH": str(tmp / "s.db"), "NGFW_AUDIT": str(tmp / "a.jsonl"),
           "NGFW_AUDIT_KEY": SECRET, "NGFW_MFA_KEY": "m" * 48, "JWT_SECRET": SECRET[::-1] + "x", "NGFW_BACKUP_DIR": str(tmp / "b"),
           "NGFW_MIN_FREE_MB": "0", "NGFW_DETECTOR": "flow", "NGFW_MODE": "assisted"}
    for k in ("AUTH_DISABLED", "SIM_AUTOSTART"):
        env.pop(k, None)
    seed = f"""
from ngfw.security.auth import Identity
from ngfw.state.store import SQLiteStore
st = SQLiteStore({str(tmp / 's.db')!r}); i = Identity(st)
for u, r in (('boss', 'admin'), ('ann', 'analyst'), ('vic', 'viewer'), ('moe', 'analyst')): i.create_user(u, {PW!r}, r)
print(i.issue_api_key('sensor', 'collector'))"""
    key = subprocess.run([sys.executable, "-c", seed], env=env, capture_output=True, text=True, check=True).stdout.split()[-1]
    log = open(tmp / "server.log", "w+")
    # many quick page loads from one address would otherwise reach the rate limit, which has its own tests
    proc = subprocess.Popen([sys.executable, "-c", "import uvicorn, ngfw.security.ratelimit as r\n"
                             "r.TokenBucket.allow = lambda *a, **k: True\n"
                             "uvicorn.run('ngfw.api.server:app', port=8077, log_level='warning', "
                             "timeout_graceful_shutdown=15)"],
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(240):
            try:
                with urllib.request.urlopen(BASE + "/readyz", timeout=2) as r:
                    if r.status == 200:
                        break
            except OSError:
                assert proc.poll() is None, open(tmp / "server.log").read()[-3000:]
            time.sleep(0.5)
        else:
            raise AssertionError("the service was not ready\n" + open(tmp / "server.log").read()[-3000:])
        flows = [{"src_ip": SCANNER, "dst_ip": "10.20.0.1", "dst_port": 2000 + i, "outcome": "refused",
                  "features": {"proto_tcp": 1, "fwd_pkts": 1, "bwd_pkts": 1, "syn_cnt": 1, "rst_cnt": 1}} for i in range(20)]
        flows += [{"src_ip": f"10.10.1.{i + 1}", "dst_ip": "10.20.0.2", "dst_port": 443, "outcome": "established",
                   "features": {"proto_tcp": 1, "fwd_pkts": 9, "bwd_pkts": 9, "fwd_bytes": 2000, "bwd_bytes": 9000,
                                "duration_ms": 400, "fwd_data_bytes": 1500, "bwd_data_bytes": 8500}} for i in range(60)]
        call("/flows", flows, key=key)
        call("/sensor/report", {"sensor": "gw-inline", "kind": "inline", "stats": {"packets": 900, "uninspected_icmp": 4}},
             key=key)
        yield {"key": key, "db": str(tmp / "s.db"), "env": env}
    finally:
        proc.terminate()
        proc.wait(45)
        log.close()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        # the test image's Chromium; set CS_CHROMIUM="" to use Playwright's own browser outside the image
        b = p.chromium.launch(executable_path=os.getenv("CS_CHROMIUM", "/usr/bin/chromium") or None, args=["--no-sandbox"])
        yield b
        b.close()


@pytest.fixture
def open_as(product, browser):
    """Sign in through the form. Any script error, or server error, fails the test."""
    contexts, problems = [], []

    def go(user, page="overview", **options):
        ctx = browser.new_context(viewport=options.pop("viewport", {"width": 1440, "height": 900}),
                                  color_scheme=options.pop("color_scheme", "dark"), accept_downloads=True)
        contexts.append(ctx)
        pg = ctx.new_page()
        pg.set_default_timeout(15000)
        pg.on("pageerror", lambda e: problems.append(f"script error: {e}"))
        pg.on("response", lambda r: r.status >= 500 and problems.append(f"{r.status} {r.url}"))
        pg.on("dialog", lambda d: (problems.append(f"unexpected dialog: {d.message}"), d.dismiss()))
        pg.goto(f"{BASE}/#/{page}")
        if user:
            sign_in(pg, user)
            expect(pg.locator("header.topbar h1")).to_have_text(PAGES[page])
        return pg
    yield go
    for c in contexts:
        c.close()
    assert problems == []


def sign_in(pg, user, password=PW):
    pg.get_by_label("Username").fill(user)
    pg.get_by_label("Password").fill(password)
    pg.get_by_role("button", name="Sign in").click()


def visit(pg, page):
    pg.goto(f"{BASE}/#/{page}")
    expect(pg.locator("header.topbar h1")).to_have_text(PAGES[page])


def table(pg, caption):
    return pg.get_by_role("region", name=caption, exact=True)


def row(pg, caption, text):
    return table(pg, caption).locator("tbody tr").filter(has_text=text)


def dialog(pg):
    return pg.get_by_role("dialog")


def toast(pg, text):
    try:
        expect(pg.locator(".toast").filter(has_text=text).first).to_be_visible()
    except AssertionError:
        raise AssertionError(f"no message with {text!r}; shown: {pg.locator('.toast').all_inner_texts()}; "
                             f"dialogs: {pg.get_by_role('dialog').all_inner_texts()}") from None


def admin_token():
    return call("/auth/token", {"username": "boss", "password": PW})["access_token"]


def cleanup_rules():
    t = admin_token()
    for r in call("/rules", token=t):
        call(f"/rules/{r['rule_id']}", token=t, method="DELETE")


# --------------------------------------------------------------------- signing in
def test_wrong_password_then_sign_in_and_out(open_as):
    pg = open_as(None)
    sign_in(pg, "vic", "Wrong-Password-000")
    expect(pg.get_by_role("alert")).to_contain_text("invalid credentials")
    sign_in(pg, "vic")
    expect(pg.get_by_role("heading", name="Security overview")).to_be_visible()
    cookie = next(c for c in pg.context.cookies() if c["name"] == "cs_session")
    assert cookie["httpOnly"] and cookie["sameSite"] == "Strict"
    stored = pg.evaluate("JSON.stringify([{...localStorage}, {...sessionStorage}, document.cookie])")
    assert cookie["value"] not in stored and "eyJ" not in stored
    pg.get_by_role("button", name="Sign out").click()
    expect(pg.get_by_role("button", name="Sign in")).to_be_visible()
    pg.context.add_cookies([cookie])            # an old cookie must not work after signing out
    pg.reload()
    expect(pg.get_by_role("button", name="Sign in")).to_be_visible()


def test_a_session_ended_elsewhere_returns_to_sign_in(open_as, product):
    pg = open_as("vic", "devices")
    end = "from ngfw.security.auth import Identity as I\nfrom ngfw.state.store import SQLiteStore as S\n" \
          f"print(I(S({product['db']!r})).revoke_sessions('vic'))"
    subprocess.run([sys.executable, "-c", end], env=product["env"], check=True, capture_output=True)
    expect(pg.get_by_role("button", name="Sign in")).to_be_visible(timeout=20000)


# --------------------------------------------------------------------- every page, every role
@pytest.mark.parametrize("user", ["boss", "ann", "vic"])
def test_every_page_loads_with_real_data_and_no_errors(open_as, user):
    pg = open_as(user)
    assert pg.get_by_role("navigation", name="Main").get_by_role("link").count() == 15
    for page in PAGES:
        visit(pg, page)
        expect(pg.locator("main [aria-busy=true]")).to_have_count(0)
        expect(pg.locator("main .card, main .tile").first).to_be_visible()
        expect(pg.locator("main [role=alert]")).to_have_count(0)
        text = pg.locator("main").inner_text()
        assert not re.search(r"\bundefined\b|\bNaN\b|\[object Object\]|Invalid Date", text), (page, text[:2000])


def test_controls_match_the_role_and_the_server_still_refuses(open_as):
    pg = open_as("vic", "firewall")
    for page, names in {"firewall": ["Add rule", "Emergency stop"], "devices": ["Block", "Isolate", "Trust"],
                        "access": ["Save identity", "Request access", "Evaluate"], "audit": ["Export CSV"],
                        "users": ["Add user", "Create key"], "backups": ["Back up now"]}.items():
        visit(pg, page)
        expect(pg.locator("main .card").first).to_be_visible()
        for n in names:
            assert pg.locator("main").get_by_role("button", name=n, exact=True).count() == 0, (page, n)
    visit(pg, "response")
    expect(pg.get_by_role("button", name="Autonomous")).to_be_disabled()
    for path, method in (("/rules", "POST"), ("/firewall/emergency-stop", "POST"), ("/firewall/resume", "POST"),
                         ("/system/backups", "POST"), ("/auth/users", "GET"), ("/system/config", "GET")):
        code = pg.evaluate("""async ([p, m]) => (await fetch('/api/v1' + p, {method: m, headers: {'X-CogniSecure': '1',
            'Content-Type': 'application/json'}, body: m === 'GET' ? undefined :
            '{"action":"BLOCK","src_ip":"192.0.2.9","confirm":"RESUME"}'})).status""", [path, method])
        assert code == 403, (path, code)


# --------------------------------------------------------------------- firewall
def test_rule_lifecycle_with_cancel_edit_delete_and_rollback(open_as):
    pg = open_as("boss", "firewall")

    def fill():
        pg.get_by_label("Source", exact=False).first.fill("203.0.113.50")
        pg.get_by_label("Reason").first.fill("browser test")
        pg.get_by_role("button", name="Add rule").click()
    fill()
    expect(dialog(pg)).to_contain_text("203.0.113.50")
    dialog(pg).get_by_role("button", name="Cancel").click()
    expect(dialog(pg)).to_have_count(0)
    assert not [r for r in call("/rules", token=admin_token()) if r["src_ip"] == "203.0.113.50"]   # really cancelled
    pg.get_by_role("button", name="Add rule").click()
    pg.keyboard.press("Escape")
    expect(dialog(pg)).to_have_count(0)
    assert not [r for r in call("/rules", token=admin_token()) if r["src_ip"] == "203.0.113.50"]
    pg.get_by_role("button", name="Add rule").click()
    dialog(pg).get_by_role("button", name="Apply").click()
    toast(pg, "does not affect traffic")                    # it must not claim to have blocked anything
    r = row(pg, "Firewall rules", "203.0.113.50")
    expect(r).to_contain_text("simulated")
    r.get_by_role("button", name="Edit").click()
    dialog(pg).get_by_label("Reason").fill("edited in the browser")
    dialog(pg).get_by_role("button", name="Save changes").click()
    pg.get_by_role("button", name="Apply").click()
    expect(row(pg, "Firewall rules", "edited in the browser")).to_have_count(1)
    row(pg, "Firewall rules", "edited in the browser").get_by_role("button", name="Delete").click()
    dialog(pg).get_by_role("button", name="Delete").click()
    expect(row(pg, "Firewall rules", "203.0.113.50")).to_have_count(0)
    row(pg, "Rule changes", "Deleted").first.get_by_role("button", name="Roll back").click()
    dialog(pg).get_by_role("button", name="Roll back").click()
    expect(row(pg, "Firewall rules", "edited in the browser")).to_have_count(1)
    expect(row(pg, "Recent state changes", "Block").first).to_be_visible()
    cleanup_rules()


def test_invalid_rules_are_explained_and_not_saved(open_as):
    pg = open_as("boss", "firewall")
    pg.get_by_label("Source", exact=False).first.fill("not-an-address; flush ruleset")
    pg.get_by_role("button", name="Add rule").click()
    dialog(pg).get_by_role("button", name="Apply").click()
    toast(pg, "not a valid IP address")
    assert not [r for r in call("/rules", token=admin_token()) if "flush" in str(r)]


def test_emergency_stop_and_resume_need_typed_confirmation(open_as):
    t = admin_token()
    call("/rules", {"action": "BLOCK", "src_ip": "203.0.113.77"}, token=t)
    pg = open_as("boss", "firewall")
    pg.get_by_role("button", name="Emergency stop").click()
    go = dialog(pg).get_by_role("button", name="Stop enforcement")
    expect(go).to_be_disabled()
    dialog(pg).get_by_label("Type STOP").fill("stop")
    expect(go).to_be_disabled()
    dialog(pg).get_by_label("Type STOP").fill("STOP")
    go.click()
    expect(pg.locator("header.topbar")).to_contain_text("Stopped (emergency)")
    expect(row(pg, "Firewall rules", "203.0.113.77")).to_contain_text("emergency stop")
    expect(row(pg, "Rule states", "an administrator stopped all enforcement")).to_contain_text("1")
    time.sleep(5)                           # background work must not undo it
    assert call("/firewall/status", token=t)["suspended"] is True
    pg.get_by_role("button", name="Resume enforcement").click()
    dialog(pg).get_by_label("Type RESUME").fill("RESUME")
    dialog(pg).get_by_role("button", name="Resume").click()
    expect(pg.locator("header.topbar")).to_contain_text("simulation")
    cleanup_rules()


# --------------------------------------------------------------------- devices
def test_device_block_isolate_trust_and_remove(open_as):
    ip = "10.10.1.7"
    pg = open_as("boss", "devices")
    pg.get_by_label("Search").fill(ip)

    def act(name):
        row(pg, "Devices", ip).get_by_role("button", name=name, exact=True).click()
    act("Block")
    dialog(pg).get_by_role("button", name="Block").click()
    toast(pg, "can still communicate")      # simulated, so the console must say so
    expect(row(pg, "Devices", ip)).to_contain_text("blocked")
    act("Unblock")
    toast(pg, "is unblocked")
    act("Isolate")
    expect(dialog(pg).get_by_role("button", name="Isolate")).to_be_disabled()
    dialog(pg).get_by_label("Type").fill(ip)
    dialog(pg).get_by_role("button", name="Isolate").click()
    expect(row(pg, "Devices", ip)).to_contain_text("isolated")
    row(pg, "Devices", ip).get_by_role("button", name=ip).click()
    expect(dialog(pg)).to_contain_text("Firewall rules")
    dialog(pg).get_by_role("button", name="Close").click()
    act("Trust")
    dialog(pg).get_by_role("button", name="Trust").click()
    expect(row(pg, "Devices", ip)).to_contain_text("trusted")
    assert not [r for r in call("/rules", token=admin_token()) if r["src_ip"] == ip]
    act("Remove trust")
    toast(pg, "no longer trusted")
    act("Remove")
    dialog(pg).get_by_role("button", name="Remove").click()
    expect(row(pg, "Devices", ip)).to_have_count(0)


def test_long_lists_are_paged(open_as):
    pg = open_as("vic", "devices")
    expect(table(pg, "Devices").locator("tbody tr")).to_have_count(25)
    first = table(pg, "Devices").locator("tbody tr").first.inner_text()
    nav = pg.get_by_role("navigation", name="Devices pages")
    expect(nav.get_by_role("button", name="Previous")).to_be_disabled()
    nav.get_by_role("button", name="Next").click()
    expect(nav).to_contain_text("26–50")
    assert table(pg, "Devices").locator("tbody tr").first.inner_text() != first
    pg.get_by_label("Search").fill("no-such-device")
    expect(pg.get_by_text("No devices match.")).to_be_visible()


# --------------------------------------------------------------------- alerts and investigation
def test_alert_is_investigated_and_shown_in_the_timeline(open_as):
    pg = open_as("ann", "threats")
    pg.get_by_label("Search").fill(SCANNER)
    pg.get_by_role("combobox", name="Type").select_option("PORTSCAN")
    table(pg, "Alerts").locator("tbody tr").first.get_by_role("button").first.click()
    d = dialog(pg)
    expect(d).to_contain_text("port scan")
    expect(d).to_contain_text("simulated")          # what really happened
    d.get_by_label("Status").select_option("investigating")
    d.get_by_label("Note").fill("checking this source")
    d.get_by_role("button", name="Save").click()
    expect(d.get_by_role("region", name="Investigation history")).to_contain_text("checking this source")
    d.get_by_role("link", name="Show everything").click()
    expect(pg.locator("header.topbar h1")).to_have_text("Investigation")
    expect(row(pg, "Open investigations", SCANNER)).to_have_count(1)
    timeline = table(pg, f"Timeline for {SCANNER}")
    expect(timeline).to_contain_text("port scan")
    pg.get_by_label("IP address").fill("192.0.2.250")
    pg.get_by_role("button", name="Show timeline").click()
    expect(pg.get_by_text("No records mention 192.0.2.250.")).to_be_visible()


# --------------------------------------------------------------------- threat analytics
def test_full_screen_analytics_keeps_the_view(open_as):
    pg = open_as("vic", "analytics")
    pg.get_by_label("Time window").select_option("1")
    pg.get_by_role("button", name="By source").click()
    pg.get_by_role("button", name="Full screen").click()
    expect(pg.locator(".analytics-view > h2")).to_have_text("Threat analytics")
    assert pg.evaluate("document.fullscreenElement?.className") == "analytics-view"
    expect(pg.get_by_label("Time window")).to_have_value("1")
    expect(pg.get_by_role("button", name="By source")).to_have_attribute("aria-pressed", "true")
    expect(pg.get_by_text("Simulated blocked connections")).to_be_visible()
    expect(pg.get_by_role("group", name=re.compile("^Gateway topology"))).to_be_visible()
    if os.getenv("SHOTS"):
        pg.screenshot(path=f"{os.environ['SHOTS']}/analytics-full-screen.png")
    pg.get_by_role("button", name="Exit full screen").click()
    expect(pg.get_by_role("button", name="Full screen")).to_be_focused()
    for _ in range(50):     # the console's CSP forbids eval, so wait_for_function cannot be used here
        if pg.evaluate("() => document.fullscreenElement === null"):
            break
        pg.wait_for_timeout(100)
    assert pg.evaluate("() => document.fullscreenElement === null")
    expect(pg.get_by_label("Time window")).to_have_value("1")


def test_threat_analytics_heatmap_topology_and_risk_match_the_api(open_as):
    """The heatmaps, the gateway topology and the risk timelines show what the API reports."""
    api = call("/analytics?hours=1&edges=60", token=admin_token())
    assert "PORTSCAN" in api["heatmap"]["types"] and SCANNER in api["heatmap"]["sources"]
    pg = open_as("vic", "analytics")
    pg.get_by_label("Time window").select_option("1")
    heat = pg.get_by_role("img", name=re.compile("^Threats by attack type and time"))
    expect(heat).to_contain_text("Portscan")
    expect(heat).to_have_attribute("aria-label", re.compile(r"Busiest: Portscan at "))
    pg.get_by_role("button", name="By source").click()
    expect(pg.get_by_role("button", name="By source")).to_have_attribute("aria-pressed", "true")
    expect(pg.get_by_role("img", name=re.compile("^Threats by source and time"))).to_contain_text(SCANNER)
    # hovering a filled cell explains it
    pg.locator(".heat-cell.hot").first.hover()
    expect(pg.locator(".tooltip").first).to_contain_text("threat")

    topo = pg.get_by_role("group", name=re.compile("^Gateway topology"))
    blocked = sum(1 for link in api["topology"]["links"] if link["state"] == "blocked")
    expect(topo).to_have_attribute("aria-label", re.compile(
        rf"{len(api['topology']['nodes'])} devices, {len(api['topology']['links'])} connections, {blocked} blocked"))
    scanner_links = [link for link in api["topology"]["links"] if link["source"] == SCANNER]
    assert scanner_links and {link["state"] for link in scanner_links} <= {"blocked", "pending", "threat"}
    for state in {link["state"] for link in scanner_links}:
        assert pg.locator(f"g.flow.{state}").count() >= 1
    node = pg.get_by_role("button", name=re.compile(rf"^{re.escape(SCANNER)} in "))
    node.focus()
    expect(pg.locator(".tooltip:not([role=status])")).to_contain_text(f"{SCANNER}internet")
    node.press("Enter")                                  # highlights its connections, dims the others
    expect(pg.locator("g.flow[opacity='0.07']").first).to_be_attached()

    risk = next(r for r in api["risk"] if r["ip"] == SCANNER)
    expect(pg.get_by_role("img", name=f"Risk of {SCANNER}: peak {risk['peak']:g} of 100", exact=False)).to_be_visible()
    if os.getenv("SHOTS"):
        pg.get_by_role("button", name="By attack type").click()
        pg.mouse.move(0, 0)
        pg.screenshot(path=f"{os.environ['SHOTS']}/threat-analytics.png", full_page=True)


def test_live_attack_theatre_follows_an_incident_from_packet_to_recovery(open_as, product):
    """The presenter view tells the real story: detection, approval, rule, undo and recovery."""
    attacker = "198.51.100.77"
    admin = admin_token()
    call("/safety/mode?mode=supervised", {}, token=admin)
    shots = os.getenv("SHOTS")
    try:
        call("/flows", [{"src_ip": attacker, "dst_ip": "10.20.0.3", "dst_port": 3000 + i, "outcome": "refused",
                         "features": {"proto_tcp": 1, "fwd_pkts": 1, "bwd_pkts": 1, "syn_cnt": 1, "rst_cnt": 1}}
                        for i in range(25)], key=product["key"])
        pg = open_as("ann", "overview")
        pg.get_by_role("link", name="Presenter view").click()
        expect(pg.locator(".theatre .banner")).to_contain_text("DEMO MODE")
        expect(pg.locator(".theatre .banner")).to_contain_text("simulation, nothing is blocked")
        expect(pg.locator(".theatre .banner")).to_contain_text("Automation: supervised")
        expect(pg.get_by_test_id("attacker")).to_have_text(attacker)
        rail = pg.get_by_role("list", name="Incident stages")
        expect(rail.locator("li[aria-current=step]")).to_contain_text("Awaiting approval")
        expect(rail.get_by_label(re.compile("^Detected: done, Rule: "))).to_be_visible()
        expect(pg.get_by_label("Why it was blocked")).to_contain_text("Why:")
        expect(pg.locator(".theatre")).to_contain_text("no kernel counter (simulation)")   # honest: no kernel here
        expect(pg.locator(".ai-badge")).to_have_count(0)                                  # a rule detected it
        if shots:
            pg.screenshot(path=f"{shots}/theatre-1-awaiting-approval.png")
        pending = next(a for a in call("/approvals", token=admin) if a["event"]["src_ip"] == attacker)
        ann = call("/auth/token", {"username": "ann", "password": PW})["access_token"]
        call(f"/approvals/{pending['id']}/approve", {}, token=ann)
        expect(rail.get_by_label("Approved: done", exact=True)).to_be_visible(timeout=10000)
        expect(rail).to_contain_text("Approved by ann")
        expect(rail.get_by_label(re.compile(r"^Kernel rule enforced: simulated, r-[0-9a-f]{8} · recorded, not in a kernel"))).to_be_visible()
        expect(rail).to_contain_text("Rule simulated (no kernel)")       # never claims a kernel rule that is not there
        expect(pg.locator(".theatre g.flow.blocked").first).to_be_attached(timeout=10000)     # the edge turns red
        if shots:
            pg.wait_for_timeout(700)
            pg.screenshot(path=f"{shots}/theatre-2-blocked.png")
        call(f"/soar/rollback/{pending['id']}", {}, token=ann)
        expect(rail.get_by_label(re.compile("^Undone: done"))).to_be_visible(timeout=10000)
        # the rule is gone, but the story still shows it was in force, and when it was removed
        expect(rail.get_by_label(re.compile(r"^Kernel rule enforced: simulated, r-[0-9a-f]{8} · recorded, not in a kernel · removed"))).to_be_visible(timeout=10000)
        call("/flows", [{"src_ip": attacker, "dst_ip": "10.20.0.2", "dst_port": 443, "outcome": "established",
                         "features": {"proto_tcp": 1, "fwd_pkts": 9, "bwd_pkts": 9, "fwd_bytes": 2000, "bwd_bytes": 9000,
                                      "duration_ms": 400, "fwd_data_bytes": 1500, "bwd_data_bytes": 8500}}], key=product["key"])
        expect(rail.get_by_label(re.compile("^Recovered: done"))).to_be_visible(timeout=10000)
        if shots:
            pg.wait_for_timeout(700)
            pg.screenshot(path=f"{shots}/theatre-3-recovered.png")
        pg.get_by_role("link", name="Exit").click()
        expect(pg.locator("header.topbar h1")).to_have_text("Security overview")
    finally:
        call("/safety/mode?mode=assisted", {}, token=admin)
        cleanup_rules()


def test_the_theatre_says_when_nothing_is_happening_and_when_the_link_is_slow(open_as):
    pg = open_as("vic", "overview")
    pg.route("**/api/v1/theatre", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(
        {"generated": time.time() - 60, "mode": {"safety": "assisted", "environment": "dev", "enforcing": False, "suspended": False,
                                                 "backend": "dryrun", "fw_mode": "forward", "ai_acts_alone": False, "ai_scope": []},
         "kernel": {"available": False, "error": None, "packets_total": 0}, "incidents": []})))
    pg.goto(f"{BASE}/#/theatre")
    expect(pg.get_by_role("heading", name="No attack in the last 30 minutes")).to_be_visible()
    expect(pg.locator(".theatre .live")).to_have_text("Reconnecting…")      # the data is a minute old


# --------------------------------------------------------------------- zero trust
def test_identity_posture_decision_session_and_grant(open_as):
    policy = call("/policy", token=admin_token())
    order = ["low", "medium", "high", "critical"]
    role, res, cfg = next((r, n, c) for n, c in policy["resources"].items() for r in c["roles"]
                          if not c.get("jit_only") and not c.get("require_mfa") and
                          order.index(policy["roles"][r]["max_sensitivity"]) >= order.index(c["sensitivity"]))
    pg = open_as("boss", "access")
    card = lambda title: pg.locator("section.card").filter(has=pg.get_by_role("heading", name=title, exact=True))  # noqa: E731

    def evaluate():
        c = card("Evaluate an access request")
        c.get_by_label("User").fill("maya")
        c.get_by_label("Device").fill("lap-9")
        c.get_by_label("Resource").select_option(res)
        c.get_by_label("Action").select_option(cfg["actions"][0])
        c.get_by_role("button", name="Evaluate").click()
        return c.get_by_role("status")
    expect(evaluate()).to_contain_text("identity is unknown")
    card("Identities").get_by_label("User").fill("maya")
    card("Identities").get_by_label("Role").select_option(role)
    card("Identities").get_by_role("button", name="Save identity").click()
    expect(row(pg, "Identities", "maya")).to_have_count(1)
    card("Device posture").get_by_label("Device").fill("lap-9")
    card("Device posture").get_by_role("button", name="Save posture").click()
    expect(row(pg, "Device posture", "lap-9")).to_contain_text("compliant")
    expect(evaluate()).to_contain_text("allow")
    row(pg, "Access sessions", "maya").first.get_by_role("button", name="End").click()
    dialog(pg).get_by_role("button", name="End session").click()
    expect(row(pg, "Access sessions", "maya")).to_have_count(0)
    jit = card("Temporary access grants")
    jit.get_by_label("User").fill("maya")
    jit.get_by_label("Resource").select_option(res)
    jit.get_by_label("Action").select_option(cfg["actions"][0])
    jit.get_by_label("Justification").fill("browser test")
    jit.get_by_role("button", name="Request access").click()
    g = row(pg, "Grants", "browser test")
    expect(g).to_contain_text("boss")               # who asked is recorded and shown
    g.get_by_role("button", name="Revoke").click()
    dialog(pg).get_by_role("button", name="Revoke").click()
    expect(g).to_contain_text("revoked")
    row(pg, "Identities", "maya").get_by_role("button", name="Disable").click()
    expect(row(pg, "Identities", "maya")).to_contain_text("disabled")
    expect(evaluate()).to_contain_text("unknown or disabled")


# --------------------------------------------------------------------- response
def test_automation_mode_needs_confirmation(open_as):
    pg = open_as("boss", "response")
    expect(pg.get_by_text("AI verdicts are recommendations")).to_be_visible()
    pg.get_by_role("button", name="Autonomous").click()
    expect(dialog(pg).get_by_role("button", name="Switch")).to_be_disabled()
    dialog(pg).get_by_role("button", name="Cancel").click()
    assert call("/summary", token=admin_token())["safety_mode"] == "assisted"
    pg.get_by_role("button", name="Shadow").click()
    dialog(pg).get_by_role("button", name="Switch").click()
    expect(pg.get_by_role("button", name="Shadow (current)")).to_be_visible()
    pg.get_by_role("button", name="Assisted").click()
    dialog(pg).get_by_role("button", name="Switch").click()
    expect(pg.get_by_role("button", name="Assisted (current)")).to_be_visible()


def test_approvals_are_approved_or_rejected_once(open_as, product):
    seed = f"""
import time
from ngfw.state.store import SQLiteStore
from ngfw.soar.safety import PendingAction
st = SQLiteStore({product['db']!r})
for i, ip in (('appr-00000001', '203.0.113.91'), ('appr-00000002', '203.0.113.92')):
    st.hset('approvals', i, PendingAction(i, 'PB-02', 'block_source', {{'ttl': 600}}, {{'label': 'PORTSCAN', 'src_ip': ip,
        'dst_ip': '10.20.0.1', 'confidence': .9, 'flow_id': i, 'user': '-'}}, time.time()).to_dict(), ttl=3600)"""
    subprocess.run([sys.executable, "-c", seed], env=product["env"], check=True, capture_output=True)
    pg = open_as("ann", "response")
    row(pg, "Pending approvals", "203.0.113.91").get_by_role("button", name="Approve").click()
    dialog(pg).get_by_role("button", name="Cancel").click()
    expect(row(pg, "Pending approvals", "203.0.113.91")).to_have_count(1)
    row(pg, "Pending approvals", "203.0.113.91").get_by_role("button", name="Approve").click()
    dialog(pg).get_by_role("button", name="Approve").click()
    toast(pg, "simulated")
    row(pg, "Pending approvals", "203.0.113.92").get_by_role("button", name="Reject").click()
    toast(pg, "Nothing was changed")
    for ip in ("203.0.113.91", "203.0.113.92"):     # AI suggestions from the sample traffic can remain
        expect(row(pg, "Pending approvals", ip)).to_have_count(0)
    rules = [r["src_ip"] for r in call("/rules", token=admin_token())]
    assert "203.0.113.91" in rules and "203.0.113.92" not in rules
    cleanup_rules()


# --------------------------------------------------------------------- manage
def test_audit_verification_filter_and_export(open_as):
    pg = open_as("boss", "audit")
    pg.get_by_role("button", name="Verify now").click()
    expect(pg.locator("main [role=status]").first).to_contain_text("records are intact")
    pg.get_by_label("Record type").select_option("admin")
    expect(row(pg, "Audit records", "Admin").first).to_be_visible()
    with pg.expect_download() as d:
        pg.get_by_role("link", name="Export CSV").click()
    with open(d.value.path()) as f:
        text = f.read()
    assert len(text.splitlines()) > 1 and SECRET not in text and PW not in text


def test_backup_is_created_and_downloadable(open_as):
    pg = open_as("boss", "backups")
    expect(pg.get_by_text("Scheduled backups are off")).to_be_visible()
    pg.get_by_role("button", name="Back up now").click()
    toast(pg, "created and verified")
    link = table(pg, "Backups").get_by_role("link").first
    with pg.expect_download() as d:
        link.click()
    from ngfw import backup
    assert "state.db" in backup.verify(str(d.value.path()))["files"]


def test_users_and_api_keys(open_as):
    pg = open_as("boss", "users")
    expect(pg.get_by_label("Role of boss")).to_be_disabled()        # cannot lock yourself out
    add = pg.locator("section.card").filter(has=pg.get_by_role("heading", name="Console users"))
    add.get_by_label("Username").fill("newbie")
    add.get_by_label("Password").fill("newbie-newbie-1")
    add.get_by_role("button", name="Add user").click()
    toast(pg, "too easy to guess")
    add.get_by_label("Password").fill("Solid-Phrase-7731")
    add.get_by_role("button", name="Add user").click()
    expect(row(pg, "Users", "newbie")).to_contain_text("active")
    pg.get_by_label("Role of newbie").select_option("analyst")
    dialog(pg).get_by_role("button", name="Cancel").click()
    expect(pg.get_by_label("Role of newbie")).to_have_value("viewer")
    row(pg, "Users", "newbie").get_by_role("button", name="Disable").click()
    expect(row(pg, "Users", "newbie")).to_contain_text("disabled")
    row(pg, "Users", "newbie").get_by_role("button", name="Delete").click()
    dialog(pg).get_by_role("button", name="Delete").click()
    expect(row(pg, "Users", "newbie")).to_have_count(0)
    keys = pg.locator("section.card").filter(has=pg.get_by_role("heading", name="API keys"))
    keys.get_by_label("Name").fill("browser-key")
    keys.get_by_role("button", name="Create key").click()
    key = dialog(pg).locator("pre").inner_text()
    assert key.startswith("csk_")
    dialog(pg).get_by_role("button", name="Close").click()
    assert key not in pg.content()                  # shown once
    row(pg, "API keys", "browser-key").get_by_role("button", name="Revoke").click()
    dialog(pg).get_by_role("button", name="Revoke").click()
    expect(row(pg, "API keys", "browser-key")).to_have_count(0)


def test_configuration_never_shows_secrets(open_as):
    pg = open_as("boss", "config")
    expect(pg.get_by_text("Set (hidden)").first).to_be_visible()
    html = pg.content()
    assert SECRET not in html and SECRET[::-1] not in html


def test_health_shows_sensors_and_model_page_is_honest(open_as):
    pg = open_as("vic", "health")
    expect(row(pg, "Sensors", "gw-inline")).to_contain_text("4")
    visit(pg, "model")
    main = pg.locator("main")
    expect(main.get_by_text("This is not a measurement of your network").first).to_be_visible()
    expect(main).to_contain_text("attacker shares an address with a normal user")
    expect(main).to_contain_text("other networks may have many more false alarms")
    expect(main).to_contain_text("No, it only recommends")
    expect(main).to_contain_text("It cannot recognise any other kind of attack")


# --------------------------------------------------------------------- failure states
def test_loading_outage_stale_data_and_recovery(open_as):
    pg = open_as("vic", "network")
    pg.route("**/api/v1/hosts", lambda r: (time.sleep(1.5), r.continue_()))
    visit(pg, "devices")
    expect(pg.get_by_text("Loading…").first).to_be_visible()
    expect(table(pg, "Devices")).to_be_visible()
    pg.unroute("**/api/v1/hosts")
    pg.route("**/api/v1/**", lambda r: r.abort())
    expect(pg.get_by_text("Showing the last data received").first).to_be_visible(timeout=20000)
    expect(pg.get_by_text("may be out of date").first).to_be_visible(timeout=20000)
    expect(table(pg, "Devices")).to_be_visible()                     # old data stays, clearly marked
    expect(pg.locator("header.topbar")).to_contain_text("Status unavailable")
    pg.unroute("**/api/v1/**")
    pg.get_by_role("button", name="Try again").first.click()
    expect(pg.get_by_text("Showing the last data received")).to_have_count(0)
    expect(pg.get_by_text("may be out of date")).to_have_count(0, timeout=20000)


def test_a_failed_change_is_reported_and_keeps_what_was_typed(open_as):
    pg = open_as("boss", "firewall")
    pg.get_by_label("Source", exact=False).first.fill("203.0.113.99")
    pg.route("**/api/v1/rules", lambda r: r.abort() if r.request.method == "POST" else r.continue_())
    pg.get_by_role("button", name="Add rule").click()
    dialog(pg).get_by_role("button", name="Apply").click()
    toast(pg, "Cannot reach the CogniSecure server")
    expect(pg.get_by_label("Source", exact=False).first).to_have_value("203.0.113.99")
    assert not [r for r in call("/rules", token=admin_token()) if r["src_ip"] == "203.0.113.99"]


def test_untrusted_text_is_shown_as_text(open_as, product):
    bad = "<img src=x onerror=\"window.hacked=1;alert(1)\"><script>window.hacked=1</script>"
    t = admin_token()
    call("/rules", {"action": "MONITOR", "src_ip": "203.0.113.13", "reason": bad}, token=t)
    call("/flows", [{"src_ip": "203.0.113.14", "dst_ip": "10.20.0.1", "dst_port": 3000 + i, "user": bad, "flow_id": bad[:200] + str(i),
                     "outcome": "refused", "features": {"proto_tcp": 1, "fwd_pkts": 1}} for i in range(20)], key=product["key"])
    pg = open_as("boss", "firewall")
    expect(row(pg, "Firewall rules", "203.0.113.13")).to_contain_text("<img src=x")
    for page in ("overview", "threats", "audit", "access", "devices"):
        visit(pg, page)
        expect(pg.locator("main [aria-busy=true]")).to_have_count(0)
    visit(pg, "threats")
    pg.get_by_label("Search").fill("203.0.113.14")
    table(pg, "Alerts").locator("tbody tr").first.get_by_role("button").first.click()
    expect(dialog(pg)).to_contain_text("<img src=x")
    assert pg.evaluate("window.hacked") is None
    assert pg.locator("main img, dialog img").count() == 0
    cleanup_rules()


# --------------------------------------------------------------------- layout and accessibility
@pytest.mark.parametrize("width,height", [(375, 812), (768, 1024), (1440, 900)], ids=["phone", "tablet", "desktop"])
def test_layout_fits_the_screen(open_as, width, height):
    pg = open_as("boss", viewport={"width": width, "height": height})
    menu = pg.get_by_role("button", name="Menu")
    if width < 800:
        expect(pg.get_by_role("navigation", name="Main")).to_be_hidden()
        menu.click()
        pg.get_by_role("link", name="Devices").click()
        expect(pg.locator("header.topbar h1")).to_have_text("Devices")
        expect(pg.get_by_role("navigation", name="Main")).to_be_hidden()
    else:
        expect(menu).to_be_hidden()
    for page in PAGES:
        visit(pg, page)
        expect(pg.locator("main [aria-busy=true]")).to_have_count(0)
        extra = pg.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        assert extra <= 1, (page, extra)
        if os.getenv("SHOTS"):
            pg.screenshot(path=f"{os.environ['SHOTS']}/{page}-{width}.png", full_page=True)


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_accessibility_rules(open_as, theme):
    """axe-core finds many problems automatically, but it does not replace testing by people."""
    from axe_playwright_python.sync_playwright import Axe
    pg = open_as("boss", color_scheme=theme)
    assert pg.evaluate("document.documentElement.dataset.theme") == theme
    found = {}
    for page in PAGES:
        visit(pg, page)
        expect(pg.locator("main [aria-busy=true]")).to_have_count(0)
        for v in Axe().run(pg).response["violations"]:
            if v["impact"] in ("serious", "critical"):
                found.setdefault(f"{v['id']} ({v['impact']})", []).append((page, v["nodes"][0]["html"][:160]))
    assert found == {}


def test_theme_choice_is_remembered_and_keyboard_works(open_as):
    pg = open_as("vic")
    pg.get_by_role("button", name="Light theme").click()
    pg.reload()
    expect(pg.get_by_role("button", name="Dark theme")).to_be_visible()
    assert pg.evaluate("document.documentElement.dataset.theme") == "light"
    pg.keyboard.press("Tab")
    expect(pg.get_by_role("link", name="Skip to content")).to_be_focused()
    pg.keyboard.press("Enter")
    expect(pg.locator("#main")).to_be_focused()


# --------------------------------------------------------------------- two-step sign-in
def app_code(pg):
    """What an authenticator app would show for the key on the page."""
    secret = base64.b32decode(pg.locator("code.secret").inner_text().replace(" ", ""))
    return totp(secret, int(time.time() // 30))


def set_up(pg, password=PW):
    pg.get_by_label("Your password").fill(password)
    pg.get_by_role("button", name="Continue").click()
    pg.get_by_label("Code from the app").fill(app_code(pg))
    pg.get_by_role("button", name="Turn on two-step sign-in").click()
    codes = pg.get_by_role("list", name="Recovery codes").locator("code")
    expect(codes).to_have_count(10)
    texts = codes.all_inner_texts()
    pg.get_by_role("button", name="I have saved them").click()
    return texts


def test_two_step_sign_in_from_setup_to_admin_reset(open_as, product):
    pg = open_as("moe", "users")
    pg.get_by_role("button", name="Set up", exact=True).click()
    codes = set_up(dialog(pg))
    expect(pg.get_by_text("10 recovery codes left.")).to_be_visible()
    stored = pg.evaluate("JSON.stringify([{...localStorage}, {...sessionStorage}])")
    assert not any(c in stored for c in codes)
    pg.get_by_role("button", name="Sign out").click()

    sign_in(pg, "moe", "Wrong-Password-000")        # a wrong password must not reveal that a code is needed
    expect(pg.get_by_role("alert")).to_contain_text("invalid credentials")
    expect(pg.get_by_label("Code")).to_have_count(0)
    sign_in(pg, "moe")
    pg.get_by_label("Code").fill("000000")
    pg.get_by_role("button", name="Sign in").click()
    expect(pg.get_by_role("alert")).to_contain_text("invalid credentials")
    pg.get_by_label("Code").fill(codes[0])
    pg.get_by_role("button", name="Sign in").click()
    expect(pg.locator("header.topbar h1")).to_have_text("Users and roles")
    expect(pg.get_by_text("9 recovery codes left.")).to_be_visible()

    admin = open_as("boss", "users")
    expect(row(admin, "Users", "moe")).to_contain_text("on")
    row(admin, "Users", "moe").get_by_role("button", name="Reset two-step").click()
    dialog(admin).get_by_role("button", name="Reset").click()
    toast(admin, "Two-step sign-in was reset.")
    pg.reload()                                     # the reset ended this session
    expect(pg.get_by_role("button", name="Sign in")).to_be_visible()
    sign_in(pg, "moe")
    expect(pg.get_by_text("Two-step sign-in", exact=True).first).to_be_visible()


def test_an_administrator_who_must_use_it_can_do_nothing_else_first(open_as, product, tmp_path):
    env = {**product["env"], "NGFW_REQUIRE_MFA": "admin", "NGFW_STATE_PATH": str(tmp_path / "s.db"),
           "NGFW_AUDIT": str(tmp_path / "a.jsonl"), "NGFW_BACKUP_DIR": str(tmp_path / "b")}
    seed = ("import os\nfrom ngfw.security.auth import Identity\nfrom ngfw.state.store import SQLiteStore\n"
            f"Identity(SQLiteStore(os.environ['NGFW_STATE_PATH'])).create_user('chief', {PW!r}, 'admin')")
    subprocess.run([sys.executable, "-c", seed], env=env, check=True)
    base = "http://127.0.0.1:8078"
    with open(tmp_path / "server.log", "w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "ngfw.api.server:app", "--port", "8078",
                                 "--log-level", "warning", "--timeout-graceful-shutdown", "15"],
                                env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(240):
            try:
                with urllib.request.urlopen(base + "/readyz", timeout=2):
                    break
            except OSError:
                assert proc.poll() is None
                time.sleep(0.5)
        pg = open_as(None)
        pg.goto(base + "/#/firewall")
        sign_in(pg, "chief")
        expect(pg.get_by_role("heading", name="Set up two-step sign-in")).to_be_visible()
        expect(pg.locator("nav")).to_have_count(0)
        status = "fetch('/api/v1/rules', {headers: {'X-CogniSecure': '1'}}).then((r) => r.status)"
        assert pg.evaluate(status) == 403           # the server refuses, not only the page
        pg.reload()
        expect(pg.get_by_role("heading", name="Set up two-step sign-in")).to_be_visible()
        set_up(pg)
        expect(pg.locator("header.topbar h1")).to_have_text("Firewall")
        assert pg.evaluate(status) == 200
        visit_users = f"{base}/#/users"
        pg.goto(visit_users)
        expect(pg.get_by_text("Your role must use it.")).to_be_visible()
        expect(pg.get_by_role("button", name="Turn off")).to_have_count(0)
    finally:
        proc.terminate()
        proc.wait(45)


# --------------------------------------------------------------------- response stages
def test_every_response_stage_is_explained_and_matches_the_api(open_as, product):
    pg = open_as("boss", "firewall")
    stages = table(pg, "Response stages")
    for name in ("Detected", "Recommended", "Approved", "Enforced", "Failed", "Expired", "Recovered"):
        expect(stages.locator(".badge").filter(has_text=re.compile(rf"{name}$"))).to_be_visible()
    visit(pg, "threats")
    expect(table(pg, "Alerts").locator("thead")).to_contain_text("Stage when detected")
    alert = next(a for a in call("/alerts?limit=200", token=admin_token()) if a["src_ip"] == SCANNER)
    want = {"simulated": "Simulated", "enforced": "Enforced", "failed": "Failed",
            "awaiting_approval": "Recommended"}.get(alert.get("enforcement"), "Detected")
    pg.get_by_label("Search").fill(SCANNER)          # other tests add alerts, which can push it to page 2
    expect(row(pg, "Alerts", SCANNER).first).to_contain_text(want)
    assert want != "Enforced"           # this server only simulates
