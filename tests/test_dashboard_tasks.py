"""What the dashboard does besides sites and keys, against the server in memory."""

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

import api_client
import audit
import caller
import crypto_v2
import policy
import session
import vault_access
from dashboard import account, agents, create_app, permissions
from dashboard.cache import CACHE
from tests.conftest import TEST_VEK
from tests.test_encryption_v2_commands import PASSPHRASE, PASSWORD, log_in, quiet, run  # noqa: F401

ORIGIN = "http://127.0.0.1:8500"
NEW_PASSWORD = "Another-Password-9"


class Page:
    """The browser: its cookie, its origin and the token it got from /bootstrap."""

    def __init__(self):
        app = create_app()
        self.http = app.test_client()
        self.http.post("/session", json={"token": CACHE.launch_token}, headers={"Origin": ORIGIN})
        self.start = self.get("/bootstrap")

    def call(self, method, path, body=None, code=200):
        headers = {"Origin": ORIGIN, "X-CSRF-Token": CACHE.csrf_token}
        response = self.http.open(f"/api{path}", method=method, json=body, headers=headers)
        assert response.status_code == code, response.data
        return response.get_json()

    def get(self, path, code=200):
        return self.call("GET", path, code=code)

    def post(self, path, code=200, **body):
        return self.call("POST", path, body, code)

    def change(self, name, entry="", value=None, code=200):
        return self.post("/policy", code, change=name, entry=entry, value=value)


@pytest.fixture(autouse=True)
def places(monkeypatch, tmp_path):
    monkeypatch.setattr(agents, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(account, "LOOK_FILE", tmp_path / "dashboard.json")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(permissions, "GUESSES", permissions._Guesses())
    monkeypatch.setattr(account, "GUESSES", permissions.GUESSES)
    monkeypatch.setattr("rotation.sleep", lambda _seconds: None)


@pytest.fixture
def user(server):
    user = server.add_user("psam", PASSWORD, version=2)
    log_in()
    run("add", "github.com", "--user", "alice", "--pass", "site-secret")
    run("ak-add", "openai", "--service", "OpenAI", "--key", "key-secret")
    run("note-add", "wifi", "--content", "note-secret", "--category", "home")
    return user


@pytest.fixture
def page(user):
    CACHE.reset()
    yield Page()
    CACHE.reset()


def rows():
    return audit.read(audit.AUDIT_FILE)


# ── A login that another psamvault renewed ────────────────────────────────────


def test_a_login_renewed_elsewhere_does_not_show_as_expired(page, server):
    old = CACHE.auth["refresh_token"]
    renewed = vault_access.sign_in("psam", PASSWORD)
    server.users["psam"]["tokens"] = {renewed.result["access_token"]}
    server._refresh.pop(old)
    renewed.save()
    assert page.get("/bootstrap?refresh=1")["entries_recovery"] is None
    assert page.post("/entries/github.com/reveal") == {"password": "site-secret"}


def test_after_rotate_key_elsewhere_a_new_entry_uses_the_new_key(page, server):
    run("rotate-key", input=f"y\n{PASSWORD}\n{PASSPHRASE}\n{PASSPHRASE}\n")
    page.post("/entries", 201, site_name="new.example", username="a", password="Password-1")
    assert "Password-1" in run("get", "new.example")
    assert page.post("/entries/github.com/reveal") == {"password": "site-secret"}


def test_a_login_that_is_really_over_is_asked_for_again(page, server):
    server.users["psam"]["tokens"] = set()
    server._refresh.clear()
    tries = len(server.bodies("/auth/refresh"))
    body = page.post("/entries/github.com/reveal", 401)
    assert body["recovery"] == "session"
    assert len(server.bodies("/auth/refresh")) - tries <= 2


def test_opening_the_page_long_after_the_last_use_renews_the_login(user, server):
    CACHE.reset()
    server.users["psam"]["tokens"] = set()  # what an hour does to the access token
    start = Page().start
    assert (start["entries_error"], start["api_keys_error"]) == (None, None)
    assert start["username"] == "psam"
    assert len(start["entries"]) == len(start["api_keys"]) == 1
    CACHE.reset()


def test_the_first_request_also_finds_a_login_stored_a_moment_later(user, server, monkeypatch):
    CACHE.reset()
    old = session.load_session()["refresh_token"]
    renewed = vault_access.sign_in("psam", PASSWORD)
    server.users["psam"]["tokens"] = {renewed.result["access_token"]}
    server._refresh.pop(old)
    monkeypatch.setattr("dashboard.cache.time.sleep", lambda seconds: seconds and renewed.save())
    assert Page().start["entries_recovery"] is None
    CACHE.reset()


def test_requests_at_the_same_time_share_one_renewal(monkeypatch):
    left = {"once"}

    def refresh(token):
        left.remove(token)  # a second use fails, as on the server
        time.sleep(0.05)
        return "access-2", "refresh-2"

    monkeypatch.setattr(api_client, "refresh_access_token", refresh)
    monkeypatch.setattr(api_client, "update_tokens", lambda *_tokens: None)
    with ThreadPoolExecutor(4) as pool:
        got = list(pool.map(lambda _n: api_client._refresh_and_retry("once", lambda token: token), range(4)))
    assert got == ["access-2"] * 4


# ── Notes ─────────────────────────────────────────────────────────────────────


def test_notes(page, monkeypatch):
    listed = page.get("/notes")
    assert listed["notes"][0]["title"] == "wifi" and listed["notes"][0]["category"] == "home"
    assert "note-secret" not in json.dumps(listed)
    assert page.post("/notes/wifi/reveal") == {"content": "note-secret"}

    page.post("/notes", 201, title="ssh", category="", content="key text")
    page.call("PATCH", "/notes/ssh", {"content": "", "category": "work"})
    assert page.post("/notes/ssh/reveal") == {"content": "key text"}
    page.call("PATCH", "/notes/ssh", {"content": "new text"})
    assert "new text" in run("note-get", "ssh")
    assert {n["category"] for n in page.get("/notes")["notes"]} == {"home", "work"}
    page.post("/notes", 400, title="bad name", content="x")
    page.call("DELETE", "/notes/ssh")
    assert [n["title"] for n in page.get("/notes")["notes"]] == ["wifi"]

    monkeypatch.setattr(CACHE, "caller", caller.CallerVerdict(caller.VERDICT_AGENT, ["test"], False))
    page.post("/notes/wifi/reveal", 403)


# ── Permissions ───────────────────────────────────────────────────────────────


def test_more_access_needs_the_password_and_less_does_not(page):
    assert page.change("allow-tool", "github.com", "run_with_credential", 403)["needs"] == "password"
    assert policy.load().entry_tools == {}
    page.post("/confirm", 403, password="Wrong-Password-1")
    page.post("/confirm", password=PASSWORD)
    state = page.change("allow-tool", "github.com", "run_with_credential")
    assert state["undo"] is None
    item = next(i for i in state["state"]["items"] if i["name"] == "github.com")
    assert item["tools"]["run_with_credential"] == "you"
    assert item["tools"]["use_credential"] == "rule"
    assert item["tools"]["export_key_to_env_file"] == "blocked"

    CACHE.confirmed_until = 0
    removed = page.change("remove-tool", "github.com", "run_with_credential")
    assert policy.load().entry_tools == {"github.com": []}
    page.post("/policy/undo", token=removed["undo"])
    assert policy.load().entry_tools == {"github.com": ["run_with_credential"]}
    page.post("/policy/undo", 409, token=removed["undo"])
    assert [row["command"] for row in rows()][-3:] == [
        "policy allow-tool", "policy remove-tool", "policy undo"
    ]


def _tools(answer, name):
    return next(item for item in answer["state"]["items"] if item["name"] == name)["tools"]


def test_allow_all_gives_the_six_actions_and_nothing_else(page):
    page.change("ask-each-time", "openai", True)
    page.change("allow-all", "openai", code=403)
    page.post("/confirm", password=PASSWORD)
    answer = page.change("allow-all", "openai")
    assert "blocked" not in _tools(answer, "openai").values()
    # "audit" would also send it to any site, and stop asking.
    loaded = policy.load()
    assert loaded.entry_modes == {} and loaded.entry_ask == {"openai": True}
    assert "blocked" in _tools(answer, "github.com").values()


def test_block_all_is_one_change_with_one_undo(page):
    page.post("/confirm", password=PASSWORD)
    page.change("allow-tool", "openai", "run_with_credential")
    page.change("allow-tool", "openai", "use_credential")
    CACHE.confirmed_until = 0
    before = policy.read_document()
    answer = page.change("block-all", "openai")
    assert set(_tools(answer, "openai").values()) == {"blocked"}
    assert rows()[-1]["command"] == "policy block-all"
    page.post("/policy/undo", token=answer["undo"])
    assert policy.read_document() == before


@pytest.mark.parametrize(("start", "new", "asks"), [
    (None, "enforce", False), (None, "audit", True), ("enforce", "standard", True),
    ("audit", "standard", False), ("off", "audit", False), ("audit", "off", True),
])
def test_which_rule_is_looser(page, start, new, asks):
    if start:
        policy.set_mcp_use(start)
    page.change("mcp-use", value=new, code=403 if asks else 200)
    if not asks:
        assert page.get("/policy")["mode"] == new


def test_a_rule_for_one_entry_is_compared_with_the_rule_it_has_now(page):
    page.change("mode", "openai", "enforce")
    page.change("mode", "openai", "", 403)  # back to the rule for everything, which allows more
    page.change("mcp-use", value="enforce")
    page.change("mode", "openai", "")
    assert policy.load().entry_modes == {}


@pytest.mark.parametrize(("name", "value"), [
    ("allow-host", "api.example.com"), ("ask-each-time", False), ("allow-path", "/tmp/x/.env"),
    ("allow-shell", True), ("mode", "off"), ("allow-all", None),
])
def test_everything_that_gives_more_asks(page, name, value):
    page.change(name, "openai", value, 403)
    assert policy.read_document() == {}
    page.post("/confirm", password=PASSWORD)
    page.change(name, "openai", value)


def test_bad_values_and_unknown_changes_are_refused(page):
    page.post("/confirm", password=PASSWORD)
    page.change("allow-host", "openai", "localhost", 400)
    page.change("allow-tool", "openai", "get_version", 400)
    page.change("allow-tool", "", "use_credential", 400)
    page.change("mcp-use", value="yes", code=400)
    page.change("reveal", value="open", code=400)
    assert policy.read_document() == {}


def test_undo_does_not_overwrite_a_change_made_in_the_terminal(page):
    undo = page.change("mcp-use", value="enforce")["undo"]
    policy.set_ask_each_time("openai", True)
    page.post("/policy/undo", 409, token=undo)
    assert policy.load().mcp_use == "enforce"


def test_an_agent_that_started_the_dashboard_cannot_change_anything(page, monkeypatch):
    monkeypatch.setattr(CACHE, "caller", caller.CallerVerdict(caller.VERDICT_AGENT, ["test"], False))
    assert page.get("/policy")["read_only"] is True
    page.change("mcp-use", value="enforce", code=403)
    page.post("/approve", 403, entry="openai", password=PASSWORD)
    assert policy.read_document() == {}
    assert {row["decision"] for row in rows()} == {"deny"}


def test_a_rule_for_a_bare_key_name_is_shown_apart(page):
    page.post("/api-keys", 201, name="atlas/.env/DB_URL", service="pg", api_key="k")
    page.get("/bootstrap?refresh=1")
    policy.add_allow_tool("DB_URL", "run_with_credential")
    state = page.get("/policy")
    item = next(i for i in state["items"] if i.get("label") == "db_url")
    assert item["project"] == "atlas" and item["tools"]["run_with_credential"] == "shared"
    assert [other["name"] for other in state["others"]] == ["DB_URL"]


def test_wrong_passwords_are_slowed_down(page):
    for _ in range(permissions.MAX_GUESSES):
        page.post("/confirm", 403, password="Wrong-Password-1")
    assert "Wait a minute" in page.post("/confirm", 403, password=PASSWORD)["error"]
    assert "Wait a minute" in page.post("/approve", 403, entry="openai", password=PASSWORD)["error"]


def test_approve_once(page):
    page.post("/approve", 403, entry="openai", password="Wrong-Password-1")
    assert session.live_approval_for("openai") is None
    assert page.post("/approve", entry="openai", password=PASSWORD)["seconds"] == 120
    assert session.live_approval_for("openai")
    assert rows()[-1]["decision"] == "minted"


# ── Agents and activity ───────────────────────────────────────────────────────

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(name, started=60, seen=0, **more):
    """An agent's file. Times are minutes ago."""
    agents.AGENTS_DIR.mkdir(exist_ok=True)
    row = {
        "schema": 1, "pid": os.getpid(), "name": name, "title": "", "client_version": "1",
        "version": "0.9.0", "installed_version": "0.9.0", "vault": "ok", "ended_at": None,
        "started_at": stamp(NOW - timedelta(minutes=started)),
        "seen_at": stamp(NOW - timedelta(minutes=seen)), **more,
    }
    (agents.AGENTS_DIR / f"{name}-{started}.json").write_text(json.dumps(row))


def status(rows_=()):
    return {row["name"]: row for row in agents.overview(list(rows_), NOW)}


@pytest.mark.parametrize(("fields", "expected"), [
    ({}, "healthy"),
    ({"version": "0.8.0"}, "attention"),
    ({"vault": "locked"}, "attention"),
    ({"vault": "expired"}, "attention"),
    ({"seen": 5}, "silent"),
    ({"seen": 5, "pid": 2**22 + 5}, "off"),
    ({"started": 9000, "seen": 1000}, "off"),
    ({"ended_at": stamp(NOW)}, "off"),
])
def test_agent_status(fields, expected):
    connect("hermes", **fields)
    row = status()["hermes"]
    assert row["status"] == expected
    assert bool(row["fix"]) == (expected in ("attention", "silent"))


def test_a_closed_session_is_hidden_while_the_agent_runs_and_shown_once_after(tmp_path):
    connect("hermes", started=300, ended_at=stamp(NOW))
    connect("hermes", started=200, ended_at=stamp(NOW))
    assert [row["status"] for row in agents.overview([], NOW)] == ["off"]
    connect("hermes", started=10)
    assert [row["status"] for row in agents.overview([], NOW)] == ["healthy"]


def test_damaged_agent_files_are_left_out():
    connect("ok")
    for name, text in {"a": "{", "b": "[]", "c": '{"pid": "x", "name": "y"}', "d": '{"pid": 1, "name": "y"}'}.items():
        (agents.AGENTS_DIR / f"{name}.json").write_text(text)
    assert list(status()) == ["ok"]


def test_activity_names_the_agent_and_says_what_happened(page):
    started = datetime.now(timezone.utc) - timedelta(minutes=5)
    connect("Hermes", started_at=stamp(started), seen_at=stamp(datetime.now(timezone.utc)))
    audit.record_mcp_use(
        tool="browser_login", entry="github.com", decision="allow", reason="starter", mcp_use="enforce"
    )
    audit.record_mcp_use(
        tool="use_credential", entry="openai", decision="deny", reason="ask-declined",
        mcp_use="enforce", ask=True,
    )
    page.post("/entries/github.com/reveal")
    newest, declined, used = page.get("/activity")["rows"][:3]
    assert (used["who"], used["agent"], used["what"]) == ("agent", "Hermes", "Signed in with it")
    assert (declined["what"], declined["result"]) == ("Tried to use it in a web request", "You said no")
    assert newest["what"] == "Showed the password" and newest["agent"] is None
    assert page.get("/agents")["agents"][0]["last"]["entry"] == "openai"


# ── Account ───────────────────────────────────────────────────────────────────


def test_account_shows_codes_and_backups(page):
    data = page.get("/account")
    assert (data["username"], data["codes"], data["backups"]) == ("psam", 0, [])


def test_account_reads_its_three_parts_at_the_same_time(page, monkeypatch):
    originals = (api_client.me, api_client.get_remaining_codes, api_client.get_key_envelope_status)
    together = threading.Barrier(3, timeout=2)

    def joined(call):
        def run(*args, **kwargs):
            together.wait()
            return call(*args, **kwargs)
        return run

    monkeypatch.setattr(api_client, "me", joined(originals[0]))
    monkeypatch.setattr(api_client, "get_remaining_codes", joined(originals[1]))
    monkeypatch.setattr(api_client, "get_key_envelope_status", joined(originals[2]))
    data = page.get("/account")
    assert (data["username"], data["codes"], data["backups"]) == ("psam", 0, [])


def test_change_password(page, server):
    page.post("/account/password", 400, current="Wrong-Password-1", password=NEW_PASSWORD, confirm=NEW_PASSWORD)
    page.post("/account/password", 400, current=PASSWORD, password="short", confirm="short")
    page.post("/account/password", current=PASSWORD, password=NEW_PASSWORD, confirm=NEW_PASSWORD)
    (sent,) = server.bodies("/auth/change-password")
    assert PASSWORD not in json.dumps(sent) and NEW_PASSWORD not in json.dumps(sent)
    assert page.post("/entries/github.com/reveal") == {"password": "site-secret"}
    assert vault_access.sign_in("psam", NEW_PASSWORD).vek == TEST_VEK


@pytest.mark.parametrize(("failure", "words"), [
    (httpx.Response(404, json={"detail": "Not Found"}), "cannot change a password yet"),
    (httpx.ConnectError("lost"), "may or may not have changed"),
])
def test_change_password_that_fails(page, server, failure, words):
    server.fail["/auth/change-password"] = failure
    body = page.post("/account/password", 400, current=PASSWORD, password=NEW_PASSWORD, confirm=NEW_PASSWORD)
    assert words in body["error"]


def test_backup_check_replace_and_revoke(page, server, tmp_path):
    page.post("/account/backup", 400, password=PASSWORD, passphrase="short", confirm="short")
    page.post("/account/backup", 400, password="Wrong-Password-1", passphrase=PASSPHRASE, confirm=PASSPHRASE)
    assert server.users["psam"]["slots"] == []
    kit = Path(page.post("/account/backup", password=PASSWORD, passphrase=PASSPHRASE, confirm=PASSPHRASE)["kit"])
    assert kit.is_relative_to(tmp_path)
    page.post("/account/backup/check", passphrase=PASSPHRASE)
    page.post("/account/backup/check", passphrase=PASSPHRASE, kit=kit.read_text())
    page.post("/account/backup/check", 400, passphrase="not the passphrase")
    page.post("/account/backup/check", 400, passphrase=PASSPHRASE, kit="{}")

    new = "a brand new passphrase"
    page.post("/account/backup", password=PASSWORD, passphrase=new, confirm=new, replace=True)
    (slot,) = page.get("/account")["backups"]
    page.post("/account/backup/check", 400, passphrase=PASSPHRASE)
    page.post("/account/backup/revoke", 400, password="Wrong-Password-1", id=slot["id"])
    page.post("/account/backup/revoke", password=PASSWORD, id=slot["id"])
    assert page.get("/account")["backups"] == []


def test_replace_the_vault_key(page, server, monkeypatch):
    page.post("/account/rotate-key", 400, password="Wrong-Password-1", passphrase=PASSPHRASE, confirm=PASSPHRASE)
    assert server.bodies("/auth/rotate-key") == []
    done = page.post("/account/rotate-key", password=PASSWORD, passphrase=PASSPHRASE, confirm=PASSPHRASE)
    assert len(done["codes"]) == 8 and all(crypto_v2.is_v2_code(code) for code in done["codes"])
    assert done["items"] == 3 and Path(done["kit"]).exists() and done["warnings"] == []
    assert session.load_session()["vek"] != TEST_VEK.hex()
    assert page.post("/entries/github.com/reveal") == {"password": "site-secret"}

    monkeypatch.setattr(CACHE, "caller", caller.CallerVerdict(caller.VERDICT_AGENT, ["test"], False))
    page.post("/account/rotate-key", 403, password=PASSWORD, passphrase=PASSPHRASE, confirm=PASSPHRASE)


def test_the_codes_arrive_even_when_the_kit_cannot_be_written(page, monkeypatch):
    def full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(account.backup_commands, "_write_kit", full)
    done = page.post("/account/rotate-key", password=PASSWORD, passphrase=PASSPHRASE, confirm=PASSPHRASE)
    assert len(done["codes"]) == 8 and "disk full" in done["warnings"][0]


def test_export_and_import(page, server):
    page.post("/account/export", 400, password="Wrong-Password-1", passphrase=PASSPHRASE, confirm=PASSPHRASE)
    done = page.post("/account/export", password=PASSWORD, passphrase=PASSPHRASE, confirm=PASSPHRASE)
    text = Path(done["file"]).read_text()
    assert done["items"] == 3 and "site-secret" not in text
    if os.name == "posix":
        assert Path(done["file"]).stat().st_mode & 0o777 == 0o600

    page.call("DELETE", "/entries/github.com")
    page.call("DELETE", "/notes/wifi")
    page.post("/account/import", 400, file=text, passphrase="not the passphrase")
    page.post("/account/import", 400, file='{"a": 1}', passphrase=PASSPHRASE)
    assert page.post("/account/import", file=text, passphrase=PASSPHRASE) == {
        "added": 2, "existing": 1, "failed": []
    }
    assert page.post("/entries/github.com/reveal") == {"password": "site-secret"}
    assert page.post("/notes/wifi/reveal") == {"content": "note-secret"}


def test_sign_up_signs_in(server, monkeypatch):
    CACHE.reset()
    app = create_app()
    http = app.test_client()
    http.post("/session", json={"token": CACHE.launch_token}, headers={"Origin": ORIGIN})
    body = {"username": "ama", "email": "ama@example.com", "password": PASSWORD, "confirm": PASSWORD}
    bad = http.post("/api/auth/signup", json={**body, "confirm": "x"}, headers={"Origin": ORIGIN})
    assert bad.status_code == 400 and server.users == {}
    done = http.post("/api/auth/signup", json=body, headers={"Origin": ORIGIN})
    assert done.status_code == 200, done.data
    assert PASSWORD not in server.everything_sent()
    assert http.get("/api/bootstrap").get_json()["username"] == "ama"
    CACHE.reset()


def test_open_a_site_reports_what_the_browser_said(page, monkeypatch, tmp_path):
    script = tmp_path / "main.py"
    script.write_text(
        "import json, sys\nassert sys.argv[1:4] == ['open', '--json', '--']\n"
        "ok = sys.argv[4] == 'github.com'\n"
        "print(json.dumps({'success': ok, 'hint': None if ok else 'No sign-in link'}, indent=2))\n"
    )
    folder = tmp_path / "dashboard"
    folder.mkdir()
    monkeypatch.setattr(account, "__file__", str(folder / "account.py"))
    began = time.monotonic()
    assert page.post("/entries/github.com/open") == {"ok": True, "hint": ""}
    assert page.post("/entries/other.example/open", 400)["error"] == "No sign-in link"
    assert time.monotonic() - began < 20


def test_open_a_site_that_asks_for_a_code_is_not_an_error(page, monkeypatch, tmp_path):
    answer = {"success": False, "code_needed": True, "hint": "Enter the code in the browser window."}
    (tmp_path / "main.py").write_text(f"import json\nprint(json.dumps({answer!r}, indent=2))\n")
    (tmp_path / "dashboard").mkdir()
    monkeypatch.setattr(account, "__file__", str(tmp_path / "dashboard" / "account.py"))
    assert page.post("/entries/github.com/open") == {"ok": True, "hint": answer["hint"]}


@pytest.mark.parametrize("indent", [None, 2])
def test_open_a_site_without_the_browser_says_how_to_get_it(page, monkeypatch, tmp_path, indent):
    script = tmp_path / "main.py"
    answer = {"success": False, "hint": "Not installed.", "install": "python -m playwright install chromium"}
    script.write_text(f"import json\nprint(json.dumps({answer!r}, indent={indent}))\nraise SystemExit(1)\n")
    (tmp_path / "dashboard").mkdir()
    monkeypatch.setattr(account, "__file__", str(tmp_path / "dashboard" / "account.py"))
    assert page.post("/entries/github.com/open") == {
        "ok": False, "hint": "Not installed.", "install": "python -m playwright install chromium"
    }


def test_an_error_on_one_line_reaches_the_page(page, monkeypatch, tmp_path):
    (tmp_path / "main.py").write_text("print('{\"error\": \"Entry not found.\"}')\nraise SystemExit(1)\n")
    (tmp_path / "dashboard").mkdir()
    monkeypatch.setattr(account, "__file__", str(tmp_path / "dashboard" / "account.py"))
    assert page.post("/entries/github.com/open", 400)["error"] == "Entry not found."


def test_the_theme_is_kept(page):
    assert page.get("/look") == {"mode": "dark", "dark": "B", "light": "B"}
    page.call("PUT", "/look", {"mode": "light", "dark": "C", "light": "nonsense"})
    assert page.get("/look") == {"mode": "light", "dark": "C", "light": "B"}


def test_no_other_page_can_frame_this_one(page):
    response = page.http.get("/")
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


@pytest.mark.parametrize("path", ["/policy", "/confirm", "/approve", "/notes", "/account/password",
                                  "/account/export", "/account/import", "/account/rotate-key",
                                  "/account/backup", "/account/backup/revoke", "/policy/undo"])
def test_every_change_needs_the_page_token(page, path):
    response = page.http.post(f"/api{path}", json={}, headers={"Origin": ORIGIN})
    assert response.status_code == 403 and "CSRF" in response.get_json()["error"]
