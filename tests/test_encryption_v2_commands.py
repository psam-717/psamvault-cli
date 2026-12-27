"""The commands end to end on both versions, against the server in memory."""

import json

import pytest
from typer.testing import CliRunner
from unittest.mock import patch

import crypto_v2
import session
from main import app
from tests.conftest import TEST_VEK

runner = CliRunner()
PASSWORD = "Password1"
PASSPHRASE = "backup-passphrase-1"
SITE_PASSWORD = "hunter2-is-secret"


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("caller.tty_present", lambda: True)
    with patch("main.start_update_check"), \
         patch("main.check_and_show_upgrade_notice"), \
         patch("main.print_update_notice"), \
         patch("command.auth_commands.is_configured", return_value=True):
        yield


def run(*args, input=None, code=0):
    result = runner.invoke(app, list(args), input=input)
    assert result.exit_code == code, (result.output, result.exception)
    return result.output


def log_in(password=PASSWORD):
    return run("login", input=f"psam\n{password}\n")


@pytest.mark.parametrize("kind", ["site", "key", "note"])
def test_entries_survive_the_upgrade_and_new_ones_are_bound(server, kind):
    user = server.add_user("psam", PASSWORD, version=1)
    add, get, update, table = {
        "site": (
            ("add", "github.com", "--user", "alice", "--pass", "first-value"),
            ("get", "github.com"), ("update", "github.com", "--pass", "second-value"), "vault",
        ),
        "key": (
            ("ak-add", "github.com", "--service", "s", "--key", "first-value"),
            ("ak-get", "github.com"), ("ak-update", "github.com", "--key", "second-value"), "apikeys",
        ),
        "note": (
            ("note-add", "github.com", "--content", "first-value"),
            ("note-get", "github.com"), ("note-update", "github.com", "--content", "second-value"),
            "notes",
        ),
    }[kind]
    with patch("vault_access._upgrade", lambda _u, _p, _m, old: old):
        log_in()
    run(*add)
    row = user[table]["github.com"]
    assert row["format_version"] == 1

    log_in_output = run("login", input=f"y\npsam\n{PASSWORD}\n")
    assert "now uses the new encryption" in log_in_output
    assert "first-value" in run(*get)

    entry_id = row["id"]
    run(*update)
    assert (row["format_version"], row["id"]) == (2, entry_id)
    assert "second-value" in run(*get)
    assert "first-value" not in server.everything_sent()
    assert "second-value" not in server.everything_sent()


def test_the_login_says_what_the_upgrade_did(server):
    user = server.add_user("psam", PASSWORD, version=1)
    server.add_old_slot(user, PASSPHRASE)
    output = log_in()
    assert "Your other machines were signed out" in output
    assert "psamvault-mcp 0.8" in output
    assert "generate-codes" in output
    assert "backup rotate" in output
    assert "now uses the new encryption" not in run("login", input=f"y\npsam\n{PASSWORD}\n")


def test_a_swapped_entry_is_refused_by_name(server):
    user = server.add_user("psam", PASSWORD, version=2)
    log_in()
    run("add", "github.com", "--user", "alice", "--pass", "for-github")
    run("add", "bank.example", "--user", "alice", "--pass", "for-the-bank")
    user["vault"]["github.com"] = {**user["vault"]["bank.example"], "site_name": "github.com"}

    output = run("get", "github.com", code=1)
    assert "for-the-bank" not in output
    assert "could not decrypt" in run("site-list")

    del user["vault"]["github.com"]["id"]
    user["vault"]["bank.example"]["iv"] = "not hex"
    assert run("site-list").count("could not decrypt") == 2


def test_backups_and_codes_need_the_password_and_send_no_secret(server, tmp_path):
    user = server.add_user("psam", PASSWORD, version=2)
    log_in()
    kit = tmp_path / "kit.json"

    refused = run("backup", "create", "--out", str(kit), input="NotIt12345\n", code=1)
    assert "not correct" in refused and not user["slots"]

    run("backup", "create", "--out", str(kit), input=f"{PASSWORD}\n{PASSPHRASE}\n{PASSPHRASE}\n")
    written = json.loads(kit.read_text())
    assert written["format"] == 2 and written["slot_id"] == user["slots"][0]["slot_id"]
    assert "Verified" in run("backup", "verify", input=f"{PASSPHRASE}\n")
    assert "Verified" in run("backup", "verify", "--kit", str(kit), input=f"{PASSPHRASE}\n")

    output = run("generate-codes", input=f"y\n{PASSWORD}\n")
    codes = [word for word in output.split() if crypto_v2.is_v2_code(word)]
    assert len(codes) == 8

    sent = server.everything_sent()
    for secret in (PASSWORD, PASSPHRASE, TEST_VEK.hex(), *codes):
        assert secret not in sent

    run("logout", input="y\n")
    output = run("recover", input=f"psam\n{codes[0].lower()}\nNewPassword1\nNewPassword1\n")
    assert "remaining recovery codes are still valid" in output
    assert session.load_session()["vek"] == TEST_VEK.hex()


def test_rotating_replaces_a_backup_from_before_0_9(server, tmp_path):
    user = server.add_user("psam", PASSWORD, version=2)
    server.add_old_slot(user, PASSPHRASE)
    log_in()
    assert "made before 0.9" in run("backup", "status")

    fresh = "another passphrase"
    run(
        "backup", "rotate", "--out", str(tmp_path / "kit.json"),
        input=f"y\n{PASSWORD}\n{fresh}\n{fresh}\n",
    )
    assert [(slot["version"], slot["revoked"]) for slot in user["slots"]] == [(1, True), (2, False)]
    assert "made before 0.9" not in run("backup", "status")
