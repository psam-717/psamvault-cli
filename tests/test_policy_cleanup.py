"""Deleting an entry takes its rules out of policy.json (issue 138)."""
import json

import pytest
from typer.testing import CliRunner

import api_client
import audit
import policy
import session
from errors import NetworkError
from main import app

runner = CliRunner()
RULES = {
    "allow_tools": ["run_with_credential"],
    "allow_hosts": ["api.example.com"],
    "ask_each_time": True,
    "mcp_use": "audit",
}


@pytest.fixture(autouse=True)
def vault(monkeypatch):
    """Two in-memory lists that the delete calls take rows from."""
    stored = {"sites": ["github.com"], "keys": ["wintest", "atlas/.env/TOKEN"]}
    login = lambda: {"access_token": "a", "refresh_token": "r", "vek": "00" * 32}
    monkeypatch.setattr(session, "load_session", login)
    monkeypatch.setattr("command.api_key_commands.load_session", login)
    monkeypatch.setattr(api_client, "ensure_session", login)
    monkeypatch.setattr(api_client, "list_vault_entries", lambda access_token, refresh_token: {
        "entries": [{"site_name": name} for name in stored["sites"]]})
    monkeypatch.setattr(api_client, "list_api_key_entries", lambda access_token, refresh_token: {
        "entries": [{"name": name} for name in stored["keys"]], "total": len(stored["keys"])})
    monkeypatch.setattr(api_client, "delete_vault_entry",
                        lambda access_token, refresh_token, site_name: stored["sites"].remove(site_name))
    monkeypatch.setattr(api_client, "delete_api_key_entry",
                        lambda access_token, refresh_token, name: stored["keys"].remove(name))
    for name in ("start_update_check", "check_and_show_upgrade_notice", "print_update_notice"):
        monkeypatch.setattr(f"main.{name}", lambda *args, **kwargs: None)
    return stored


def write(body) -> None:
    policy.POLICY_FILE.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")


def saved() -> dict:
    return json.loads(policy.POLICY_FILE.read_text(encoding="utf-8"))


def delete(command, name):
    result = runner.invoke(app, [command, name], input="y\n")
    assert result.exit_code == 0, result.output
    assert "deleted." in result.output
    return " ".join(result.output.split())


@pytest.mark.parametrize("command, name", [("ak-delete", "wintest"), ("delete", "github.com")])
def test_every_rule_goes_and_the_rest_stays(command, name):
    write({"mcp_use": "enforce", "allow_entries": [name.upper(), "other"], "custom": 1,
           "entries": {name.title(): RULES, "other": RULES}})
    assert "were removed too" in delete(command, name)
    assert saved() == {"mcp_use": "enforce", "allow_entries": ["other"], "custom": 1, "entries": {"other": RULES}}
    rows = [row for row in audit.read(audit.AUDIT_FILE) if row["decision"] == "revoked"]
    assert [(row["command"], row["entry"]) for row in rows] == [(command, name)]


def test_a_recreated_key_has_no_old_grants(vault):
    write({"mcp_use": "enforce", "entries": {"wintest": RULES}})
    assert policy.entry_tools(policy.load(), "wintest") == ["run_with_credential"]
    delete("ak-delete", "wintest")
    vault["keys"].append("wintest")
    loaded = policy.load()
    assert policy.entry_tools(loaded, "wintest") == []
    assert policy.entry_mode(loaded, "wintest") is None
    assert "wintest" not in runner.invoke(app, ["policy", "tools"]).output


def test_an_entry_without_rules_leaves_the_file_alone(monkeypatch):
    write({"entries": {"other": RULES}})
    before = policy.POLICY_FILE.read_bytes()
    monkeypatch.setattr(api_client, "list_vault_entries", lambda **kwargs: pytest.fail("no need to look"))
    assert "policy.json" not in delete("ak-delete", "wintest")
    assert policy.POLICY_FILE.read_bytes() == before
    assert audit.read(audit.AUDIT_FILE) == []


def test_a_missing_file_is_not_created():
    assert "policy.json" not in delete("ak-delete", "wintest")
    assert not policy.POLICY_FILE.exists()


@pytest.mark.parametrize("body", ["{not json", "[]"])
def test_a_broken_file_is_kept_and_the_key_is_still_deleted(vault, body):
    write(body)
    assert "were not removed" in delete("ak-delete", "wintest")
    assert policy.POLICY_FILE.read_text(encoding="utf-8") == body
    assert "wintest" not in vault["keys"]


def test_a_failed_write_is_reported(monkeypatch):
    write({"entries": {"wintest": RULES}})

    def fail(*args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(policy, "write_document", fail)
    assert "were not removed: denied" in delete("ak-delete", "wintest")


def test_rules_stay_while_a_site_has_the_same_name(vault):
    vault["sites"].append("WinTest")
    write({"entries": {"wintest": RULES}})
    assert "another entry has the same name" in delete("ak-delete", "wintest")
    assert saved() == {"entries": {"wintest": RULES}}
    assert "were removed too" in delete("delete", "WinTest")
    assert saved() == {"entries": {}}


def test_rules_stay_when_the_other_names_cannot_be_checked(monkeypatch):
    write({"entries": {"github.com": RULES}})

    def offline(**kwargs):
        raise NetworkError("offline")

    monkeypatch.setattr(api_client, "list_vault_entries", offline)
    assert "could not check" in delete("delete", "github.com")
    assert saved() == {"entries": {"github.com": RULES}}


def test_rules_for_the_leaf_of_a_project_key_stay():
    write({"entries": {"TOKEN": RULES, "atlas/.env/TOKEN": RULES}})
    delete("ak-delete", "atlas/.env/TOKEN")
    assert saved() == {"entries": {"TOKEN": RULES}}
