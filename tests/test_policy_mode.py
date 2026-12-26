"""psamvault policy mode — a mode for 1 to 3 entries.

The vault's own mode stays as it is. psamvault-mcp has the same ``entry_mode``.
"""
import json

import pytest
from typer.testing import CliRunner

import audit
import caller
import policy
import session
from main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def human(monkeypatch):
    monkeypatch.setattr(session, "is_logged_in", lambda: False)
    monkeypatch.setattr(caller, "tty_present", lambda: True)
    monkeypatch.setattr("typer.confirm", lambda *args, **kwargs: True)


def run(*args):
    return runner.invoke(app, ["policy", "mode", *args])


def write(body: dict) -> None:
    policy.POLICY_FILE.write_text(json.dumps(body), encoding="utf-8")


def saved() -> dict:
    return json.loads(policy.POLICY_FILE.read_text(encoding="utf-8"))


def modes(**entries) -> policy.Policy:
    write({"mcp_use": "audit", "entries": {name: {"mcp_use": mode} for name, mode in entries.items()}})
    return policy.load()


def test_three_entries_are_set_and_the_rest_is_kept():
    write({"mcp_use": "audit", "entries": {"pypi": {"allow_tools": ["use_credential"], "allow_commands": ["x"]}}})
    result = run("enforce", "PyPI", "github.com", "npm")
    assert result.exit_code == 0, result.output
    assert "0.7.0 or later" in result.output
    assert "No tool is listed for github.com, npm." in result.output
    assert saved() == {
        "mcp_use": "audit",
        "entries": {
            "pypi": {"allow_tools": ["use_credential"], "allow_commands": ["x"], "mcp_use": "enforce"},
            "github.com": {"mcp_use": "enforce"},
            "npm": {"mcp_use": "enforce"},
        },
    }
    rows = audit.read(audit.AUDIT_FILE)
    assert [(row["command"], row["entry"], row["decision"], row["mcp_use"]) for row in rows] == [
        ("policy mode enforce", name, "set", "enforce") for name in ("pypi", "github.com", "npm")
    ]
    listed = runner.invoke(app, ["policy", "tools", "npm"]).output
    assert "mcp_use: enforce (this entry only" in listed
    assert "npm: enforce" in runner.invoke(app, ["policy", "mcp-use"]).output


@pytest.mark.parametrize("names", [[], [" "], ["a", "b", "c", "d"]])
def test_no_entry_or_more_than_three_changes_nothing(names):
    result = run("enforce", *names)
    assert result.exit_code == 1, result.output
    assert "at least one entry" in result.output or "1 to 3" in " ".join(result.output.split())
    assert not policy.POLICY_FILE.exists()


def test_without_an_entry_it_points_to_the_command_for_the_whole_vault():
    assert "psamvault policy mcp-use enforce" in " ".join(run("enforce").output.split())
    assert "mcp-use" not in run("inherit").output


def test_one_name_written_twice_counts_once():
    assert run("audit", "a", "A", "b", "c").exit_code == 0
    assert set(saved()["entries"]) == {"a", "b", "c"}


def test_inherit_removes_the_mode_from_any_number_of_entries():
    modes(a="enforce", b="off", c="audit", d="enforce")
    result = run("inherit", "a", "b", "c", "d", "unknown")
    assert result.exit_code == 0, result.output
    assert saved() == {"mcp_use": "audit", "entries": {"a": {}, "b": {}, "c": {}, "d": {}}}
    assert "already follows" in run("inherit", "a").output


def test_an_unchanged_mode_is_not_written_again():
    modes(a="enforce")
    assert "already enforce" in run("enforce", "a").output
    assert audit.read(audit.AUDIT_FILE) == []


def test_an_unknown_mode_an_agent_and_a_no_change_nothing(monkeypatch):
    modes(a="enforce")
    before = policy.POLICY_FILE.read_bytes()
    assert run("sometimes", "a").exit_code == 1
    monkeypatch.setattr("typer.confirm", lambda *args, **kwargs: False)
    assert run("off", "a").exit_code == 1
    monkeypatch.setattr("typer.confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(caller, "tty_present", lambda: False)
    assert "real terminal" in run("off", "a").output
    monkeypatch.setenv("PSAMVAULT_AGENT", "1")
    assert "blocked" in run("off", "a").output
    assert policy.POLICY_FILE.read_bytes() == before


@pytest.mark.parametrize("entry, mode", [
    ("ledger", "enforce"),
    ("LEDGER ", "enforce"),
    ("other", None),
    ("app/.env/ledger", "enforce"),       # a policy key that is only the leaf
    ("app/.env/token", "enforce"),
    ("token", "enforce"),                  # leaving the project out does not get around it
    ("web/.env/token", None),
    ("web/.env/open", "off"),
    ("open", None),                        # and it does not loosen anything
])
def test_which_entry_a_mode_covers(entry, mode):
    loaded = modes(**{"ledger": "enforce", "app/.env/token": "enforce", "web/.env/open": "off"})
    assert policy.entry_mode(loaded, entry) == mode


def test_the_entrys_own_name_wins_over_its_leaf():
    loaded = modes(**{"token": "enforce", "app/.env/token": "audit"})
    assert policy.entry_mode(loaded, "app/.env/token") == "audit"
    assert policy.entry_mode(loaded, "web/.env/token") == "enforce"


def test_the_plan_uses_the_entrys_mode():
    loaded = modes(ledger="enforce")
    plan = policy.mcp_plan(loaded, "ledger", "use_credential")
    assert (plan.decision, plan.mcp_use, plan.notice) == ("deny", "enforce", None)
    assert policy.mcp_plan(loaded, "other", "use_credential").decision == "allow"


def test_a_typo_in_the_file_is_enforce_with_a_warning():
    loaded = modes(ledger="enfroce")
    assert policy.entry_mode(loaded, "ledger") == "enforce"
    assert any("enfroce" in warning for warning in loaded.warnings)
