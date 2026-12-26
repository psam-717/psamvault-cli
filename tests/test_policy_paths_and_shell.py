"""psamvault policy allow-path / remove-path / paths / allow-shell.

Both settings loosen what psamvault-mcp 0.7.0 refuses, so changing them is a
human at a terminal, like every other grant. The key names and shapes are the
ones the MCP reads.
"""
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

import audit
import caller
import config
import policy
from main import app

runner = CliRunner()


@pytest.fixture
def human(monkeypatch):
    monkeypatch.setattr(caller, "tty_present", lambda: True)
    monkeypatch.setattr("typer.confirm", lambda *args, **kwargs: True)


def run(*args):
    return runner.invoke(app, ["policy", *args])


def saved() -> dict:
    return json.loads(policy.POLICY_FILE.read_text(encoding="utf-8"))


def last_row() -> dict:
    return audit.read(audit.AUDIT_FILE)[-1]


def test_a_human_allows_and_removes_one_file(human, tmp_path):
    policy.write_document({"reveal": "strict", "entries": {"k": {"allow_hosts": ["a.example"]}}})
    target = tmp_path / "app" / ".env"
    result = run("allow-path", str(target))
    assert result.exit_code == 0, result.output
    assert saved()["export_paths"] == [str(target)]
    assert saved()["reveal"] == "strict" and saved()["entries"]["k"]["allow_hosts"] == ["a.example"]
    assert (last_row()["command"], last_row()["decision"], last_row()["entry"]) == (
        "policy allow-path", "granted", str(target),
    )
    assert str(target) in run("paths").output

    again = run("allow-path", str(tmp_path / "app" / ".." / "app" / ".env"))
    assert "already allowed" in again.output
    assert len(saved()["export_paths"]) == 1

    assert run("remove-path", str(target)).exit_code == 0
    assert saved()["export_paths"] == []
    assert last_row()["decision"] == "revoked"
    assert "No extra files" in run("paths").output


def test_home_is_written_out(human, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert run("allow-path", "~/x.env").exit_code == 0
    assert saved()["export_paths"] == [str(tmp_path / "x.env")]


def test_folders_and_psamvault_files_are_refused(human, tmp_path):
    for value in (str(tmp_path), str(tmp_path / "new") + "/", "  ", str(Path(config.CONFIG_DIR) / "policy.json")):
        result = run("allow-path", value)
        assert result.exit_code == 1, value
    assert not policy.POLICY_FILE.exists()


def test_a_bad_value_can_still_be_removed(human):
    policy.write_document({"export_paths": ["relative/.env"]})
    assert "not an absolute path" in run("paths").output
    assert run("remove-path", "relative/.env").exit_code == 0
    assert saved()["export_paths"] == []


def test_a_relative_value_does_not_count_as_allowed(human, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    policy.write_document({"export_paths": ["app.env"]})
    result = run("allow-path", str(tmp_path / "app.env"))
    assert "already allowed" not in result.output
    assert saved()["export_paths"] == ["app.env", str(tmp_path / "app.env")]


def test_the_psamvault_folder_is_refused_before_it_exists(human, monkeypatch, tmp_path):
    folder = tmp_path / "not-there-yet"
    monkeypatch.setattr(policy, "CONFIG_DIR", folder)
    assert run("allow-path", str(folder)).exit_code == 1
    assert not folder.exists()


@pytest.mark.parametrize("text", ["{not json", '{"run_with_credential": []}'])
def test_turning_the_shell_off_in_a_broken_file_says_so(human, text):
    policy.POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    policy.POLICY_FILE.write_text(text, encoding="utf-8")
    result = run("allow-shell", "off")
    assert result.exit_code == 1
    assert "already off" not in result.output
    assert policy.POLICY_FILE.read_text(encoding="utf-8") == text


def test_removing_an_unknown_file_fails(human, tmp_path):
    assert run("remove-path", str(tmp_path / "nope")).exit_code == 1


def test_a_human_turns_the_shell_on_and_off(human):
    assert "allow_shell: off" in run("allow-shell").output
    assert run("allow-shell", "on").exit_code == 0
    assert saved()["run_with_credential"] == {"allow_shell": True}
    assert policy.load().allow_shell is True
    assert (last_row()["command"], last_row()["decision"], last_row()["entry"]) == ("policy allow-shell on", "set", None)
    assert "already on" in run("allow-shell", "on").output
    assert run("allow-shell", "off").exit_code == 0
    assert saved()["run_with_credential"] == {"allow_shell": False}


def test_a_word_that_is_not_on_or_off(human):
    assert run("allow-shell", "yes").exit_code == 1
    assert not policy.POLICY_FILE.exists()


@pytest.mark.parametrize("args", [
    ("allow-path", "/tmp/x.env"), ("remove-path", "/tmp/x.env"), ("allow-shell", "on"),
])
def test_an_agent_and_a_pipe_are_refused(monkeypatch, args):
    monkeypatch.setattr(caller, "tty_present", lambda: False)
    assert run(*args).exit_code == 1
    monkeypatch.setattr(caller, "tty_present", lambda: True)
    monkeypatch.setenv("PSAMVAULT_AGENT", "1")
    result = run(*args)
    assert result.exit_code == 1
    assert "blocked" in result.output
    assert not policy.POLICY_FILE.exists()
    assert last_row()["decision"] == "deny"


def test_an_agent_may_look(monkeypatch):
    monkeypatch.setenv("PSAMVAULT_AGENT", "1")
    assert run("paths").exit_code == 0
    assert run("allow-shell").exit_code == 0


def test_saying_no_writes_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(caller, "tty_present", lambda: True)
    monkeypatch.setattr("typer.confirm", lambda *args, **kwargs: False)
    assert run("allow-path", str(tmp_path / "x")).exit_code == 1
    assert run("allow-shell", "on").exit_code == 1
    assert not policy.POLICY_FILE.exists()


def test_a_shape_that_cannot_be_edited_is_left_alone(human, tmp_path):
    for body in ({"export_paths": "x"}, {"run_with_credential": []}):
        policy.write_document(body)
        before = policy.POLICY_FILE.read_bytes()
        assert run("allow-path" if "export_paths" in body else "allow-shell",
                   str(tmp_path / "x") if "export_paths" in body else "on").exit_code == 1
        assert policy.POLICY_FILE.read_bytes() == before
        assert policy.load().warnings
