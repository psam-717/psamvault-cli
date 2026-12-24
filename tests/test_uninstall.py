"""psamvault uninstall offers to delete the account, so its backup has to hold everything."""

from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

import api_client
import crypto
from errors import NetworkError
from main import app
from tests.conftest import TEST_VEK

PASSPHRASE = "a long export passphrase"
ANSWERS = f"y\n{PASSPHRASE}\n{PASSPHRASE}\ny\n"


@pytest.fixture
def vault(monkeypatch, tmp_path, mock_session):
    """A signed-in machine with one entry of each kind. Answers the calls that remove things."""
    site = crypto.encrypt_credentials(TEST_VEK, "alice", "site-secret", "")
    key = crypto.encrypt_api_key(TEST_VEK, "openai", "key-secret", "")
    note = crypto.encrypt_note(TEST_VEK, content="note-secret", category="home")
    rows = {
        "export_vault": [{"site_name": "github.com", "encrypted_blob": site[0], "iv": site[1]}],
        "export_api_keys": [{"name": "openai", "encrypted_blob": key[0], "iv": key[1]}],
        "export_notes": [
            {"title": "wifi", "category": "home", "encrypted_blob": note[0], "iv": note[1]}
        ],
    }
    for name, answer in rows.items():
        monkeypatch.setattr(api_client, name, Mock(return_value=answer))
    calls = Mock()
    monkeypatch.setattr(api_client, "delete_account", calls.delete_account)
    monkeypatch.setattr(api_client, "ensure_session", lambda: mock_session)
    monkeypatch.setattr(
        api_client, "get_key_envelope_status", lambda **_tokens: {"active_slots": 1, "slots": []}
    )
    module = "command.uninstall_command"
    monkeypatch.setattr(f"{module}._clear_local_data", calls.clear_local_data)
    monkeypatch.setattr(f"{module}._DESKTOP", tmp_path)
    monkeypatch.setattr(f"{module}.is_configured", lambda: True)
    monkeypatch.setattr(f"{module}.load_session", lambda: mock_session)
    monkeypatch.setattr("session.is_logged_in", lambda: True)
    calls.rows = rows
    return calls


def uninstall(answers=ANSWERS):
    return CliRunner().invoke(app, ["uninstall"], input=answers)


def test_the_backup_holds_sites_keys_and_notes(vault, tmp_path):
    result = uninstall()
    assert result.exit_code == 0, result.output
    assert "1 credential(s), 1 API key(s), 1 note(s)" in result.output

    (backup,) = tmp_path.glob("psamvault-backup-*.json")
    text = backup.read_text()
    assert not any(secret in text for secret in ("site-secret", "key-secret", "note-secret", "wifi"))
    data = crypto.export_decrypt(text, PASSPHRASE)
    assert data["credentials"][0]["password"] == "site-secret"
    assert data["api_keys"][0]["api_key"] == "key-secret"
    assert data["notes"] == [{"title": "wifi", "category": "home", "content": "note-secret"}]
    vault.delete_account.assert_called_once()
    vault.clear_local_data.assert_called_once()


def test_import_puts_the_notes_back(vault, tmp_path, monkeypatch, mock_session):
    uninstall()
    (backup,) = tmp_path.glob("psamvault-backup-*.json")
    added = Mock()
    monkeypatch.setattr("command.import_command.is_logged_in", lambda: True)
    monkeypatch.setattr("command.import_command.load_session", lambda: mock_session)
    for name in ("add_vault_entry", "add_api_key_entry", "add_note_entry"):
        monkeypatch.setattr(api_client, name, getattr(added, name))
    result = CliRunner().invoke(app, ["import", str(backup)], input=f"{PASSPHRASE}\ny\n")
    assert result.exit_code == 0, result.output
    assert "1 note(s)" in result.output
    assert added.add_note_entry.call_args.kwargs["title"] == "wifi"


@pytest.mark.parametrize("kind", ["export_vault", "export_api_keys", "export_notes"])
def test_nothing_is_removed_when_a_part_cannot_be_fetched(vault, tmp_path, monkeypatch, kind):
    monkeypatch.setattr(api_client, kind, Mock(side_effect=NetworkError("offline")))
    result = uninstall()
    assert result.exit_code == 1 and "Could not fetch" in result.output
    assert not list(tmp_path.glob("psamvault-backup-*.json"))
    vault.delete_account.assert_not_called()
    vault.clear_local_data.assert_not_called()


@pytest.mark.parametrize(
    "kind, name",
    [("export_vault", "github.com"), ("export_api_keys", "openai"), ("export_notes", "wifi")],
)
def test_an_entry_that_does_not_open_is_named_before_anything_is_removed(vault, kind, name):
    vault.rows[kind][0]["encrypted_blob"] = "00" * 40
    # Ctrl-D at the passphrase, after reading the warning
    result = uninstall("y\n")
    assert f"1 could not be decrypted and will NOT be in the backup:\n     {name}" in result.output
    vault.delete_account.assert_not_called()
    vault.clear_local_data.assert_not_called()
