"""An API key's note is sent inside the encrypted blob and nowhere else.

The CLI used to send it a second time as a readable ``notes`` field, which the server stored.
Listings read it back from there, so they now have to get it from the blob.
"""

import json
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

import api_client
from crypto import decrypt_api_key, encrypt_api_key

runner = CliRunner()

VEK = bytes(range(32))
NOTE = "break-glass key, ask Ama"
SESSION = {"access_token": "access", "refresh_token": "refresh", "vek": VEK.hex()}


def _row(name: str, note: str, **extra) -> dict:
    """One row of GET /apikeys/export/all."""
    blob, iv = encrypt_api_key(VEK, "OpenAI", "sk-live-value", note)
    return {
        "name": name,
        "service_hint": "OpenAI",
        "encrypted_blob": blob,
        "iv": iv,
        "updated_at": "2026-12-01T00:00:00Z",
        **extra,
    }


@pytest.fixture
def run(monkeypatch):
    """Run a command as a signed-in user, with no update check."""
    from main import app

    for target in (
        "session.load_session",
        "command.api_key_commands.load_session",
        "command.vault_commands.load_session",
        "command.import_command.load_session",
    ):
        monkeypatch.setattr(target, lambda: dict(SESSION))

    def invoke(*args, **kwargs):
        with patch("main.start_update_check"), \
             patch("main.check_and_show_upgrade_notice"), \
             patch("main.print_update_notice"):
            return runner.invoke(app, list(args), **kwargs)

    return invoke


def _only_request(httpx_mock, method: str) -> dict:
    requests = httpx_mock.get_requests(method=method)
    assert len(requests) == 1
    return json.loads(requests[0].content)


def _note_in(body: dict) -> str:
    return decrypt_api_key(VEK, body["encrypted_blob"], body["iv"])["notes"]


# ── what is sent ──────────────────────────────────────────────────────────


def test_ak_add_sends_the_note_only_inside_the_blob(run, httpx_mock):
    httpx_mock.add_response(method="POST", json={"name": "openai"})

    result = run("ak-add", "openai", "--service", "OpenAI", "--key", "sk-1", "--notes", NOTE)

    assert result.exit_code == 0, result.output
    body = _only_request(httpx_mock, "POST")
    assert "notes" not in body
    assert NOTE not in json.dumps(body)
    assert _note_in(body) == NOTE


def test_ak_update_sends_a_new_note_only_inside_the_blob(run, httpx_mock):
    httpx_mock.add_response(method="GET", json=_row("openai", "old note"))
    httpx_mock.add_response(method="PUT", json={"name": "openai"})

    result = run("ak-update", "openai", "--notes", NOTE)

    assert result.exit_code == 0, result.output
    body = _only_request(httpx_mock, "PUT")
    assert "notes" not in body
    assert NOTE not in json.dumps(body)
    assert _note_in(body) == NOTE


def test_ak_update_of_the_key_alone_keeps_the_note(run, httpx_mock):
    httpx_mock.add_response(method="GET", json=_row("openai", NOTE))
    httpx_mock.add_response(method="PUT", json={"name": "openai"})

    result = run("ak-update", "openai", "--key", "sk-2")

    assert result.exit_code == 0, result.output
    body = _only_request(httpx_mock, "PUT")
    assert "notes" not in body
    assert _note_in(body) == NOTE


@pytest.mark.parametrize("function", ["add_api_key_entry", "update_api_key_entry"])
def test_the_api_client_has_no_way_to_send_a_readable_note(function):
    with pytest.raises(TypeError):
        getattr(api_client, function)(
            access_token="a", refresh_token="r", name="n", service_hint="s",
            encrypted_blob="aa", iv="bb", notes=NOTE,
        )


# ── what is listed ────────────────────────────────────────────────────────


def _serve_list(httpx_mock, rows: list[dict]) -> None:
    httpx_mock.add_response(url=f"{api_client._base_url()}/apikeys/export/all", json=rows)


def test_ak_list_shows_the_note_from_the_blob(run, httpx_mock):
    _serve_list(httpx_mock, [_row("openai", NOTE)])

    result = run("ak-list")

    assert result.exit_code == 0, result.output
    assert NOTE in result.output
    assert "sk-live-value" not in result.output


def test_ak_list_ignores_a_readable_note_the_server_still_has(run, httpx_mock):
    """The two can differ: editing a note in the dashboard only ever changed the blob."""
    _serve_list(httpx_mock, [_row("openai", NOTE, notes="an out of date copy")])

    result = run("ak-list")

    assert NOTE in result.output
    assert "out of date" not in result.output


def test_ak_list_shows_a_row_it_cannot_decrypt(run, httpx_mock):
    damaged = _row("damaged", NOTE)
    damaged["encrypted_blob"] = "00" * 40
    _serve_list(httpx_mock, [damaged, _row("openai", NOTE)])

    result = run("ak-list")

    assert result.exit_code == 0, result.output
    assert "damaged" in result.output
    assert "(could not decrypt)" in result.output
    assert NOTE in result.output


def test_ak_list_with_no_keys_says_so(run, httpx_mock):
    _serve_list(httpx_mock, [])

    result = run("ak-list")

    assert result.exit_code == 0, result.output
    assert "No API keys stored" in result.output


def test_list_shows_the_note_from_the_blob(run, httpx_mock, monkeypatch):
    empty = {"entries": [], "total": 0}
    monkeypatch.setattr("api_client.list_vault_entries", lambda **kwargs: empty)
    monkeypatch.setattr("api_client.list_note_entries", lambda **kwargs: empty)
    _serve_list(httpx_mock, [_row("openai", NOTE, notes=None)])

    result = run("list")

    assert result.exit_code == 0, result.output
    assert NOTE in result.output
    assert "sk-live-value" not in result.output
