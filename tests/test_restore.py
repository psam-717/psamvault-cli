"""Tests for `psamvault restore` — the session-less machine-loss recovery flow.

The point of these tests: a restore must (a) work without any session, (b) end with the
VEK wrapped under a login key derived *on this machine*, and (c) prove itself by opening
a real entry rather than trusting an HTTP status code.
"""
import json
from unittest.mock import patch

import httpx
import pytest
from typer.testing import CliRunner

import crypto_v2
import session
from crypto import KIT_V2_ALGORITHM, wrap_vek_with_passphrase

from main import app

runner = CliRunner()

VEK = bytes(range(32))
PASSPHRASE = "backup-passphrase-1"
OLD_PASSWORD = "OldPassword1"
NEW_PASSWORD = "NewPassword1"
ACCOUNT_SALT = "ab" * 32
ANSWERS = f"{PASSPHRASE}\n{NEW_PASSWORD}\n{NEW_PASSWORD}\n"


@pytest.fixture(autouse=True)
def no_background_tasks():
    with patch("main.start_update_check"), \
         patch("main.check_and_show_upgrade_notice"), \
         patch("main.print_update_notice"):
        yield


@pytest.fixture
def account(server):
    """An account on version 2 with one old entry and a backup slot."""
    user = server.add_user("psam", OLD_PASSWORD, version=2)
    server.add_old_entry(user, "github.com", "alice", "hunter2")
    server.add_slot(user, PASSPHRASE)
    return user


def _invoke(args, input=None, configured=True, logged_in=False):
    """Invoke `restore` as if on a machine with, or without, a session."""
    with patch("command.restore_command.is_configured", return_value=configured), \
         patch("command.restore_command.is_logged_in", return_value=logged_in):
        return runner.invoke(app, ["restore", *args], input=input)


def _kit(tmp_path, account, *, version=2, slot_id="the slot", salt=ACCOUNT_SALT):
    if version == 2:
        keys = crypto_v2.backup_keys(PASSPHRASE, ACCOUNT_SALT)
        wrapped, iv = crypto_v2.wrap_vek(keys.wrap, VEK)
        kdf = {"algo": KIT_V2_ALGORITHM, **crypto_v2.ARGON2, "salt": ACCOUNT_SALT}
    else:
        wrapped, iv, kit_salt = wrap_vek_with_passphrase(PASSPHRASE, VEK)
        kdf = {"algo": "pbkdf2-hmac-sha256", "iterations": 600_000, "salt": kit_salt}
    path = tmp_path / "kit.json"
    path.write_text(json.dumps({
        "kind": "psamvault-key-envelope",
        "format": version,
        "account": "psam",
        "slot_id": account["slots"][-1]["slot_id"] if slot_id == "the slot" else slot_id,
        "kdf": kdf,
        "account_kdf_salt": salt,
        "wrapped_vek": wrapped,
        "iv": iv,
        "created_at": "2026-09-18T22:00:00Z",
    }), encoding="utf-8")
    return path


# ── guards ────────────────────────────────────────────────────────────────────


def test_restore_requires_configuration():
    result = _invoke([], configured=False)
    assert result.exit_code == 1
    assert "not configured" in result.output
    assert "psamvault configure" in result.output


def test_restore_refuses_when_a_session_already_exists():
    result = _invoke([], logged_in=True)
    assert result.exit_code == 1
    assert "already has a session" in result.output
    assert "--force" in result.output


# ── the path that matters: passphrase -> working vault ────────────────────────


def test_restore_rewraps_the_vek_under_a_login_key_derived_here(server, account):
    result = _invoke([], input=f"psam\n{ANSWERS}n\n")
    assert result.exit_code == 0, result.output

    # What is sent carries the VEK wrapped under a key derived on THIS machine from the new
    # password and the account's salt, and nothing that opens it.
    (body,) = server.bodies("/key-envelope/restore")
    keys = crypto_v2.login_keys(NEW_PASSWORD, ACCOUNT_SALT)
    assert body["new_auth_key"] == keys.auth
    assert crypto_v2.unwrap_vek(keys.wrap, body["new_encrypted_vek"], body["new_vek_iv"]) == VEK
    sent = server.everything_sent()
    for secret in (PASSPHRASE, NEW_PASSWORD, VEK.hex(), keys.wrap.hex()):
        assert secret not in sent

    saved = session.load_session()
    assert (saved["vek"], saved["kdf_salt"], saved["auth_version"]) == (VEK.hex(), ACCOUNT_SALT, "2")
    assert "Restored and logged in as psam" in result.output
    assert "Decrypted 'github.com' with the recovered key" in result.output
    assert "nothing was re-encrypted or moved" in result.output


def test_restore_rejects_a_wrong_passphrase(server, account):
    result = _invoke([], input="psam\nwrong-passphrase-1\n")

    assert result.exit_code == 1
    assert "does not match any backup slot" in result.output
    assert "--from-kit" in result.output
    assert "--old-backup" in result.output
    assert "wrong-passphrase-1" not in server.everything_sent()


def test_restore_fails_loudly_when_the_key_cannot_open_an_entry(server, account):
    # An entry encrypted under a DIFFERENT key than the one we recovered
    account["vault"].clear()
    server.add_old_entry(account, "github.com", "alice", "hunter2", vek=bytes(reversed(range(32))))

    result = _invoke([], input=f"psam\n{ANSWERS}n\n")

    assert result.exit_code == 1
    assert "could not be decrypted" in result.output
    assert "entries are untouched" in result.output


def test_restore_offers_fresh_recovery_codes(server, account):
    result = _invoke([], input=f"psam\n{ANSWERS}y\n")

    assert result.exit_code == 0, result.output
    assert "8 fresh recovery codes stored" in result.output
    (stored,) = server.bodies("/recovery/generate")
    assert stored["codes"][0]["code_hash"].startswith("$argon2")
    # The codes wrap the recovered VEK — not some other key
    printed = [word for word in result.output.split() if crypto_v2.is_v2_code(word)]
    keys = crypto_v2.code_keys(printed[0], ACCOUNT_SALT)
    first = stored["codes"][0]
    assert crypto_v2.unwrap_vek(keys.wrap, first["encrypted_master"], first["iv"]) == VEK


# ── the account-wide warning (issue #68 finding 1) ────────────────────────────


ACCOUNT_WIDE = (
    "replaces the login password for the whole account and signs out every other machine"
)


def test_restore_warns_before_and_after_that_the_account_password_changes(server, account):
    """The fact only `docs/guides/backup-and-recovery.md` recorded must reach the CLI."""
    result = _invoke([], input=f"psam\n{ANSWERS}n\n")

    assert result.exit_code == 0, result.output
    out = result.output
    # Twice: before anything is replaced, and again in the success text.
    assert out.count(ACCOUNT_WIDE) == 2
    first = out.index(ACCOUNT_WIDE)
    second = out.index(ACCOUNT_WIDE, first + 1)
    assert first < out.index("Set a new login password")
    assert second > out.index("Restored and logged in as psam")


# ── a backup made before 0.9 ──────────────────────────────────────────────────


@pytest.fixture
def old_backup(server):
    """An account that upgraded and still has the backup it made before."""
    user = server.add_user("psam", OLD_PASSWORD, version=2)
    server.add_old_slot(user, PASSPHRASE)
    return user


def test_an_old_backup_is_never_tried_without_being_asked_to(server, old_backup):
    """Falling back by itself would let a server that answers 401 collect the passphrase."""
    result = _invoke([], input=f"psam\n{ANSWERS}n\n")

    assert result.exit_code == 1
    assert "--old-backup" in result.output
    assert PASSPHRASE not in server.everything_sent()


def test_an_old_backup_restores_when_asked_to_and_says_what_was_sent(server, old_backup):
    result = _invoke(["--old-backup"], input=f"psam\n{ANSWERS}n\n")

    assert result.exit_code == 0, result.output
    assert session.load_session()["vek"] == VEK.hex()
    assert "passphrase went to the server" in result.output
    assert "psamvault backup rotate" in result.output
    assert NEW_PASSWORD not in server.everything_sent()


# ── the kit path ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("version", [1, 2])
def test_restore_from_kit_works_without_the_server_slot(server, tmp_path, version):
    user = server.add_user("psam", OLD_PASSWORD, version=version)
    server.add_old_entry(user, "github.com", "alice", "hunter2")
    (server.add_slot if version == 2 else server.add_old_slot)(user, PASSPHRASE)
    kit_path = _kit(tmp_path, user, version=version)

    result = _invoke(["--from-kit", str(kit_path)], input=f"{ANSWERS}n\n")

    assert result.exit_code == 0, result.output
    assert server.bodies("/key-envelope/validate")
    assert not server.bodies("/key-envelope/begin")  # the kit already carries the key
    saved = session.load_session()
    assert (saved["vek"], saved["auth_version"]) == (VEK.hex(), "2")
    assert "Restored and logged in as psam" in result.output
    assert (PASSPHRASE in server.everything_sent()) == (version == 1)


def test_restore_from_kit_refuses_a_revoked_slot(server, account, tmp_path):
    """The refusal must STOP the flow — not print a message and carry on restoring."""
    kit_path = _kit(tmp_path, account)
    account["slots"][0]["revoked"] = True

    result = _invoke(["--from-kit", str(kit_path)], input=f"{PASSPHRASE}\n")

    assert result.exit_code == 1
    assert "was revoked" in result.output
    # No continuation: no "could not check" fallback, no new-password prompt, no restore call
    assert "could not check the kit" not in result.output
    assert "Set a new login password" not in result.output
    assert not server.bodies("/restore")
    assert not session.is_logged_in()


def test_restore_from_kit_needs_the_account_salt(server, account, tmp_path):
    kit_path = _kit(tmp_path, account, version=1, salt=None)

    result = _invoke(["--from-kit", str(kit_path)])

    assert result.exit_code == 1
    assert "no account salt" in result.output


def test_restore_from_kit_continues_when_the_server_cannot_be_reached(server, account, tmp_path):
    """A self-contained kit must still work offline — the slot check is a courtesy."""
    kit_path = _kit(tmp_path, account)
    server.fail["/auth/key-envelope/validate"] = httpx.ConnectError("no route to host")

    result = _invoke(["--from-kit", str(kit_path)], input=f"{ANSWERS}n\n")

    assert result.exit_code == 0, result.output
    assert "could not check the kit" in result.output
    assert session.load_session()["vek"] == VEK.hex()


@pytest.mark.parametrize("version", [1, 2])
def test_restore_from_kit_rejects_a_wrong_passphrase(server, account, tmp_path, version):
    kit_path = _kit(tmp_path, account, version=version)

    result = _invoke(["--from-kit", str(kit_path)], input="not-the-passphrase\n")

    assert result.exit_code == 1
    assert "does not open this kit" in result.output


def test_restore_from_a_file_that_is_not_a_kit(tmp_path):
    other = tmp_path / "random.json"
    other.write_text('{"hello": 1}', encoding="utf-8")

    result = _invoke(["--from-kit", str(other)])

    assert result.exit_code == 1
    assert "not a psamvault recovery kit" in result.output
