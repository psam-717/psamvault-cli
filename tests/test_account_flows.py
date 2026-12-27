"""Account flows used by the dashboard.

These tests check the same crypto the terminal uses, and that the returned
status never carries the vault key, a token, or the password.
"""

from __future__ import annotations

import json
import os

import pytest
from cryptography.exceptions import InvalidTag

import account_flows
import api_client
import config
import session
from crypto import (
    derive_key,
    derive_master_password,
    encrypt_master_with_code,
    encrypt_vek,
    build_kit,
)
from tests.conftest import TEST_VEK

PASSWORD = "Password1"
NEW_PASSWORD = "NewPassword1"
USERNAME = "psam"
SALT = "ab" * 32
CODE = "ABCD-EF01-2345"
PASSPHRASE = "backup-passphrase-1"


def _login_payload(password: str = PASSWORD, *, codes: bool = True) -> dict:
    master = derive_master_password(password)
    key = derive_key(master, SALT)
    encrypted, iv = encrypt_vek(bytes(key), TEST_VEK)
    return {
        "access_token": "access-from-login",
        "refresh_token": "refresh-from-login",
        "kdf_salt": SALT,
        "encrypted_vek": encrypted,
        "vek_iv": iv,
        "has_recovery_codes": codes,
    }


@pytest.fixture
def isolated_session(monkeypatch, tmp_path, fake_keychain):
    monkeypatch.setattr(session, "SESSION_FILE", tmp_path / "session.json")
    monkeypatch.setattr(account_flows, "is_configured", lambda: True)
    return fake_keychain


@pytest.fixture
def account(server, isolated_session):
    """An account on version 2 with one old entry, a backup slot and no recovery code."""
    user = server.add_user(USERNAME, PASSWORD, version=2)
    server.add_old_entry(user, "github", "alice", "s3cr3t-Password1")
    server.add_slot(user, PASSPHRASE)
    return user


def _saved_vek() -> bytes:
    return bytes.fromhex(session.load_session()["vek"])


@pytest.mark.parametrize("version", [1, 2])
def test_login_stores_the_vault_key_and_returns_no_secrets(server, isolated_session, version):
    server.add_user(USERNAME, PASSWORD, version=version)
    status = account_flows.login_account(USERNAME, PASSWORD)
    assert status == {"username": USERNAME, "has_recovery_codes": False}
    assert _saved_vek() == TEST_VEK
    # Signing in is also what moves an old account to version 2.
    assert session.load_session()["auth_version"] == "2"


def test_login_wrong_password_does_not_write_a_session(server, account):
    with pytest.raises(account_flows.AccountFlowError, match="Wrong username or password"):
        account_flows.login_account(USERNAME, "NotIt12345")
    assert session.is_logged_in() is False


def test_login_says_when_the_server_answers_with_another_vault_key(server, account):
    account["encrypted_vek"] = "00" * 48
    with pytest.raises(account_flows.AccountFlowError, match="cannot open"):
        account_flows.login_account(USERNAME, PASSWORD)
    assert session.is_logged_in() is False


def test_recover_rewraps_the_same_vault_key(server, account):
    code = _give_codes(server)[0]
    status = account_flows.recover_account(USERNAME, code, NEW_PASSWORD, NEW_PASSWORD)
    assert status == {"username": USERNAME, "has_recovery_codes": True}
    assert _saved_vek() == TEST_VEK
    assert code not in server.everything_sent()
    # The old password is gone and the new one signs in.
    with pytest.raises(account_flows.AccountFlowError, match="Wrong username or password"):
        account_flows.login_account(USERNAME, PASSWORD)
    account_flows.login_account(USERNAME, NEW_PASSWORD)


def test_recover_rejects_a_bad_code_before_reset(server, account):
    code = _give_codes(server)[0]
    account["codes"][0]["encrypted_master"] = "00" * 48
    with pytest.raises(account_flows.AccountFlowError, match="incorrect"):
        account_flows.recover_account(USERNAME, code, NEW_PASSWORD, NEW_PASSWORD)
    assert not server.bodies("/reset-password")


def _give_codes(server) -> list[str]:
    account_flows.login_account(USERNAME, PASSWORD)
    codes = account_flows.issue_recovery_codes(PASSWORD, session.load_session())
    session.clear_session()
    server.requests.clear()
    return codes


def test_restore_with_passphrase_proves_an_entry_and_can_return_codes(server, account):
    status = account_flows.restore_account(
        USERNAME, PASSPHRASE, NEW_PASSWORD, NEW_PASSWORD, generate_codes=True
    )
    assert status["proof"] == "github"
    assert status["username"] == USERNAME
    assert status["warning"] is None
    assert len(status["recovery_codes"]) == 8
    assert _saved_vek() == TEST_VEK
    dumped = json.dumps({key: value for key, value in status.items() if key != "recovery_codes"})
    for secret in (PASSPHRASE, NEW_PASSWORD, TEST_VEK.hex()):
        assert secret not in dumped
        assert secret not in server.everything_sent()


def test_restore_with_a_backup_from_before_0_9_has_to_be_asked_for(server, isolated_session):
    server.add_old_slot(server.add_user(USERNAME, PASSWORD, version=2), PASSPHRASE)
    with pytest.raises(account_flows.AccountFlowError, match="--old-backup"):
        account_flows.restore_account(USERNAME, PASSPHRASE, NEW_PASSWORD, NEW_PASSWORD)
    assert PASSPHRASE not in server.everything_sent()

    status = account_flows.restore_account(
        USERNAME, PASSPHRASE, NEW_PASSWORD, NEW_PASSWORD, old_backup=True
    )
    assert _saved_vek() == TEST_VEK
    assert "backup rotate" in status["warning"]


@pytest.mark.parametrize("version", [1, 2])
def test_restore_from_kit_uses_the_account_inside_the_file(server, isolated_session, version):
    user = server.add_user("from-kit", PASSWORD, version=2)
    slot = (server.add_slot if version == 2 else server.add_old_slot)(user, PASSPHRASE)
    kit = build_kit(
        account="from-kit",
        wrapped_vek=slot["wrapped_vek"],
        iv=slot["iv"],
        salt=slot["kdf_salt"],
        slot_id=slot["slot_id"],
        account_kdf_salt=SALT,
        version=version,
    )
    status = account_flows.restore_account(
        "", PASSPHRASE, NEW_PASSWORD, NEW_PASSWORD, kit_text=json.dumps(kit)
    )
    assert status["username"] == "from-kit"
    assert status["proof"] == "empty vault"
    assert status["recovery_codes"] is None


def test_issue_recovery_codes_loads_the_keychain_pepper_when_the_env_var_is_unset(
    monkeypatch, tmp_path
):
    """Dashboard code replacement must load a pepper that lives only in the keyring.

    ``conftest.py`` sets ``PSAMVAULT_PEPPER``. This test removes it. The
    in-memory keyring is the state after ``psamvault configure``.
    ``issue_recovery_codes`` has to load that pepper before it derives,
    the same way ``login_account`` already does. The API is a fake.
    """
    pepper = "c" * 64
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "config.env")
    (tmp_path / "config.env").write_text(
        "PSAMVAULT_API_URL=https://test.example.com\n",
        encoding="utf-8",
    )
    stored: dict[tuple[str, str], str] = {("psamvault", "config.pepper"): pepper}

    def get_password(service, key):
        return stored.get((service, key))

    def set_password(service, key, value):
        stored[(service, key)] = value

    monkeypatch.setattr(config.keyring, "get_password", get_password)
    monkeypatch.setattr(config.keyring, "set_password", set_password)
    monkeypatch.setenv("PSAMVAULT_PEPPER", pepper)
    payload = _login_payload()
    monkeypatch.delenv("PSAMVAULT_PEPPER", raising=False)
    assert os.environ.get("PSAMVAULT_PEPPER", "") == ""
    session_data = {
        "access_token": payload["access_token"],
        "refresh_token": payload["refresh_token"],
        "kdf_salt": payload["kdf_salt"],
        "encrypted_vek": payload["encrypted_vek"],
        "vek_iv": payload["vek_iv"],
        "vek": TEST_VEK.hex(),
    }
    monkeypatch.setattr(api_client, "generate_recovery_codes_api", lambda **kwargs: {"ok": True})
    codes = account_flows.issue_recovery_codes(PASSWORD, session_data)
    assert len(codes) == 8
    assert pepper not in "".join(codes)
    assert PASSWORD not in "".join(codes)


def test_issue_codes_requires_the_login_password(isolated_session, monkeypatch):
    payload = _login_payload()
    session.save_session(
        access_token=payload["access_token"],
        refresh_token=payload["refresh_token"],
        kdf_salt=payload["kdf_salt"],
        vek=TEST_VEK.hex(),
        encrypted_vek=payload["encrypted_vek"],
        vek_iv=payload["vek_iv"],
    )
    stored = session.load_session()
    monkeypatch.setattr(api_client, "generate_recovery_codes_api", lambda **kwargs: {"ok": True})
    codes = account_flows.issue_recovery_codes(PASSWORD, stored)
    assert len(codes) == 8
    with pytest.raises(account_flows.AccountFlowError, match="incorrect"):
        account_flows.issue_recovery_codes("WrongPassword1", stored)


def test_logout_clears_the_session_when_the_server_revoke_fails(isolated_session, monkeypatch):
    payload = _login_payload()
    session.save_session(
        access_token=payload["access_token"],
        refresh_token=payload["refresh_token"],
        kdf_salt=payload["kdf_salt"],
        vek=TEST_VEK.hex(),
        encrypted_vek=payload["encrypted_vek"],
        vek_iv=payload["vek_iv"],
    )

    def explode(access_token, refresh_token):
        raise ConnectionError("offline")

    monkeypatch.setattr(api_client, "logout", explode)
    account_flows.logout_account(payload["access_token"], payload["refresh_token"])
    assert session.is_logged_in() is False


def test_bad_code_decrypt_is_invalid_tag():
    """The recovery helper really raises InvalidTag for a mismatched code."""
    encrypted, iv, code_salt = encrypt_master_with_code(CODE, TEST_VEK.hex())
    with pytest.raises(InvalidTag):
        from crypto import decrypt_master_with_code

        decrypt_master_with_code("FFFF-FFFF-FFFF", encrypted, iv, code_salt)
