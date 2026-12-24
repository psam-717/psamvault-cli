"""Signing in on either version, the move to version 2, and what must never be sent again."""

import httpx
import pytest

import config
import crypto
import session
import vault_access
from errors import SessionExpiredError
from tests.conftest import TEST_VEK

PASSWORD = "Password1"
CODE = "ABCD-EF01-2345"


def _master(password=PASSWORD):
    return crypto.derive_master_password(password)


def test_a_new_account_starts_on_version_2(server):
    _result, vek, auth_key = vault_access.new_account("psam", "a@example.com", PASSWORD)
    signed_in = vault_access.sign_in("psam", PASSWORD)

    assert (signed_in.vek, signed_in.auth_key, signed_in.upgraded) == (vek, auth_key, False)
    sent = server.everything_sent()
    for secret in (PASSWORD, _master(), vek.hex()):
        assert secret not in sent


def test_signing_in_moves_an_old_account_once(server):
    user = server.add_user("psam", PASSWORD, version=1)
    server.add_old_codes(user, [CODE])
    wrapped_before = user["encrypted_vek"]

    signed_in = vault_access.sign_in("psam", PASSWORD)
    signed_in.save()

    assert signed_in.upgraded and signed_in.vek == TEST_VEK
    assert user["version"] == 2 and user["encrypted_vek"] != wrapped_before
    assert session.load_session()["auth_version"] == "2"

    server.requests.clear()
    again = vault_access.sign_in("psam", PASSWORD)
    assert not again.upgraded and again.vek == TEST_VEK
    assert _master() not in server.everything_sent()


def test_a_wrong_password_sends_nothing_more(server):
    server.add_user("psam", PASSWORD, version=1)
    with pytest.raises(SessionExpiredError):
        vault_access.sign_in("psam", "NotIt12345")
    assert not server.bodies("/auth/upgrade")
    assert not session.has_used_v2("psam")


def test_an_old_server_still_works(server):
    server.add_user("psam", PASSWORD, version=1)
    server.fail["/auth/prelogin"] = httpx.Response(404, json={"detail": "Not Found"})
    signed_in = vault_access.sign_in("psam", PASSWORD)
    signed_in.save()
    assert signed_in.vek == TEST_VEK and signed_in.auth_key is None
    assert session.load_session()["auth_version"] == "1"


def test_a_failed_upgrade_leaves_a_working_version_1_session(server):
    user = server.add_user("psam", PASSWORD, version=1)
    server.fail["/auth/upgrade"] = httpx.Response(500, json={"detail": "x"})
    signed_in = vault_access.sign_in("psam", PASSWORD)
    assert signed_in.upgrade_failed and not signed_in.upgraded
    assert signed_in.vek == TEST_VEK and user["version"] == 1
    assert not session.has_used_v2("psam")

    server.fail.clear()
    assert vault_access.sign_in("psam", PASSWORD).upgraded


def test_an_upgrade_whose_answer_was_lost_signs_in_on_version_2(server, monkeypatch):
    server.add_user("psam", PASSWORD, version=1)
    handle = server.handle

    def lose_the_answer(method, url, **kwargs):
        answer = handle(method, url, **kwargs)
        if url.endswith("/auth/upgrade"):
            raise httpx.ReadTimeout("no answer")
        return answer

    monkeypatch.setattr(server, "handle", lose_the_answer)
    signed_in = vault_access.sign_in("psam", PASSWORD)
    assert signed_in.vek == TEST_VEK and signed_in.auth_key
    assert signed_in.upgrade_failed is None
    assert session.has_used_v2("psam")


@pytest.mark.parametrize("answer", [
    httpx.Response(404, json={"detail": "Not Found"}),
    httpx.Response(200, json={"kdf_salt": "ab" * 32, "auth_version": 1}),
])
def test_a_server_cannot_talk_this_machine_back_into_the_old_login(server, answer):
    server.add_user("psam", PASSWORD, version=2)
    vault_access.sign_in("psam", PASSWORD)
    server.requests.clear()

    server.fail["/auth/prelogin"] = answer
    with pytest.raises(vault_access.DowngradeRefused):
        vault_access.sign_in("psam", PASSWORD)
    assert [path for _, path, _ in server.requests] == ["/auth/prelogin"]


def test_accounts_are_remembered_per_server_without_their_names(server, monkeypatch):
    session.remember_v2("psam")
    assert session.has_used_v2("psam") and not session.has_used_v2("other")
    assert "psam" not in session.V2_ACCOUNTS_FILE.read_text()
    monkeypatch.setenv("PSAMVAULT_API_URL", "https://another.example")
    assert not session.has_used_v2("psam")
    monkeypatch.undo()


@pytest.mark.parametrize("version", [1, 2])
def test_confirming_the_password_loads_the_pepper_from_the_keychain(server, monkeypatch, tmp_path, version):
    """``psamvault configure`` leaves it only there."""
    pepper = "c" * 64
    monkeypatch.setenv("PSAMVAULT_PEPPER", pepper)
    server.add_user("psam", PASSWORD, version=version)
    with monkeypatch.context() as old:
        old.setattr(vault_access, "_upgrade", lambda _u, _p, _m, signed_in: signed_in)
        vault_access.sign_in("psam", PASSWORD).save()
    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "config.env")
    monkeypatch.setattr(config.keyring, "get_password", lambda *_: pepper)
    monkeypatch.delenv("PSAMVAULT_PEPPER")

    vek, _auth_key = vault_access.confirm_password(session.load_session(), PASSWORD)
    assert vek == TEST_VEK


def test_a_vault_key_the_password_cannot_open_is_reported(server):
    server.add_user("psam", PASSWORD, version=2)["encrypted_vek"] = "00" * 48
    with pytest.raises(vault_access.WrongVaultKey):
        vault_access.sign_in("psam", PASSWORD)


def test_a_code_from_before_0_9_moves_the_account_and_retires_the_others(server):
    user = server.add_user("psam", PASSWORD, version=1)
    server.add_old_codes(user, [CODE, "0000-1111-2222"])

    unlocked = vault_access.unlock_with_code("psam", CODE)
    assert unlocked.used_old_secret and unlocked.vek == TEST_VEK
    reset = vault_access.set_new_password(unlocked, "NewPassword1")

    assert reset["remaining_codes"] == 0
    assert vault_access.sign_in("psam", "NewPassword1").vek == TEST_VEK
    assert "NewPassword1" not in server.everything_sent()
    assert _master("NewPassword1") not in server.everything_sent()
