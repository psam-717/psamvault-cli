"""psamvault rotate-key, against the server in memory. The backend repository runs it for real."""

import copy
import json

import httpx
import pytest

import crypto_v2
import keychain
import rotation
import session
from errors import PsamVaultError, SessionExpiredError
from tests.conftest import TEST_VEK
from tests.test_encryption_v2_commands import PASSPHRASE, PASSWORD, log_in, quiet, run  # noqa: F401
import vault_access

NEW_PASSPHRASE = "a brand new passphrase"
SECRETS = ("site-secret", "key-secret", "note-secret")
ANSWERS = f"y\n{PASSWORD}\n{NEW_PASSPHRASE}\n{NEW_PASSPHRASE}\n"


@pytest.fixture
def user(server, tmp_path):
    """An account on version 2 with an entry of each kind, one of them old, codes and a kit."""
    user = server.add_user("psam", PASSWORD, version=2)
    server.add_old_entry(
        user, "old.example", "alice", "old-secret", login_url="https://old.example/login"
    )
    log_in()
    run("add", "github.com", "--user", "alice", "--pass", SECRETS[0])
    run("ak-add", "openai", "--service", "s", "--key", SECRETS[1])
    run("note-add", "wifi", "--content", SECRETS[2])
    run(
        "backup", "create", "--out", str(tmp_path / "old-kit.json"),
        input=f"{PASSWORD}\n{PASSPHRASE}\n{PASSPHRASE}\n",
    )
    run("generate-codes", input=f"y\n{PASSWORD}\n")
    server.requests.clear()
    return user


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
    """The waits between looks at the server, not spent."""
    waited = []
    monkeypatch.setattr("rotation.sleep", waited.append)
    return waited


def rotate(tmp_path, code=0, answers=ANSWERS):
    return run("rotate-key", "--out", str(tmp_path / "new-kit.json"), input=answers, code=code)


def assert_vault_reads():
    assert SECRETS[0] in run("get", "github.com")
    assert "old-secret" in run("get", "old.example")
    assert SECRETS[1] in run("ak-get", "openai")
    assert SECRETS[2] in run("note-get", "wifi")


def test_everything_moves_to_a_new_key_and_old_copies_go_dead(server, user, tmp_path):
    old_slot = user["slots"][0]
    dashboard_files = tmp_path / ".psamvault" / "flask_sessions"
    dashboard_files.mkdir(parents=True)

    output = rotate(tmp_path)
    assert "2 sites, 1 API key and 1 note re-encrypted" in output
    codes = [word for word in output.split() if crypto_v2.is_v2_code(word)]
    assert len(codes) == 8

    new_vek = bytes.fromhex(session.load_session()["vek"])
    assert new_vek != TEST_VEK
    assert_vault_reads()
    assert {row["format_version"] for row in user["vault"].values()} == {2}
    assert not dashboard_files.exists()

    # Each new way back in holds the new key.
    assert vault_access.sign_in("psam", PASSWORD).vek == new_vek
    assert vault_access.unlock_with_code("psam", codes[0]).vek == new_vek
    assert vault_access.unlock_with_backup("psam", NEW_PASSPHRASE).vek == new_vek
    kit = json.loads((tmp_path / "new-kit.json").read_text())
    assert vault_access.unlock_with_kit(_parsed(kit), NEW_PASSPHRASE).vek == new_vek

    # The old kit still opens, to a key that is of no use, and its backup is refused.
    old_kit = json.loads((tmp_path / "old-kit.json").read_text())
    assert vault_access.unlock_with_kit(_parsed(old_kit), PASSPHRASE).vek == TEST_VEK
    assert old_slot["revoked"]
    with pytest.raises(SessionExpiredError):
        vault_access.unlock_with_backup("psam", PASSPHRASE)

    sent = server.everything_sent()
    for secret in (
        PASSWORD, NEW_PASSPHRASE, TEST_VEK.hex(), new_vek.hex(), "old-secret", *SECRETS, *codes
    ):
        assert secret not in sent


def _parsed(kit: dict) -> dict:
    from crypto import parse_kit

    return parse_kit(json.dumps(kit))


def test_a_dry_run_reads_and_changes_nothing(server, user):
    before = copy.deepcopy(server.users)
    assert "2 sites, 1 API key and 1 note can be re-encrypted" in run("rotate-key", "--dry-run")
    assert server.users == before
    assert {method for method, _path, _body in server.requests} == {"GET"}


def test_an_entry_that_does_not_open_stops_it_before_any_question(server, user, tmp_path):
    user["vault"]["github.com"]["encrypted_blob"] = "00" * 40
    output = run("rotate-key", input="", code=1)
    assert "github.com" in output and "Continue?" not in output
    assert not server.bodies("/auth/rotate-key")


@pytest.mark.parametrize("answers", ["n\n", f"y\nWrong-password1\n{NEW_PASSPHRASE}\n{NEW_PASSPHRASE}\n"])
def test_nothing_is_sent_without_a_yes_and_the_right_password(server, user, tmp_path, answers):
    output = rotate(tmp_path, code=0 if answers == "n\n" else 1, answers=answers)
    assert "Nothing was changed" in output
    assert not server.bodies("/auth/rotate-key")


def test_a_refused_swap_leaves_the_vault_and_the_session_alone(server, user, tmp_path):
    server.fail["/auth/rotate-key"] = httpx.Response(409, json={"detail": "It has 3 sites"})
    before = copy.deepcopy(server.users)
    assert "It has 3 sites" in rotate(tmp_path, code=1)
    assert server.users == before
    assert session.load_session()["vek"] == TEST_VEK.hex()
    assert not (tmp_path / "new-kit.json").exists()
    assert_vault_reads()


def test_an_older_server_is_named_as_the_reason(server, user, tmp_path):
    server.fail["/auth/rotate-key"] = httpx.Response(404, json={"detail": "Not Found"})
    assert "This server cannot replace the vault key yet" in rotate(tmp_path, code=1)


@pytest.mark.parametrize("failure", [httpx.ReadTimeout("late"), httpx.Response(502, text="gateway")])
def test_a_lost_request_changes_nothing(server, user, tmp_path, failure):
    server.fail["/auth/rotate-key"] = failure
    output = rotate(tmp_path, code=1)
    assert "YOUR RECOVERY CODES" not in output
    # It may still finish later, so the message says how to find out.
    assert "still has the old vault key" in output and "backup verify" in output
    assert session.load_session()["vek"] == TEST_VEK.hex()
    assert_vault_reads()


@pytest.fixture
def answer_lost(server, monkeypatch):
    """The server does the swap and the connection drops before the answer arrives."""
    real = server._rotate_key

    def lost(user, body):
        real(user, body)
        raise httpx.ReadTimeout("late")

    monkeypatch.setattr(server, "_rotate_key", lost)


def test_a_lost_answer_is_looked_up(server, user, tmp_path, answer_lost):
    output = rotate(tmp_path)
    assert "YOUR RECOVERY CODES" in output
    assert session.load_session()["vek"] != TEST_VEK.hex()
    assert_vault_reads()
    kit = json.loads((tmp_path / "new-kit.json").read_text())
    assert kit["slot_id"] == user["slots"][-1]["slot_id"]


def test_a_kit_is_written_when_only_the_slot_cannot_be_looked_up(server, user, tmp_path, answer_lost):
    server.fail["/auth/key-envelope/status"] = httpx.Response(429, json={"detail": "slow down"})
    assert "YOUR RECOVERY CODES" in rotate(tmp_path)
    kit = json.loads((tmp_path / "new-kit.json").read_text())
    new_vek = bytes.fromhex(session.load_session()["vek"])
    assert vault_access.unlock_with_kit(_parsed(kit), NEW_PASSPHRASE).vek == new_vek


def test_a_swap_that_finishes_after_the_connection_dropped_is_noticed(
    server, user, tmp_path, monkeypatch
):
    real, pending = server._rotate_key, []

    def slow(user, body):
        pending.append(lambda: real(user, body))
        raise httpx.ReadTimeout("late")

    def finish(seconds):
        if seconds and pending:
            pending.pop()()

    monkeypatch.setattr(server, "_rotate_key", slow)
    monkeypatch.setattr("rotation.sleep", finish)
    assert "YOUR RECOVERY CODES" in rotate(tmp_path)
    assert_vault_reads()


def test_a_request_still_on_its_way_is_refused_before_the_old_key_is_believed(
    server, user, tmp_path, pauses
):
    server.fail["/auth/rotate-key"] = httpx.ReadTimeout("late")
    rotate(tmp_path, code=1)
    paths = [path for _method, path, _body in server.requests]
    after = paths[paths.index("/auth/rotate-key") + 1:]
    assert after[0] == "/auth/logout" and after.count("/auth/login") == 3
    assert pauses == [0, 5, 15]


def test_the_renewed_session_is_the_one_that_is_ended(server, user, tmp_path, monkeypatch):
    """The first try is refused as expired, the second one is lost."""
    tries = []

    def lost(_user, _body):
        tries.append(set(user["tokens"]))
        raise httpx.ReadTimeout("late")

    real = server.handle

    def expired_once(method, url, **kwargs):
        if url.endswith("/auth/rotate-key") and not tries:
            tries.append(None)
            return httpx.Response(401, json={"detail": "expired"})
        if url.endswith("/auth/logout"):
            tries.append(kwargs["headers"]["Authorization"].removeprefix("Bearer "))
        return real(method, url, **kwargs)

    monkeypatch.setattr(server, "_rotate_key", lost)
    monkeypatch.setattr(server, "handle", expired_once)
    rotate(tmp_path, code=1)
    _first, sent_with, ended = tries
    assert ended in sent_with


def test_a_session_renewed_while_reading_is_used_from_then_on(server, user):
    user["tokens"].clear()
    assert "can be re-encrypted" in run("rotate-key", "--dry-run")
    paths = [path for _method, path, _body in server.requests]
    assert paths.count("/auth/refresh") == 1


@pytest.mark.parametrize("lost", [False, True])
def test_a_session_that_cannot_be_stored_does_not_hide_the_codes(
    server, user, tmp_path, monkeypatch, lost
):
    real = server._rotate_key

    def swapped(user, body):
        answer = real(user, body)
        monkeypatch.setattr("session.save_session", _keychain_gone)
        if lost:
            raise httpx.ReadTimeout("late")
        return answer

    monkeypatch.setattr(server, "_rotate_key", swapped)
    output = rotate(tmp_path, code=1)
    assert "YOUR RECOVERY CODES" in output and "The vault key was replaced, but" in output
    codes = [word for word in output.split() if crypto_v2.is_v2_code(word)]
    new_vek = vault_access.sign_in("psam", PASSWORD).vek
    assert vault_access.unlock_with_code("psam", codes[0]).vek == new_vek != TEST_VEK
    kit = json.loads((tmp_path / "new-kit.json").read_text())
    assert vault_access.unlock_with_kit(_parsed(kit), NEW_PASSPHRASE).vek == new_vek


def _keychain_gone(**_values):
    raise keychain.KeychainUnavailable("The OS keychain is locked")


UNREADABLE = [
    httpx.Response(200, text="<html>"), httpx.Response(200, json={"detail": "ok"}),
    httpx.Response(200, json=["ok"]),
]


@pytest.mark.parametrize("answer", UNREADABLE)
def test_an_odd_answer_is_not_taken_for_a_yes(server, user, tmp_path, answer):
    server.fail["/auth/rotate-key"] = answer
    output = rotate(tmp_path, code=1)
    assert "YOUR RECOVERY CODES" not in output and "still has the old vault key" in output
    assert_vault_reads()


def test_a_login_changed_by_another_psamvault_stops_it(server, user):
    before = session.load_session()
    session.save_session(**{**before, "vek": "11" * 32})
    with pytest.raises(PsamVaultError, match="changed the login just now"):
        rotation.read_vault(before)


@pytest.mark.parametrize("answer", UNREADABLE)
def test_an_answer_that_cannot_be_read_is_looked_up(server, user, tmp_path, monkeypatch, answer):
    real = server.handle

    def garbled(method, url, **kwargs):
        right = real(method, url, **kwargs)
        return answer if url.endswith("/auth/rotate-key") else right

    monkeypatch.setattr(server, "handle", garbled)
    assert "YOUR RECOVERY CODES" in rotate(tmp_path)
    assert_vault_reads()


def test_an_answer_that_cannot_be_looked_up_is_not_called_a_failure(
    server, user, tmp_path, answer_lost
):
    server.fail["/auth/prelogin"] = httpx.ConnectError("down")
    output = rotate(tmp_path, code=1)
    assert "not known whether" in output and "backup verify" in output


def test_a_vault_too_big_for_one_request_is_refused(server, user, tmp_path, monkeypatch):
    monkeypatch.setattr("rotation.MAX_REQUEST_BYTES", 100)
    assert "too big" in rotate(tmp_path, code=1)
    assert not server.bodies("/auth/rotate-key")


def test_a_kit_that_cannot_be_written_does_not_hide_the_codes(server, user, tmp_path):
    (tmp_path / "new-kit.json").mkdir()
    output = rotate(tmp_path)
    assert "YOUR RECOVERY CODES" in output and "could not be written" in output


def test_an_account_on_the_old_encryption_logs_in_first(server, monkeypatch):
    server.add_user("psam", PASSWORD, version=1)
    monkeypatch.setattr("vault_access._upgrade", lambda _u, _p, _m, old: old)
    log_in()
    assert "psamvault login" in run("rotate-key", code=1)


def test_an_agent_may_check_but_not_do_it(server, user, monkeypatch):
    monkeypatch.setenv("PSAMVAULT_AGENT", "1")
    assert "blocked" in run("rotate-key", code=1)
    assert not server.requests
    run("rotate-key", "--dry-run")
