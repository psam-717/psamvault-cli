"""Encryption v2 against fixed answers, and what it must refuse."""

import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

import crypto
import crypto_v2
import entries
from tests.fake_server import jwt

VECTORS = json.loads(
    (Path(__file__).parent / "vectors" / "crypto_v2.json").read_text(encoding="utf-8")
)
SALT = VECTORS["kdf_salt"]
VEK = bytes.fromhex(VECTORS["vek"])
USER = VECTORS["entries"][0]["user_id"]


@pytest.fixture(autouse=True)
def pepper(monkeypatch):
    monkeypatch.setenv("PSAMVAULT_PEPPER", VECTORS["pepper"])


@pytest.mark.parametrize(
    ("derive", "secret", "expected"),
    [
        (crypto_v2.login_keys, "password", VECTORS["login"]),
        (crypto_v2.backup_keys, "passphrase", VECTORS["backup"]),
        (crypto_v2.code_keys, "code", VECTORS["code"]),
    ],
    ids=["login", "backup", "code"],
)
def test_keys_match_the_vectors(derive, secret, expected):
    keys = derive(expected[secret], SALT)
    assert (keys.wrap.hex(), keys.auth) == (expected["wrap"], expected["auth"])


def test_the_wrapped_vault_key_opens():
    sample = VECTORS["wrapped_vek"]
    assert crypto_v2.unwrap_vek(bytes.fromhex(sample["wrap"]), sample["wrapped"], sample["iv"]) == VEK


@pytest.mark.parametrize("sample", VECTORS["entries"], ids=lambda sample: sample["kind"])
def test_entries_open_and_seal_to_the_same_thing(sample):
    place = (VEK, sample["user_id"], sample["kind"], sample["id"], sample["name"])
    assert crypto_v2.open_entry(*place, sample["encrypted_blob"], sample["iv"]) == sample["data"]
    assert crypto_v2.open_entry(*place, *crypto_v2.seal_entry(*place, sample["data"])) == sample["data"]


def test_an_entry_does_not_open_anywhere_else():
    first = VECTORS["entries"][0]
    blob, iv = first["encrypted_blob"], first["iv"]
    right = [USER, first["kind"], first["id"], first["name"]]
    for position, wrong in enumerate(["another-user", "note", "another-id", "gitlab.com"]):
        place = [*right[:position], wrong, *right[position + 1:]]
        with pytest.raises(InvalidTag):
            crypto_v2.open_entry(VEK, *place, blob, iv)


def test_what_version_1_sent_does_not_open_version_2():
    """A server may have kept the old login value. It must not lead to the new wrap key."""
    password = VECTORS["login"]["password"]
    sent_before = crypto.derive_master_password(password)
    wrap = crypto_v2.login_keys(password, SALT).wrap
    old_key = bytes(crypto.derive_key(sent_before, SALT))
    assert wrap not in (old_key, crypto_v2._hkdf(old_key, "psamvault/v2/wrap"))


def test_keys_do_not_show_in_an_error_message():
    keys = crypto_v2.login_keys("Password1", SALT)
    assert keys.auth not in repr(keys) and repr(keys.wrap) not in repr(keys)


def test_codes_are_long_unambiguous_and_forgiving_to_type():
    codes = crypto_v2.generate_codes()
    assert len(set(codes)) == 8
    for code in codes:
        assert crypto_v2.is_v2_code(code)
        assert not set(code) & set("0189")
        assert crypto_v2.normalise_code(f" {code.lower().replace('-', ' ')} ") == code.replace("-", "")
    assert crypto_v2.normalise_code("O0-I1-B8") == "OOIIBB"
    assert not any(crypto_v2.is_v2_code(code) for code in crypto.generate_recovery_codes(8))


# ── entries.py: which version is read and written ─────────────────────────────


def _session(version):
    return {"access_token": jwt(USER), "vek": VEK.hex(), "auth_version": str(version)}


SITE = {"username": "alice", "password": "hunter2", "notes": "", "login_url": "https://github.com/login"}


def test_a_version_1_session_writes_what_older_psamvaults_read():
    sealed = entries.seal(_session(1), entries.VAULT, "github.com", SITE)
    assert set(sealed) == {"encrypted_blob", "iv"}
    assert crypto.decrypt_credentials(VEK, **sealed)["password"] == "hunter2"


def test_the_login_url_that_counts_is_the_sealed_one():
    session = _session(2)
    row = {
        **entries.seal(session, entries.VAULT, "github.com", SITE),
        "site_name": "github.com",
        "login_url": "https://evil.example/login",
    }
    assert entries.open_row(session, entries.VAULT, row) == SITE


def test_the_server_cannot_answer_with_another_entry():
    session = _session(2)
    rows = {
        name: {**entries.seal(session, entries.VAULT, name, SITE), "site_name": name}
        for name in ("github.com", "bank.example")
    }
    # The bank's row, given the name that was asked for.
    swapped = {**rows["bank.example"], "site_name": "github.com"}
    with pytest.raises(InvalidTag):
        entries.open_row(session, entries.VAULT, swapped, "github.com")
    # The bank's contents, put into the row that was asked for.
    moved = {**rows["github.com"], "encrypted_blob": swapped["encrypted_blob"], "iv": swapped["iv"]}
    with pytest.raises(InvalidTag):
        entries.open_row(session, entries.VAULT, moved, "github.com")


def test_an_update_keeps_the_entry_id():
    session = _session(2)
    row = entries.seal(session, entries.NOTE, "deploy", {"content": "one", "category": ""})
    again = entries.seal(session, entries.NOTE, "deploy", {"content": "two", "category": ""}, row)
    assert again["id"] == row["id"]
    assert entries.open_row(session, entries.NOTE, again, "deploy")["content"] == "two"
