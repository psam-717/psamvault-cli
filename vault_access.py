"""Signing in, moving an account to encryption v2, and getting back in with a backup or a code.

The terminal commands and the dashboard both use this, so the password never takes a different path
to the server depending on where it was typed. Nothing here prints.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag

import api_client
import config
import crypto
import crypto_v2
import entries
import session as session_store
from errors import NotFoundError, PsamVaultError


class WrongVaultKey(PsamVaultError):
    """The server accepted the login and then returned a vault key this password cannot open."""


class DowngradeRefused(PsamVaultError):
    """The server asks for the old login on an account this machine has used with the new one."""


@dataclass
class SignIn:
    """A finished sign-in. ``auth_key`` proves the password again for a destructive request.

    It is None after a version 1 login, and only then.
    """

    result: dict = field(repr=False)
    vek: bytes = field(repr=False)
    auth_key: str | None = field(repr=False, default=None)
    upgraded: bool = False
    upgrade_failed: str | None = None

    def save(self) -> None:
        session_store.save_session(
            access_token=self.result["access_token"],
            refresh_token=self.result["refresh_token"],
            kdf_salt=self.result["kdf_salt"],
            vek=self.vek.hex(),
            encrypted_vek=self.result["encrypted_vek"],
            vek_iv=self.result["vek_iv"],
            # From the login that was used, not from what the server says about it. Otherwise a server
            # could have new entries stored without binding them to their place.
            auth_version=1 if self.auth_key is None else 2,
        )


def _prelogin(username: str) -> dict | None:
    """The account's salt and version. None from a server that predates encryption v2."""
    try:
        return api_client.prelogin(username)
    except NotFoundError:
        return None


def _open_vek(wrap: bytes, result: dict) -> bytes:
    try:
        with _damaged_is_wrong():
            return crypto_v2.unwrap_vek(wrap, result["encrypted_vek"], result["vek_iv"])
    except InvalidTag as exc:
        raise WrongVaultKey("The server returned a vault key this password cannot open") from exc


def sign_in(username: str, password: str) -> SignIn:
    """Log in, and move the account to version 2 if it is not there yet.

    The upgrade is the last time a version 1 value is sent. If it fails, the version 1 sign-in still
    stands and the next one tries again.
    """
    known = _prelogin(username)
    if known is not None and known["auth_version"] == 2:
        return _sign_in_v2(username, password, known["kdf_salt"])
    if session_store.has_used_v2(username):
        raise DowngradeRefused(
            "The server asked for this account's old login, which this machine no longer sends",
            hint="Check PSAMVAULT_API_URL. If you deleted the account and made it again with an "
            "older psamvault, delete ~/.psamvault/v2_accounts.json",
        )

    master = crypto.derive_master_password(password)
    result = api_client.login(username, login_password=master)
    vek = _open_vek(bytes(crypto.derive_key(master, result["kdf_salt"])), result)
    if known is None:
        return SignIn(result, vek)
    return _upgrade(username, password, master, SignIn(result, vek))


def _sign_in_v2(username: str, password: str, kdf_salt: str) -> SignIn:
    keys = crypto_v2.login_keys(password, kdf_salt)
    result = api_client.login(username, auth_key=keys.auth)
    vek = _open_vek(keys.wrap, result)
    session_store.remember_v2(username)
    return SignIn(result, vek, keys.auth)


def _upgrade(username: str, password: str, master: str, old: SignIn) -> SignIn:
    keys = crypto_v2.login_keys(password, old.result["kdf_salt"])
    wrapped, iv = crypto_v2.wrap_vek(keys.wrap, old.vek)
    try:
        result = api_client.upgrade_account(
            old.result["access_token"],
            login_password=master,
            auth_key=keys.auth,
            encrypted_vek=wrapped,
            vek_iv=iv,
        )
    except PsamVaultError as exc:
        # The answer may have been lost after the server did it, or another machine was first.
        # The version 1 session is gone then, so ask what the account is now.
        try:
            now = _prelogin(username)
            if now is not None and now["auth_version"] == 2:
                return _sign_in_v2(username, password, now["kdf_salt"])
        except PsamVaultError:
            pass
        old.upgrade_failed = exc.message
        return old
    session_store.remember_v2(username)
    return SignIn(result, _open_vek(keys.wrap, result), keys.auth, upgraded=True)


def new_account(username: str, email: str, password: str) -> tuple[dict, bytes, str]:
    """Sign up on version 2. Returns the server's answer, the vault key and the auth key."""
    kdf_salt = os.urandom(32).hex()
    vek = crypto.generate_vek()
    keys = crypto_v2.login_keys(password, kdf_salt)
    wrapped, iv = crypto_v2.wrap_vek(keys.wrap, vek)
    result = api_client.signup(
        username, email, auth_key=keys.auth, kdf_salt=kdf_salt, encrypted_vek=wrapped, vek_iv=iv
    )
    session_store.remember_v2(username)
    return result, vek, keys.auth


def confirm_password(session: dict, password: str) -> tuple[bytes, str | None]:
    """``(vault key, auth key)`` for the signed-in account. Raises InvalidTag on a wrong password.

    The auth key is None on version 1, where the server does not ask for the login again.
    """
    # The pepper is in the keychain, and a command that never needed it has not loaded it.
    config.load_config()
    if entries.on_v2(session):
        keys = crypto_v2.login_keys(password, session["kdf_salt"])
        return (
            crypto_v2.unwrap_vek(keys.wrap, session["encrypted_vek"], session["vek_iv"]),
            keys.auth,
        )
    master = crypto.derive_master_password(password)
    key = crypto.derive_key(master, session["kdf_salt"])
    return bytes(crypto.decrypt_vek(key, session["encrypted_vek"], session["vek_iv"])), None


def change_password(session: dict, vek: bytes, auth_key: str, password: str) -> SignIn:
    """Replace the login password while signed in. The vault key and the entries stay the same.

    ``vek`` and ``auth_key`` come from :func:`confirm_password`. The server ends every session, so
    save the one this returns.
    """
    keys = crypto_v2.login_keys(password, session["kdf_salt"])
    wrapped, iv = crypto_v2.wrap_vek(keys.wrap, vek)
    result = api_client.change_password(
        session["access_token"],
        session["refresh_token"],
        auth_key=auth_key,
        new_auth_key=keys.auth,
        new_encrypted_vek=wrapped,
        new_vek_iv=iv,
    )
    return SignIn(result, vek, keys.auth)


# ── Getting back in without the password ──────────────────────────────────────


@dataclass
class Unlocked:
    """A vault key opened with something other than the password.

    ``proof`` is what the server wants to see before it stores a new login.
    """

    username: str
    vek: bytes = field(repr=False)
    kdf_salt: str
    proof: dict = field(repr=False)
    slot_id: str | None = None
    with_code: bool = False

    @property
    def used_old_secret(self) -> bool:
        """The backup passphrase or the code itself went to the server."""
        return "auth" not in self.proof


class NotACode(PsamVaultError):
    """What was typed is no recovery code of either version, so it is not sent anywhere."""


@contextmanager
def _damaged_is_wrong():
    """A stored wrap that is not even hex opens as little as one for another secret."""
    try:
        yield
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidTag from exc


def _account_salt(username: str) -> str:
    known = _prelogin(username)
    if known is None:
        raise NotFoundError("This server does not know the new backups and recovery codes")
    return known["kdf_salt"]


def unlock_with_code(username: str, code: str) -> Unlocked:
    """Open the vault key with a recovery code. Raises InvalidTag if the server's copy is damaged.

    Only a code that is itself version 1 is sent as it is. A server cannot ask for that.
    """
    if crypto_v2.is_v2_code(code):
        keys = crypto_v2.code_keys(code, _account_salt(username))
        found = api_client.recover_with_code(username, auth=keys.auth)
        with _damaged_is_wrong():
            vek = crypto_v2.unwrap_vek(keys.wrap, found["encrypted_master"], found["iv"])
        return Unlocked(username, vek, found["kdf_salt"], {"auth": keys.auth}, with_code=True)
    if not crypto_v2.is_v1_code(code):
        raise NotACode(
            "That is not a whole recovery code",
            hint="A code has 26 letters and digits, or 12 if you made it before psamvault 0.9",
        )
    found = api_client.recover_with_code(username, recovery_code=code)
    with _damaged_is_wrong():
        vek_hex = crypto.decrypt_master_with_code(
            recovery_code=code,
            encrypted_master=found["encrypted_master"],
            iv=found["iv"],
            salt=found["code_kdf_salt"],
        )
        vek = bytes.fromhex(vek_hex)
    return Unlocked(username, vek, found["kdf_salt"], {"recovery_code": code}, with_code=True)


def unlock_with_backup(username: str, passphrase: str, *, old: bool = False) -> Unlocked:
    """Open the vault key with the server's backup slot.

    ``old`` sends the passphrase itself, which a slot made before 0.9 needs. It is the person's
    choice and never an answer to what the server said, or a dishonest one could ask for it.
    """
    if old:
        found = api_client.begin_key_envelope_restore(username, passphrase=passphrase)
        with _damaged_is_wrong():
            vek = crypto.unwrap_vek_with_passphrase(
                passphrase, found["wrapped_vek"], found["iv"], found["kdf_salt"]
            )
        proof = {"passphrase": passphrase}
    else:
        keys = crypto_v2.backup_keys(passphrase, _account_salt(username))
        found = api_client.begin_key_envelope_restore(username, auth=keys.auth)
        with _damaged_is_wrong():
            vek = crypto_v2.unwrap_vek(keys.wrap, found["wrapped_vek"], found["iv"])
        proof = {"auth": keys.auth}
    return Unlocked(username, vek, found["account_kdf_salt"], proof, found.get("slot_id"))


def unlock_with_kit(kit: dict, passphrase: str) -> Unlocked:
    """Open the vault key inside a kit file, without the server. Raises InvalidTag."""
    username, salt = kit["account"], kit["account_kdf_salt"]
    if kit["format"] == 2:
        keys = crypto_v2.backup_keys(passphrase, salt)
        vek = crypto_v2.unwrap_vek(keys.wrap, kit["wrapped_vek"], kit["iv"])
        return Unlocked(username, vek, salt, {"auth": keys.auth}, kit.get("slot_id"))
    vek = crypto.unwrap_vek_with_passphrase(
        passphrase,
        kit["wrapped_vek"],
        kit["iv"],
        kit["kdf"]["salt"],
        iterations=kit["kdf"].get("iterations", 600_000),
    )
    return Unlocked(username, vek, salt, {"passphrase": passphrase}, kit.get("slot_id"))


def set_new_password(unlocked: Unlocked, password: str) -> dict:
    """Store a new version 2 login for the account and wrap the same vault key with it.

    Sign in afterwards with :func:`sign_in`.
    """
    keys = crypto_v2.login_keys(password, unlocked.kdf_salt)
    wrapped, iv = crypto_v2.wrap_vek(keys.wrap, unlocked.vek)
    new_login = {"new_auth_key": keys.auth, "new_encrypted_vek": wrapped, "new_vek_iv": iv}
    if unlocked.with_code:
        return api_client.reset_password_api(unlocked.username, **unlocked.proof, **new_login)
    return api_client.restore_vault_key(
        unlocked.username, slot_id=unlocked.slot_id, **unlocked.proof, **new_login
    )


# ── Making new backups and codes ──────────────────────────────────────────────


def make_backup(session: dict, vek: bytes, passphrase: str) -> tuple[dict, dict]:
    """``(what to store on the server, the key fields of a kit file)``"""
    if entries.on_v2(session):
        keys = crypto_v2.backup_keys(passphrase, session["kdf_salt"])
        wrapped, iv = crypto_v2.wrap_vek(keys.wrap, vek)
        slot = {"passphrase_hash": crypto.hash_passphrase(keys.auth), "wrapped_vek": wrapped, "iv": iv}
        return slot, {"wrapped_vek": wrapped, "iv": iv, "salt": session["kdf_salt"], "version": 2}
    wrapped, iv, salt = crypto.wrap_vek_with_passphrase(passphrase, vek)
    slot = {
        "passphrase_hash": crypto.hash_passphrase(passphrase),
        "wrapped_vek": wrapped,
        "iv": iv,
        "kdf_salt": salt,
    }
    return slot, {"wrapped_vek": wrapped, "iv": iv, "salt": salt, "version": 1}


def make_codes(session: dict, vek: bytes, count: int = 8) -> tuple[list[str], list[dict]]:
    """``(the codes to show once, what to store on the server)``"""
    if not entries.on_v2(session):
        codes = crypto.generate_recovery_codes(count)
        stored = []
        for code in codes:
            wrapped, iv, salt = crypto.encrypt_master_with_code(code, vek.hex())
            stored.append({
                "code_hash": crypto.hash_recovery_code(code),
                "encrypted_master": wrapped,
                "iv": iv,
                "kdf_salt": salt,
            })
        return codes, stored
    codes = crypto_v2.generate_codes(count)
    stored = []
    for code in codes:
        keys = crypto_v2.code_keys(code, session["kdf_salt"])
        wrapped, iv = crypto_v2.wrap_vek(keys.wrap, vek)
        stored.append({
            "code_hash": crypto.hash_recovery_code(keys.auth),
            "encrypted_master": wrapped,
            "iv": iv,
        })
    return codes, stored
