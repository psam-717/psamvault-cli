"""Account sign-in, sign-out, recovery, and restore for non-CLI callers.

The dashboard posts the password to this machine only. These functions do the
same wrapping the terminal commands do, then store the session in the OS
keychain. Callers must return the small status dict and nothing else: the
vault key, tokens, and passphrase never go back to the browser.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidTag

import api_client
from config import is_configured
from crypto import parse_kit
from entries import VAULT, open_row
from errors import NetworkError, PsamVaultError, SessionExpiredError
from session import clear_session, is_logged_in, load_session
import vault_access

_KIT_LIMIT = 256_000


class AccountFlowError(Exception):
    """A failure the user can act on. ``message`` is safe to show."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def password_problems(password: str) -> list[str]:
    """Same rules as signup, so a reset is never weaker than a new account."""
    problems = []
    if len(password) < 8:
        problems.append("at least 8 characters")
    if not any(character.isupper() for character in password):
        problems.append("at least one uppercase letter")
    if not any(character.isdigit() for character in password):
        problems.append("at least one digit")
    return problems


def _require_configured() -> None:
    if not is_configured():
        raise AccountFlowError(
            "psamvault is not configured on this machine. Run pv configure in the terminal, then try again."
        )


def _require_password(password: str, confirm: str | None = None) -> None:
    if confirm is not None and password != confirm:
        raise AccountFlowError("The passwords do not match.")
    problems = password_problems(password)
    if problems:
        raise AccountFlowError("Password must have: " + ", ".join(problems))


def _public_message(exc: BaseException) -> str:
    message = (getattr(exc, "message", None) or str(exc)).strip() or "Request failed"
    hint = getattr(exc, "hint", None)
    if hint and hint not in message:
        return f"{message}{'' if message[-1] in '.?!' else '.'} {hint}"
    return message


def _open_session(username: str, password: str) -> vault_access.SignIn:
    """Sign in with a password that was just set, and store the session."""
    try:
        signed_in = vault_access.sign_in(username, password)
    except SessionExpiredError as exc:
        raise AccountFlowError(
            "The password was changed, but signing in failed. Sign in with the new password."
        ) from exc
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    signed_in.save()
    return signed_in


def login_account(username: str, password: str) -> dict:
    """Sign in and return only what the page needs to render."""
    _require_configured()
    username = username.strip()
    if not username or not password:
        raise AccountFlowError("Username and password are required.")
    try:
        signed_in = vault_access.sign_in(username, password)
    except SessionExpiredError as exc:
        raise AccountFlowError(
            "Wrong username or password. On a new machine the login password is not enough. "
            "Restore with your backup passphrase or a recovery kit."
        ) from exc
    except NetworkError as exc:
        raise AccountFlowError(
            _public_message(exc) or "Could not reach the psamvault server."
        ) from exc
    except vault_access.WrongVaultKey as exc:
        raise AccountFlowError(
            "The server returned a vault key this password cannot open."
        ) from exc
    except PsamVaultError as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    signed_in.save()
    return {
        "username": username,
        "has_recovery_codes": bool(signed_in.result.get("has_recovery_codes")),
    }


def create_account(username: str, email: str, password: str, confirm: str) -> dict:
    """Make an account and sign in to it."""
    _require_configured()
    username, email = username.strip(), email.strip()
    if not username or "@" not in email:
        raise AccountFlowError("A username and an email address are required.")
    _require_password(password, confirm)
    try:
        vault_access.new_account(username, email, password)
    except (NetworkError, PsamVaultError) as exc:
        details = getattr(exc, "details", None)
        raise AccountFlowError(" ".join(details) if details else _public_message(exc)) from exc
    _open_session(username, password)
    return {"username": username, "has_recovery_codes": False}


def recover_account(username: str, recovery_code: str, new_password: str, confirm: str) -> dict:
    """Reset a forgotten login password with one recovery code, then sign in.

    The code is consumed. Other codes stay valid. Entries are not re-encrypted.
    """
    _require_configured()
    username = username.strip()
    recovery_code = recovery_code.strip()
    if not username or not recovery_code:
        raise AccountFlowError("Username and recovery code are required.")
    _require_password(new_password, confirm)
    try:
        unlocked = vault_access.unlock_with_code(username, recovery_code)
    except InvalidTag as exc:
        raise AccountFlowError("That recovery code is incorrect or has been tampered with.") from exc
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    try:
        reset = vault_access.set_new_password(unlocked, new_password)
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    _open_session(username, new_password)
    return {"username": username, "has_recovery_codes": bool(reset.get("remaining_codes"))}


def _unwrap_from_kit(kit_text: str, passphrase: str) -> tuple[vault_access.Unlocked, str | None]:
    if len(kit_text) > _KIT_LIMIT:
        raise AccountFlowError("That kit file is too large.")
    try:
        kit = parse_kit(kit_text)
    except ValueError as exc:
        raise AccountFlowError(str(exc)) from exc
    username = str(kit.get("account") or "").strip()
    account_kdf_salt = kit.get("account_kdf_salt")
    if not username or not account_kdf_salt:
        raise AccountFlowError(
            "This kit has no account salt. Restore with your username and backup passphrase instead."
        )
    slot_id = kit.get("slot_id")
    warning = None
    if slot_id:
        try:
            check = api_client.validate_key_envelope_slot(slot_id)
        except (SessionExpiredError, PsamVaultError, NetworkError):
            warning = "The kit could not be checked with the server. Continuing with the key inside the file."
        else:
            if check.get("exists") and check.get("revoked"):
                raise AccountFlowError(
                    "That kit was revoked. Use the current backup passphrase, or a kit from the latest backup."
                )
            if not check.get("exists"):
                warning = "This kit's slot is no longer on the server. Continuing because the file still holds the key."
    try:
        unlocked = vault_access.unlock_with_kit({**kit, "account": username}, passphrase)
    except Exception as exc:  # noqa: BLE001 - a bad passphrase is one error to the user
        raise AccountFlowError("That passphrase does not open this kit.") from exc
    return unlocked, warning


def _unwrap_from_slot(username: str, passphrase: str, old_backup: bool) -> vault_access.Unlocked:
    try:
        return vault_access.unlock_with_backup(username, passphrase, old=old_backup)
    except SessionExpiredError as exc:
        extra = "" if old_backup else (
            " If you made the backup before psamvault 0.9, run"
            " psamvault restore --old-backup in the terminal."
        )
        raise AccountFlowError(
            "That passphrase does not match a backup for this account. "
            "Check the username and passphrase, or restore from a kit file." + extra
        ) from exc
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    except InvalidTag as exc:
        raise AccountFlowError("The stored backup did not open with that passphrase.") from exc


def _prove_vault() -> str | None:
    """Decrypt one real entry. None means the restored key did not open the vault."""
    session = load_session()
    try:
        listing = api_client.list_vault_entries(session["access_token"], session["refresh_token"])
    except (PsamVaultError, NetworkError):
        return None
    entries = listing.get("entries") if isinstance(listing, dict) else listing
    if not entries:
        return "empty vault"
    site = entries[0].get("site_name") or ""
    try:
        entry = api_client.get_vault_entry(
            session["access_token"], session["refresh_token"], site
        )
        open_row(session, VAULT, entry, site)
    except Exception:  # noqa: BLE001 - any failure means this key is not the right one
        return None
    return site or None


def _store_codes(session: dict, vek: bytes, auth_key: str | None) -> list[str]:
    codes, stored = vault_access.make_codes(session, vek)
    api_client.generate_recovery_codes_api(
        access_token=session["access_token"], codes=stored, auth_key=auth_key
    )
    return codes


def restore_account(
    username: str,
    passphrase: str,
    new_password: str,
    confirm: str,
    kit_text: str | None = None,
    generate_codes: bool = False,
    replace_session: bool = False,
    old_backup: bool = False,
) -> dict:
    """Put a vault key back on this machine and sign in.

    A kit file supplies the account name. Without one, the server-side backup
    slot is opened with the username and backup passphrase. Entries stay as
    they are; only the login wrap is replaced.

    This function does not decide who may see recovery codes. When
    ``generate_codes`` is true the caller must already have passed the reveal
    gate, because this is where the codes are created and stored.
    """
    _require_configured()
    if is_logged_in() and not replace_session:
        raise AccountFlowError(
            "This machine already has a session. Sign out first, or confirm that restore should replace it."
        )
    if not passphrase:
        raise AccountFlowError("The backup passphrase is required.")
    _require_password(new_password, confirm)
    warning = None
    if kit_text and kit_text.strip():
        unlocked, warning = _unwrap_from_kit(kit_text, passphrase)
        username = unlocked.username
    else:
        username = username.strip()
        if not username:
            raise AccountFlowError("Username is required when you are not using a kit file.")
        unlocked = _unwrap_from_slot(username, passphrase, old_backup)
    try:
        vault_access.set_new_password(unlocked, new_password)
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    signed_in = _open_session(username, new_password)
    if unlocked.used_old_secret:
        old = (
            "That backup was made before psamvault 0.9, so its passphrase went to the server. "
            "Run psamvault backup rotate and choose a new passphrase."
        )
        warning = f"{warning} {old}" if warning else old
    proof = _prove_vault()
    if proof is None:
        warning = (
            "Access was restored, but an entry could not be decrypted with that key. "
            "Your entries were not changed. Try again with a different backup."
        )
    codes = None
    if generate_codes and proof is not None:
        try:
            codes = _store_codes(load_session(), signed_in.vek, signed_in.auth_key)
        except (NetworkError, PsamVaultError) as exc:
            extra = "Recovery codes were not stored. " + _public_message(exc)
            warning = f"{warning} {extra}".strip() if warning else extra
    return {
        "username": username,
        "has_recovery_codes": True,
        "proof": proof,
        "warning": warning,
        "recovery_codes": codes,
    }


def logout_account(access_token: str, refresh_token: str) -> None:
    """Revoke the server session, then wipe the local one even if the server is down."""
    try:
        api_client.logout(access_token, refresh_token)
    except Exception:  # noqa: BLE001 - local sign-out must still finish
        pass
    clear_session()


def remaining_recovery_codes(access_token: str) -> int:
    try:
        result = api_client.get_remaining_codes(access_token)
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
    return int(result.get("remaining_codes") or 0)


def issue_recovery_codes(password: str, session: dict) -> list[str]:
    """Replace every recovery code. The password proves this is the account owner.

    The new codes are returned once. They are not written to the dashboard cache.
    The caller must already have passed the reveal gate: this function generates
    and stores the codes, and it does not decide who may see them.

    The pepper is loaded here, the same way ``login_account`` loads it.
    ``configure`` stores that pepper in the OS keychain and does not export it.
    Deriving without that load raises ``PSAMVAULT_PEPPER is not set``.
    """
    _require_configured()
    if not password:
        raise AccountFlowError("Your login password is required to replace recovery codes.")
    try:
        vek, auth_key = vault_access.confirm_password(session, password)
    except InvalidTag as exc:
        raise AccountFlowError(
            "That password is incorrect. Recovery codes were not changed."
        ) from exc
    try:
        return _store_codes(session, vek, auth_key)
    except (NetworkError, PsamVaultError) as exc:
        raise AccountFlowError(_public_message(exc)) from exc
