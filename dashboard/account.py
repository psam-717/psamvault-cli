"""Login, recovery, backup, export and import, for someone who is signed in.

Files are written to the Desktop by this process, as in the terminal. The page gets the path, never
the contents. Each task asks for the login password, checks it here, and lets the server check what
was made from it.
"""

from __future__ import annotations

import hmac
import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from flask import jsonify, request

import api_client
import changelog
import crypto
import rotation
import vault_access
from account_flows import AccountFlowError, _public_message, _require_password
from command import backup_commands
from config import CONFIG_DIR
from dashboard import agents
from dashboard.api import (
    _auth_or_response, _body, _csrf_or_response, _error, _from_exception, _guard_reveal, _text, bp,
)
from dashboard.cache import CACHE, drop_auth, ensure_auth, forget_lists, fresh_auth
from dashboard.permissions import GUESSES, WrongPassword
from entries import API_KEY, NOTE, VAULT, on_v2, open_row, seal
from errors import ConflictError, NetworkError, NotFoundError, PsamVaultError, SessionExpiredError

IMPORT_LIMIT = 10_000_000
EXPORT_PASSPHRASE_MIN = 8
LOOK_FILE = CONFIG_DIR / "dashboard.json"
THEMES = ("A", "B", "C", "D")
LOOKS = ("dark", "light", "system")


def _task(action, gate: str | None = None):
    """Run one task and answer with what it returns."""
    _auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    if gate is not None:
        failure = _guard_reveal(gate)
        if failure is not None:
            return failure
    try:
        return jsonify(action(_body()))
    except (AccountFlowError, WrongPassword) as exc:
        return _error(exc.message, 400)
    except (PsamVaultError, SystemExit) as exc:
        return _from_exception(exc, "That did not work")
    except OSError as exc:
        return _error(f"The file could not be written: {exc}", 500)


def _passphrase(data: dict, minimum: int = crypto.BACKUP_PASSPHRASE_MIN_LENGTH) -> str:
    passphrase = _text(data, "passphrase")
    if passphrase != _text(data, "confirm"):
        raise AccountFlowError("The two passphrases do not match.")
    if len(passphrase) < minimum:
        raise AccountFlowError(f"Use at least {minimum} characters for the passphrase.")
    return passphrase


def _new_encryption(session: dict) -> None:
    if not on_v2(session):
        raise AccountFlowError(
            "Your account still uses the old encryption. Sign out and sign in again to move it."
        )


# ── The state of the account ──────────────────────────────────────────────────


def _account_parts(auth: dict) -> tuple[dict, dict, dict]:
    """Read the profile, remaining codes and backup slots together, not one after another."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        profile = pool.submit(api_client.me, auth["access_token"])
        remaining = pool.submit(api_client.get_remaining_codes, auth["access_token"])
        envelope = pool.submit(api_client.get_key_envelope_status, auth["access_token"], auth["refresh_token"])
        return profile.result(), remaining.result(), envelope.result()


@bp.get("/account")
def account():
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    try:
        profile, remaining, envelope = _account_parts(auth)
    except SessionExpiredError:
        # Two of these calls do not renew the login by themselves.
        try:
            auth = fresh_auth()
            profile, remaining, envelope = _account_parts(auth)
        except (Exception, SystemExit) as exc:
            return _from_exception(exc, "Could not read the account", 502)
    except (Exception, SystemExit) as exc:
        return _from_exception(exc, "Could not read the account", 502)
    codes = remaining.get("remaining_codes")
    slots = envelope["slots"]
    connected = agents.connections()
    version, news = next(iter(changelog.CHANGELOG.items()))
    return jsonify({
        "username": profile.get("username"),
        "email": profile.get("email"),
        "codes": codes,
        "backups": [
            {
                "id": slot["slot_id"],
                "created_at": slot.get("created_at"),
                "verified_at": slot.get("last_verified_at"),
                "old": bool(slot.get("needs_rotation")),
            }
            for slot in slots if not slot.get("revoked")
        ],
        "version": version,
        "news": news,
        "mcp_version": next((item.row.get("installed_version") for item in connected), None),
    })


# ── Password and vault key ────────────────────────────────────────────────────


@bp.post("/account/password")
def change_password():
    def run(data: dict) -> dict:
        password = _text(data, "password")
        _require_password(password, _text(data, "confirm"))
        session = fresh_auth()
        _new_encryption(session)
        vek, auth_key = GUESSES.check(session, _text(data, "current"))
        try:
            signed_in = vault_access.change_password(session, vek, auth_key, password)
        except NotFoundError as exc:
            raise AccountFlowError(
                "The psamvault server cannot change a password yet. Nothing was changed."
            ) from exc
        except NetworkError as exc:
            raise AccountFlowError(
                "The connection was lost, so the password may or may not have changed. "
                "Sign out, then sign in with the new one. If it is refused, the old one still works."
            ) from exc
        signed_in.save()
        drop_auth()
        return {"ok": True}

    return _task(run)


def _write_kit(username: str, slot_id: str | None, salt: str, fields: dict) -> str:
    kit = crypto.build_kit(account=username, slot_id=slot_id, account_kdf_salt=salt, **fields)
    return str(backup_commands._write_kit(kit, None))


@bp.post("/account/rotate-key")
def rotate_key():
    """The codes are in the answer whatever happens to the kit file: they exist nowhere else."""

    def run(data: dict) -> dict:
        passphrase = _passphrase(data)
        password = _text(data, "password")
        session = fresh_auth()
        _new_encryption(session)
        GUESSES.check(session, password)
        username = api_client.me(session["access_token"])["username"]
        vault = rotation.read_vault(session)
        prepared = rotation.prepare(session, username, password, passphrase, vault)
        done = rotation.swap(session, prepared, password)
        drop_auth()
        forget_lists()
        warnings = []
        kit = None
        try:
            kit = _write_kit(username, done.slot_id, session["kdf_salt"], prepared.kit_fields)
        except OSError as exc:
            warnings.append(
                f"The kit file could not be written ({exc}). The new passphrase works without it. "
                "Add a backup to get a kit file."
            )
        if not done.saved:
            warnings.append("This computer could not store the new login. Sign in again.")
        return {"codes": prepared.codes, "kit": kit, "items": len(vault), "warnings": warnings}

    return _task(run, gate="rotate-key")


# ── Backup ────────────────────────────────────────────────────────────────────


@bp.post("/account/backup")
def make_backup():
    """Add a backup, or with ``replace`` one that ends all the others."""

    def run(data: dict) -> dict:
        passphrase = _passphrase(data)
        session = fresh_auth()
        vek, auth_key = GUESSES.check(session, _text(data, "password"))
        slot, fields = vault_access.make_backup(session, vek, passphrase)
        store = (
            api_client.rotate_key_envelope if data.get("replace") is True
            else api_client.create_key_envelope
        )
        result = store(session["access_token"], session["refresh_token"], auth_key=auth_key, **slot)
        username = CACHE.username
        return {"kit": _write_kit(username, result["slot_id"], session["kdf_salt"], fields)}

    return _task(run)


@bp.post("/account/backup/check")
def check_backup():
    """Whether the passphrase opens the vault key in use, from the server or from a kit file."""

    def run(data: dict) -> dict:
        passphrase, kit_text = _text(data, "passphrase"), _text(data, "kit")
        session = fresh_auth()
        try:
            if kit_text.strip():
                kit = {"account_kdf_salt": None, **crypto.parse_kit(kit_text)}
                unlocked = vault_access.unlock_with_kit(kit, passphrase)
            else:
                unlocked = vault_access.unlock_with_backup(
                    api_client.me(session["access_token"])["username"], passphrase, old=not on_v2(session)
                )
        except (SessionExpiredError, InvalidTag) as exc:
            raise AccountFlowError("That passphrase does not open this backup.") from exc
        except (ValueError, KeyError) as exc:
            raise AccountFlowError("That is not a psamvault kit file.") from exc
        if not hmac.compare_digest(unlocked.vek, bytes.fromhex(session["vek"])):
            raise AccountFlowError(
                "This backup holds another vault key, so it cannot open your vault. Add a new backup."
            )
        return {"ok": True}

    return _task(run)


@bp.post("/account/backup/revoke")
def revoke_backup():
    def run(data: dict) -> dict:
        session = fresh_auth()
        _vek, auth_key = GUESSES.check(session, _text(data, "password"))
        result = api_client.revoke_key_envelope(
            session["access_token"], session["refresh_token"], _text(data, "id"), auth_key
        )
        return {"left": result.get("active_slots")}

    return _task(run)


# ── A copy of the vault ───────────────────────────────────────────────────────

# kind: (list in the file, read from the server, name in a row, fields in the file)
_KINDS = {
    VAULT: ("credentials", "export_vault", "site_name", ("username", "password", "notes", "login_url")),
    API_KEY: ("api_keys", "export_api_keys", "name", ("service", "api_key", "notes")),
    NOTE: ("notes", "export_notes", "title", ("category", "content")),
}


@bp.post("/account/export")
def export_vault():
    """The same encrypted file as ``psamvault export``. Plain text stays a terminal task."""

    def run(data: dict) -> dict:
        passphrase = _passphrase(data, EXPORT_PASSPHRASE_MIN)
        GUESSES.check(fresh_auth(), _text(data, "password"))
        content: dict = {"version": 1, "exported_at": datetime.now().isoformat(), "plaintext": False}
        skipped, count = [], 0
        for kind, (name, reader, title, fields) in _KINDS.items():
            session = ensure_auth()
            content[name] = []
            for row in getattr(api_client, reader)(session["access_token"], session["refresh_token"]):
                try:
                    plain = open_row(session, kind, row)
                except InvalidTag:
                    skipped.append(row[title])
                    continue
                content[name].append(
                    {title: row[title], **{key: plain[key] for key in fields if plain.get(key) is not None}}
                )
                count += 1
        folder = Path.home() / "Desktop"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"psamvault-backup-{datetime.now():%Y-%m-%d_%H%M%S}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(crypto.export_encrypt(content, passphrase))
        return {"file": str(path), "items": count, "skipped": skipped}

    return _task(run, gate="export")


def _read_export(text: str, passphrase: str) -> dict:
    if len(text) > IMPORT_LIMIT:
        raise AccountFlowError("That file is too large.")
    try:
        content = json.loads(text)
        if isinstance(content, dict) and {"salt", "iv", "data"} <= content.keys():
            content = crypto.export_decrypt(text, passphrase)
        elif not isinstance(content, dict) or not content.get("plaintext"):
            raise ValueError("no export")
    except InvalidTag as exc:
        raise AccountFlowError("That passphrase does not open this file.") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise AccountFlowError("That is not a psamvault export file.") from exc
    return content


def _add(session: dict, kind: str, name: str, fields: dict) -> None:
    sealed = seal(session, kind, name, fields)
    tokens = session["access_token"], session["refresh_token"]
    if kind == VAULT:
        api_client.add_vault_entry(*tokens, name, login_url=fields.get("login_url"), **sealed)
    elif kind == API_KEY:
        api_client.add_api_key_entry(*tokens, name, fields["service"], **sealed)
    else:
        api_client.add_note_entry(*tokens, name, fields.get("category") or None, **sealed)


@bp.post("/account/import")
def import_vault():
    """Items that are already saved stay as they are."""

    def run(data: dict) -> dict:
        content = _read_export(_text(data, "file"), _text(data, "passphrase"))
        fresh_auth()
        added, existing, failed = 0, 0, []
        try:
            for kind, (list_name, _reader, title, _fields) in _KINDS.items():
                for item in content.get(list_name) or []:
                    name = item.get(title) if isinstance(item, dict) else None
                    if not isinstance(name, str) or not name:
                        continue
                    try:
                        # Read each time: a renewed login replaces the tokens on the way.
                        _add(ensure_auth(), kind, name, {"notes": "", **item})
                        added += 1
                    except ConflictError:
                        existing += 1
                    except (NetworkError, SessionExpiredError):
                        raise
                    except (PsamVaultError, KeyError, TypeError, ValueError):
                        failed.append(name)
        except (NetworkError, SessionExpiredError) as exc:
            if not added:
                raise
            raise AccountFlowError(
                f"{added} items were imported, then it stopped: {_public_message(exc)}. "
                "Import the same file again to add the rest."
            ) from exc
        finally:
            forget_lists()
        return {"added": added, "existing": existing, "failed": failed}

    return _task(run)


# ── Opening a site ────────────────────────────────────────────────────────────

_OPEN_WAIT = 60


def _first_answer(process: subprocess.Popen, found: list, ready: threading.Event) -> None:
    """The JSON that ``open --json`` prints. The rest is read too, so the process never blocks."""
    text = ""
    for line in process.stdout:
        if found:
            continue
        text += line
        if line.startswith("}"):
            try:
                found.append(json.loads(text[text.index("{"):]))
                ready.set()
            except ValueError:
                pass
    ready.set()


@bp.post("/entries/<path:site_name>/open")
def open_site(site_name: str):
    """``psamvault open <site>``: a browser window that this page has no access to."""

    def run(_data: dict) -> dict:
        main = Path(__file__).resolve().parents[1] / "main.py"
        process = subprocess.Popen(  # pylint: disable=consider-using-with  # runs until the window closes
            [sys.executable, str(main), "open", "--json", "--", site_name],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace",
        )
        found: list = []
        ready = threading.Event()
        threading.Thread(target=_first_answer, args=(process, found, ready), daemon=True).start()
        if not ready.wait(_OPEN_WAIT):
            return {"ok": True, "hint": "The site is still loading. Look at the browser window."}
        result = found[0] if found else {}
        if result.get("success"):
            return {"ok": True, "hint": ""}
        problem = str(result.get("error_text") or "")
        if "playwright install" in problem or "Executable doesn't exist" in problem:
            raise AccountFlowError(
                f"The browser for this is not installed yet. Run in a terminal: {sys.executable} "
                "-m playwright install chromium"
            )
        if result.get("captcha_detected"):
            return {"ok": True, "hint": "The site asks for a CAPTCHA. Solve it in the browser window."}
        raise AccountFlowError(
            str(result.get("hint") or result.get("error") or "The browser window did not open.")
        )

    return _task(run)


# ── How the page looks ────────────────────────────────────────────────────────


def _look(data: object) -> dict:
    data = data if isinstance(data, dict) else {}
    pick = lambda key, allowed, default: data[key] if data.get(key) in allowed else default  # noqa: E731
    return {
        "mode": pick("mode", LOOKS, "dark"),
        "dark": pick("dark", THEMES, "B"),
        "light": pick("light", THEMES, "B"),
    }


@bp.get("/look")
def look():
    """Kept in a file, because the port of the page can change and the browser stores by port."""
    try:
        return jsonify(_look(json.loads(LOOK_FILE.read_text(encoding="utf-8"))))
    except (OSError, ValueError):
        return jsonify(_look(None))


@bp.put("/look")
def set_look():
    chosen = _look(request.get_json(silent=True))
    try:
        LOOK_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        LOOK_FILE.write_text(json.dumps(chosen), encoding="utf-8")
    except OSError as exc:
        return _error(f"The theme could not be saved: {exc}", 500)
    return jsonify(chosen)
