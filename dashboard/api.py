"""JSON API for the local dashboard.

The browser never receives the VEK. Lists and detail GETs carry names, hints
and a ``has_notes`` flag. They do not carry notes text. Passwords and API keys
are returned from the reveal POST. Notes are returned from the notes POST.
Recovery codes are returned from the issue and restore POSTs when a new set
is created. All of those go through ``require_reveal``, and the recovery-code
calls happen before anything is generated, stored, or restored.
"""

from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor

from flask import Blueprint, jsonify, request

import account_flows
import api_client
from api_key_names import entry_name_error, parse_api_key_name
from dashboard.cache import (
    BROWSER_COOKIE,
    CACHE,
    browser_cookie_ok,
    describe_failure,
    ensure_auth,
    load_api_keys,
    load_entries,
    mark_notes_revealed,
    notes_were_revealed,
    remember_api_keys,
    remember_entries,
)
import policy_cleanup
import reveal_gate
import session as session_store
from entries import API_KEY, VAULT, open_row, seal
from errors import NotFoundError, RevealBlockedError

bp = Blueprint("dashboard_api", __name__, url_prefix="/api")

_FORBIDDEN_SITE_CHARS = set('\\/"\'' " <>|?*&#%")


def origins_for_port(port: int) -> set[str]:
    """Origins for the port this process actually bound."""
    return {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
    }


_ALLOWED_ORIGINS = origins_for_port(8500)


def configure_listen_port(port: int) -> None:
    """Point the Origin allow-list at the port Waitress is about to bind."""
    global _ALLOWED_ORIGINS
    _ALLOWED_ORIGINS = origins_for_port(port)


def _error(message: str, status: int):
    return jsonify({"error": message}), status


def _from_exception(exc: BaseException, fallback: str, status: int = 400):
    """Turn a failure into JSON. Session failures include the CLI commands."""
    message, recovery = describe_failure(exc)
    if recovery:
        return jsonify({"error": message, "recovery": recovery}), 401
    text = message or fallback
    code = 404 if type(exc).__name__ == "NotFoundError" else status
    return _error(text, code)


def _masked(exc: BaseException, fallback: str):
    """Hide decrypt and lookup failures. Session expiry still tells the user what to run."""
    message, recovery = describe_failure(exc)
    if recovery:
        return jsonify({"error": message, "recovery": recovery}), 401
    if type(exc).__name__ == "NotFoundError":
        return _error(str(exc) or fallback, 404)
    return _error(fallback, 404)


def _validate_site_name(site: str) -> str | None:
    if not site.strip():
        return "Site name cannot be blank"
    found = [char for char in site if char in _FORBIDDEN_SITE_CHARS]
    if found:
        unique = "".join(dict.fromkeys(found))
        chars = " ".join(repr(char) for char in unique)
        return f"Site name contains invalid character(s): {chars}"
    return None


def _validate_login_url(url: str) -> str | None:
    if url and not url.startswith(("http://", "https://")):
        return "Login URL must start with http:// or https://"
    return None


def _validate_password(password: str) -> str | None:
    errors = []
    if len(password) < 8:
        errors.append("at least 8 characters")
    if not any(char.isupper() for char in password):
        errors.append("at least one uppercase letter")
    if not any(char.isdigit() for char in password):
        errors.append("at least one digit")
    if errors:
        return "Password must have: " + ", ".join(errors)
    return None


def _nonempty_notes(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _with_details(row: dict, session: dict, kind: str) -> dict:
    """The row, with ``has_notes`` and for a site ``username`` read from the encrypted part.

    The notes themselves are not returned. A row already stripped for the browser keeps what it was
    stored with, and a ciphertext row is decrypted here so the list never has to carry the blob.
    """
    if not row.get("encrypted_blob") or not row.get("iv"):
        return {**row, "username": row.get("username_hint")}
    try:
        plain = open_row(session, kind, row)
    except Exception:
        return {**row, "has_notes": False}
    return {
        **row,
        "has_notes": _nonempty_notes(plain.get("notes") or ""),
        "username": plain.get("username"),
        "login_url": plain.get("login_url"),
    }


def _public_entry(row: dict) -> dict:
    return {
        "site_name": row.get("site_name") or "",
        "username_hint": row.get("username") or "—",
        "updated_at": (row.get("updated_at") or "")[:10],
        "login_url": row.get("login_url") or "",
        "has_notes": bool(row.get("has_notes")),
    }


def _public_key(row: dict) -> dict:
    parsed = parse_api_key_name(row.get("name") or "")
    return {
        "name": parsed["name"],
        "service_hint": row.get("service_hint") or "—",
        "updated_at": (row.get("updated_at") or "")[:10],
        "project": parsed["display_project"],
        "key_name": parsed["key_name"],
        "source": parsed["source"],
        "stale": parsed["stale"],
        "has_notes": bool(row.get("has_notes")),
    }


def _auth_or_response():
    auth = ensure_auth()
    if auth is None:
        return None, _error("not_logged_in", 401)
    return auth, None


def _csrf_or_response():
    auth, failure = _auth_or_response()
    if failure is not None:
        return None, failure
    origin = request.headers.get("Origin")
    if origin and origin not in _ALLOWED_ORIGINS:
        return None, _error("Bad origin", 403)
    sent = request.headers.get("X-CSRF-Token", "")
    if not sent or not secrets.compare_digest(sent, CACHE.csrf_token):
        return None, _error("Missing or invalid CSRF token", 403)
    return auth, None


def _tokens(auth: dict) -> tuple[str, str]:
    return auth["access_token"], auth["refresh_token"]


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _text(data: dict, key: str) -> str:
    value = data.get(key)
    return value if isinstance(value, str) else ""


def _browser_origin_or_response():
    """Reject a password post whose Origin is not this dashboard."""
    origin = request.headers.get("Origin")
    if origin not in _ALLOWED_ORIGINS:
        return _error("Bad origin", 403)
    return None


def _guard_reveal(action: str, entry: str | None = None):
    """The same gate the CLI uses, for the process that started the dashboard.

    ``entry`` is None for a reveal that is not one vault entry. Recovery codes
    pass None so an approval token for a site, key, or note cannot cover them.
    """
    try:
        reveal_gate.require_reveal(action=action, entry=entry, verdict=CACHE.caller)
    except RevealBlockedError as exc:
        return jsonify({"error": exc.message, "details": list(exc.details), "hint": exc.hint}), 403
    return None


def _account_status(action):
    """Run an account flow and return its status dict. Secrets stay in the flow."""
    failure = _browser_origin_or_response()
    if failure is not None:
        return failure
    try:
        payload = action()
    except account_flows.AccountFlowError as exc:
        return _error(exc.message, 400)
    CACHE.reset()
    return jsonify({"ok": True, **payload})


@bp.before_request
def _require_browser_session():
    """Every API route needs the launch-token cookie and a dashboard Origin.

    A same-origin GET from Chrome does not send Origin. That request is
    allowed: the Host allow-list already ran, and the cookie is
    SameSite=Strict so a cross-site page does not get to attach it. A POST
    always carries Origin, and a missing or foreign one is rejected. The
    cookie is the browser session minted by POST /session. It is not a vault
    login.
    """
    origin = request.headers.get("Origin")
    browser_get = origin is None and request.method in {"GET", "HEAD"}
    if not browser_get and origin not in _ALLOWED_ORIGINS:
        return _error("Bad origin", 403)
    if not browser_cookie_ok(request.cookies.get(BROWSER_COOKIE)):
        return _error("dashboard_session_required", 401)
    return None


@bp.after_request
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.get("/bootstrap")
def bootstrap():
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    refresh = request.args.get("refresh") == "1"
    with ThreadPoolExecutor(max_workers=2) as pool:
        entry_future = pool.submit(load_entries, refresh)
        key_future = pool.submit(load_api_keys, refresh)
        raw_entries, entries_error = entry_future.result()
        raw_keys, keys_error = key_future.result()
    entries = (
        [_public_entry(_with_details(row, auth, VAULT)) for row in raw_entries]
        if raw_entries is not None
        else None
    )
    api_keys = (
        [_public_key(_with_details(row, auth, API_KEY)) for row in raw_keys]
        if raw_keys is not None
        else None
    )
    # Publish the stripped rows so later mutations update what the browser sees.
    if entries is not None:
        remember_entries(entries)
    if api_keys is not None:
        remember_api_keys(api_keys)
    return jsonify(
        {
            "username": CACHE.username,
            "csrf_token": CACHE.csrf_token,
            "entries": entries,
            "api_keys": api_keys,
            "entries_error": entries_error,
            "entries_recovery": CACHE.entries_recovery,
            "api_keys_error": keys_error,
            "api_keys_recovery": CACHE.api_keys_recovery,
        }
    )


@bp.post("/logout")
def logout():
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    # Revoke the refresh token on the server first. A network failure still
    # clears this machine, matching `pv logout`.
    account_flows.logout_account(auth["access_token"], auth["refresh_token"])
    CACHE.reset()
    return jsonify({"ok": True})


@bp.post("/auth/login")
def auth_login():
    data = _body()
    return _account_status(lambda: account_flows.login_account(_text(data, "username"), _text(data, "password")))


@bp.post("/auth/signup")
def auth_signup():
    data = _body()
    return _account_status(
        lambda: account_flows.create_account(
            _text(data, "username"),
            _text(data, "email"),
            _text(data, "password"),
            _text(data, "confirm"),
        )
    )


@bp.post("/auth/recover")
def auth_recover():
    data = _body()
    return _account_status(
        lambda: account_flows.recover_account(
            _text(data, "username"),
            _text(data, "recovery_code"),
            _text(data, "new_password"),
            _text(data, "confirm"),
        )
    )


@bp.post("/auth/restore")
def auth_restore():
    data = _body()
    generate_codes = data.get("generate_codes") is True
    # Only a restore that will show codes is a reveal. Refuse before
    # restore_account runs, so an agent is not left with a new password and
    # no codes. The same action name the CLI writes.
    if generate_codes:
        failure = _browser_origin_or_response()
        if failure is not None:
            return failure
        blocked = _guard_reveal("restore-codes")
        if blocked is not None:
            return blocked
    return _account_status(
        lambda: account_flows.restore_account(
            _text(data, "username"),
            _text(data, "passphrase"),
            _text(data, "new_password"),
            _text(data, "confirm"),
            kit_text=_text(data, "kit"),
            generate_codes=generate_codes,
            replace_session=data.get("replace_session") is True,
        )
    )


@bp.get("/auth/recovery-codes")
def auth_recovery_codes():
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    try:
        remaining = account_flows.remaining_recovery_codes(auth["access_token"])
    except account_flows.AccountFlowError as exc:
        return _error(exc.message, 400)
    return jsonify({"remaining": remaining})


@bp.post("/auth/recovery-codes")
def auth_issue_recovery_codes():
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    # Before the password check and before the call that replaces the set.
    # A refusal after that call would store codes this caller must not see.
    blocked = _guard_reveal("generate-codes")
    if blocked is not None:
        return blocked
    try:
        codes = account_flows.issue_recovery_codes(_text(_body(), "password"), auth)
    except account_flows.AccountFlowError as exc:
        return _error(exc.message, 400)
    except KeyError:
        return _error("The saved session is missing data. Sign in again.", 400)
    return jsonify({"codes": codes})


@bp.get("/entries/<path:site_name>")
def entry_detail(site_name: str):
    """Edit form payload. The password stays on the server."""
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_vault_entry(token, refresh, site_name)
        plain = open_row(auth, VAULT, data, site_name)
    except (NotFoundError, Exception, SystemExit) as exc:
        if type(exc).__name__ == "NotFoundError":
            return _error(str(exc) or "Entry not found", 404)
        message, recovery = describe_failure(exc)
        if recovery:
            return jsonify({"error": message, "recovery": recovery}), 401
        return _error("Entry not found", 404)
    return jsonify(
        {
            "site_name": data.get("site_name", site_name),
            "username": plain.get("username", ""),
            "login_url": plain.get("login_url") or "",
            "has_notes": _nonempty_notes(plain.get("notes") or ""),
        }
    )


@bp.post("/entries/<path:site_name>/reveal")
def entry_reveal(site_name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_vault_entry(token, refresh, site_name)
        plain = open_row(auth, VAULT, data, site_name)
    except (NotFoundError, Exception, SystemExit) as exc:
        message, recovery = describe_failure(exc)
        if recovery:
            return jsonify({"error": message, "recovery": recovery}), 401
        return _error("Entry not found", 404)
    blocked = _guard_reveal("get", site_name)
    if blocked is not None:
        return blocked
    fields = _body().get("fields") or ["password"]
    allowed = {"password"}
    payload = {name: plain.get(name, "") for name in fields if name in allowed}
    return jsonify(payload)


@bp.post("/entries/<path:site_name>/notes")
def entry_notes(site_name: str):
    """Notes text. Separate from the password reveal, and gated the same way."""
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_vault_entry(token, refresh, site_name)
        plain = open_row(auth, VAULT, data, site_name)
    except (NotFoundError, Exception, SystemExit) as exc:
        message, recovery = describe_failure(exc)
        if recovery:
            return jsonify({"error": message, "recovery": recovery}), 401
        return _error("Entry not found", 404)
    blocked = _guard_reveal("get", site_name)
    if blocked is not None:
        return blocked
    mark_notes_revealed("entry", site_name)
    return jsonify({"notes": plain.get("notes") or ""})


@bp.post("/entries")
def entry_add():
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    body = _body()
    site_name = (body.get("site_name") or "").strip()
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    notes = body.get("notes") or ""
    login_url = (body.get("login_url") or "").strip()

    error = _validate_site_name(site_name) or (None if password else "Password is required")
    error = error or _validate_password(password) or _validate_login_url(login_url)
    if error:
        return _error(error, 400)

    token, refresh = _tokens(auth)
    fields = {
        "username": username, "password": password, "notes": notes, "login_url": login_url or None
    }
    try:
        api_client.add_vault_entry(
            token,
            refresh,
            site_name,
            login_url=login_url or None,
            **seal(auth, VAULT, site_name, fields),
        )
    except Exception as exc:
        return _from_exception(exc, "Failed to save")

    row = _public_entry(
        {
            "site_name": site_name,
            "username": username,
            "login_url": login_url,
            "updated_at": "",
            "has_notes": _nonempty_notes(notes),
        }
    )
    current = list(CACHE.entries or [])
    current = [item for item in current if item.get("site_name") != site_name]
    current.append(row)
    remember_entries(current)
    return jsonify(row), 201


@bp.patch("/entries/<path:site_name>")
def entry_update(site_name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_vault_entry(token, refresh, site_name)
        current = open_row(auth, VAULT, data, site_name)
    except (NotFoundError, Exception, SystemExit) as exc:
        return _masked(exc, "Entry not found")

    body = _body()
    username = (body.get("username") or "").strip() or current.get("username", "")
    password = body.get("password") or current.get("password", "")
    # Notes that were never revealed stay as they are, even if the body sends
    # an empty string. The edit form omits the field until Reveal; this is the
    # same rule for any other client of this route.
    if "notes" in body and notes_were_revealed("entry", site_name):
        notes = body.get("notes") or ""
    else:
        notes = current.get("notes", "")
    if "login_url" in body and (body.get("login_url") or "").strip():
        login_url = body.get("login_url").strip()
    else:
        login_url = current.get("login_url") or ""

    error = _validate_login_url(login_url)
    if password != current.get("password"):
        error = error or _validate_password(password)
    if error:
        return _error(error, 400)

    fields = {
        "username": username, "password": password, "notes": notes, "login_url": login_url or None
    }
    try:
        api_client.update_vault_entry(
            token,
            refresh,
            site_name,
            login_url=login_url or None,
            **seal(auth, VAULT, site_name, fields, row=data),
        )
    except NotFoundError as exc:
        return _error(str(exc), 404)
    except Exception as exc:
        return _from_exception(exc, "Failed to save")

    row = _public_entry(
        {
            "site_name": site_name,
            "username": username,
            "login_url": login_url,
            "updated_at": data.get("updated_at") or "",
            "has_notes": _nonempty_notes(notes),
        }
    )
    current_rows = [row if item.get("site_name") == site_name else item for item in (CACHE.entries or [])]
    if not any(item.get("site_name") == site_name for item in current_rows):
        current_rows.append(row)
    remember_entries(current_rows)
    return jsonify(row)


@bp.delete("/entries/<path:site_name>")
def entry_delete(site_name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        api_client.delete_vault_entry(token, refresh, site_name)
    except Exception as exc:
        return _from_exception(exc, "Failed to delete")
    remember_entries([item for item in (CACHE.entries or []) if item.get("site_name") != site_name])
    return jsonify({"ok": True, "policy": policy_cleanup.after_delete(site_name, "delete")})


@bp.get("/api-keys/<path:name>")
def api_key_detail(name: str):
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_api_key_entry(token, refresh, name)
        plain = open_row(auth, API_KEY, data, name)
    except (NotFoundError, Exception, SystemExit) as exc:
        return _masked(exc, "API key not found")
    return jsonify(
        {
            "name": data.get("name", name),
            "service": plain.get("service", ""),
            "has_notes": _nonempty_notes(plain.get("notes") or ""),
        }
    )


@bp.post("/api-keys/<path:name>/reveal")
def api_key_reveal(name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_api_key_entry(token, refresh, name)
        plain = open_row(auth, API_KEY, data, name)
    except (NotFoundError, Exception, SystemExit) as exc:
        return _masked(exc, "API key not found")
    blocked = _guard_reveal("ak-get", name)
    if blocked is not None:
        return blocked
    fields = _body().get("fields") or ["api_key"]
    allowed = {"api_key"}
    payload = {field: plain.get(field, "") for field in fields if field in allowed}
    return jsonify(payload)


@bp.post("/api-keys/<path:name>/notes")
def api_key_notes(name: str):
    """Notes on an API key. Gated like ``ak-get``, and not part of the key reveal."""
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_api_key_entry(token, refresh, name)
        plain = open_row(auth, API_KEY, data, name)
    except (NotFoundError, Exception, SystemExit) as exc:
        return _masked(exc, "API key not found")
    blocked = _guard_reveal("ak-get", name)
    if blocked is not None:
        return blocked
    mark_notes_revealed("api-key", name)
    return jsonify({"notes": plain.get("notes") or ""})


@bp.post("/api-keys")
def api_key_add():
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    body = _body()
    name = (body.get("name") or "").strip()
    service = (body.get("service") or "").strip()
    api_key = body.get("api_key") or ""
    notes = body.get("notes") or ""
    error = entry_name_error(name) or (None if api_key else "API key is required")
    if error:
        return _error(error, 400)
    token, refresh = _tokens(auth)
    fields = {"service": service, "api_key": api_key, "notes": notes}
    try:
        api_client.add_api_key_entry(
            token, refresh, name, service, **seal(auth, API_KEY, name, fields)
        )
    except Exception as exc:
        return _from_exception(exc, "Failed to save")
    row = _public_key(
        {
            "name": name,
            "service_hint": service or "—",
            "updated_at": "",
            "has_notes": _nonempty_notes(notes),
        }
    )
    rows = [item for item in (CACHE.api_keys or []) if item.get("name") != name]
    rows.append(row)
    remember_api_keys(rows)
    return jsonify(row), 201


@bp.patch("/api-keys/<path:name>")
def api_key_update(name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        data = api_client.get_api_key_entry(token, refresh, name)
        current = open_row(auth, API_KEY, data, name)
    except (NotFoundError, Exception, SystemExit) as exc:
        return _masked(exc, "API key not found")
    body = _body()
    service = (body.get("service") or "").strip() or current.get("service", "")
    api_key = body.get("api_key") or current.get("api_key", "")
    if "notes" in body and notes_were_revealed("api-key", name):
        notes = body.get("notes") or ""
    else:
        notes = current.get("notes", "")
    fields = {"service": service, "api_key": api_key, "notes": notes}
    try:
        api_client.update_api_key_entry(
            token, refresh, name, service, **seal(auth, API_KEY, name, fields, row=data)
        )
    except Exception as exc:
        return _from_exception(exc, "Failed to save")
    row = _public_key(
        {
            "name": name,
            "service_hint": service or "—",
            "updated_at": data.get("updated_at") or "",
            "has_notes": _nonempty_notes(notes),
        }
    )
    rows = [row if item.get("name") == name else item for item in (CACHE.api_keys or [])]
    remember_api_keys(rows)
    return jsonify(row)


@bp.delete("/api-keys/<path:name>")
def api_key_delete(name: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    token, refresh = _tokens(auth)
    try:
        api_client.delete_api_key_entry(token, refresh, name)
    except Exception as exc:
        return _from_exception(exc, "Failed to delete")
    remember_api_keys([item for item in (CACHE.api_keys or []) if item.get("name") != name])
    return jsonify({"ok": True, "policy": policy_cleanup.after_delete(name, "ak-delete")})
