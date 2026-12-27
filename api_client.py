import os
import threading
import time
from urllib.parse import quote

import httpx
import typer

from errors import (  # noqa: F401  (ApiError re-exported for back-compat: dashboard + old tests)
    ApiError,
    ConflictError,
    ForbiddenError,
    NetworkError,
    NotFoundError,
    PsamVaultError,
    RateLimitedError,
    SessionExpiredError,
    ValidationError,
)
from session import update_tokens


def _base_url() -> str:
    return os.getenv("PSAMVAULT_API_URL", "https://psam-vault-backend.onrender.com")


def api_key_item_url(name: str) -> str:
    """URL for one API key.

    Slashes stay in the path. A project key is stored as ``project/.env/KEY``,
    and the server matches that whole string with a path parameter. Encoding
    the slashes would make the route a single segment again.
    """
    return f"{_base_url()}/apikeys/{quote(name, safe='/')}"

# internal helpers
def _auth_headers(access_token: str) -> dict:
    return {"Authorization": f"Bearer {access_token}"}


def _request(method: str, url: str, **kwargs) -> httpx.Response:
    """Run an HTTP request, translating transport failures into NetworkError.

    The CLI prints errors at the command layer only — no raw httpx exceptions
    and no echo here.
    """
    try:
        return httpx.request(method, url, **kwargs)
    except httpx.HTTPError as exc:
        raise NetworkError(
            "Could not reach the psamvault server",
            hint="Check your internet connection and PSAMVAULT_API_URL",
        ) from exc


def _get(url: str, **kwargs) -> httpx.Response:
    return _request("GET", url, **kwargs)


def _post(url: str, **kwargs) -> httpx.Response:
    return _request("POST", url, **kwargs)


def _put(url: str, **kwargs) -> httpx.Response:
    return _request("PUT", url, **kwargs)


def _delete(url: str, **kwargs) -> httpx.Response:
    return _request("DELETE", url, **kwargs)


def _handle_error(response: httpx.Response) -> None:
    """Raise a typed, user-facing error for non-2xx responses.

    Errors are raised (never echoed) so the command layer is the single print
    site — preventing double-printed messages and letting non-CLI consumers
    (dashboard, TUI, MCP) catch the typed exception themselves.
    """
    if response.status_code == 422:
        # Pydantic validation error — extract the human-readable messages
        # from FastAPI's error list: [{"msg": "...", "loc": [...], ...}, ...]
        details = []
        try:
            for err in response.json().get("detail", []):
                msg = err.get("msg", "")
                # FastAPI prefixes field_validator messages with "Value error, " — strip it
                msg = msg.removeprefix("Value error, ")
                if msg:
                    details.append(msg)
        except Exception:
            details = []
        raise ValidationError(
            "Validation failed",
            details=details,
            hint="Fix the highlighted fields and try again",
        )

    if response.status_code == 401:
        detail = response.json().get("detail", "") if response.content else ""
        raise SessionExpiredError(
            "Your session is invalid or has expired",
            hint="Run  psamvault list  to refresh your session, then try again",
        )

    if response.status_code == 403:
        # The login the server asked for again. A 401 would refresh the token and send it twice.
        raise ForbiddenError(str(response.json().get("detail", "The server refused this")))

    if response.status_code == 404:
        detail = response.json().get("detail", "Entry not found.")
        raise NotFoundError(str(detail))

    if response.status_code == 409:
        detail = response.json().get("detail", "Conflict.")
        raise ConflictError(str(detail))

    if response.status_code == 429:
        # Deliberate server-side cap (backup/restore attempts, recovery code checks).
        # Saying "try again in a moment" here would be wrong — the window is minutes.
        raise RateLimitedError(
            "Too many attempts",
            hint="Wait a few minutes before trying again",
        )

    if not response.is_success:
        err = ApiError(f"Server error ({response.status_code})", hint="Try again in a moment")
        err.response_text = response.text[:500]  # technical detail for --verbose
        raise err


_renewing = threading.Lock()
# (the refresh token that was used up, the new access token, the new refresh token)
_last_renewal: tuple[str, str, str] | None = None


def _renew(refresh_token: str) -> str:
    """Renew the login and store it. Returns the new access token.

    A refresh token works once, and the dashboard asks for several things at the same time. The
    first to arrive renews the login and the others get its result. Only a renewal made by this
    process is shared: one made elsewhere can belong to another vault key.
    """
    global _last_renewal
    with _renewing:
        if _last_renewal and _last_renewal[0] == refresh_token:
            return _last_renewal[1]
        new_access, new_refresh = refresh_access_token(refresh_token)
        update_tokens(new_access, new_refresh)
        _last_renewal = (refresh_token, new_access, new_refresh)
        return new_access


def _refresh_and_retry(refresh_token: str, retry_fn):
    """Refresh the access token then retry the original request.

    Called automatically when a 401 is received mid-session. The refresh
    token itself may be dead (expired/revoked) — that is reported as a
    SessionExpiredError, never as a transport or "not found" failure.
    """
    try:
        new_access = _renew(refresh_token)
    except NetworkError:
        raise  # server unreachable — not a session problem
    except (ApiError, ValueError) as exc:
        raise SessionExpiredError(
            "Your session has expired",
            hint="Run  psamvault login  to sign in again",
        ) from exc

    result = retry_fn(new_access)
    if result is None:
        raise SessionExpiredError(
            "Your session has expired",
            hint="Run  psamvault login  to sign in again",
        )
    return result


def ensure_session() -> dict:
    """Load the session, refreshing the access token if it is expired or
    expiring within ``REFRESH_THRESHOLD_SECONDS``.

    This is the CLI session gate: every authed command calls it instead of
    ``load_session()`` so an expiring access token is renewed *before* the
    first request (no 401 round-trip) and a dead refresh token produces one
    clean message instead of a mid-command failure. Returns a session dict
    carrying fresh tokens (persisted to the keychain).
    """
    from error_ui import print_error
    from session import REFRESH_THRESHOLD_SECONDS, get_access_token_expiry, load_session

    session = load_session()
    exp = get_access_token_expiry(session.get("access_token", ""))
    if exp is not None and exp <= time.time() + REFRESH_THRESHOLD_SECONDS:
        try:
            new_access, new_refresh = refresh_session_tokens(session.get("refresh_token"))
        except SessionExpiredError:
            print_error(
                SessionExpiredError(
                    "Your session has expired",
                    hint="Run  psamvault login  to sign in again",
                )
            )
            raise typer.Exit(code=1)
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)
        update_tokens(new_access, new_refresh)
        # The rest is read again: if another process replaced the vault key in the meantime, the new
        # tokens belong with the new key.
        session = {**load_session(), "access_token": new_access, "refresh_token": new_refresh}
    return session
    
    

# Auth endpoints
def _drop_none(**fields) -> dict:
    return {name: value for name, value in fields.items() if value is not None}


def signup(
    username: str, email: str, *, auth_key: str, kdf_salt: str, encrypted_vek: str, vek_iv: str
) -> dict:
    """POST /auth/signup — create an account on encryption v2."""
    response = _post(
        f"{_base_url()}/auth/signup",
        json={
            "username": username,
            "email": email,
            "auth_key": auth_key,
            "kdf_salt": kdf_salt,
            "encrypted_vek": encrypted_vek,
            "vek_iv": vek_iv,
        }
    )
    _handle_error(response)
    return response.json()


def prelogin(username: str) -> dict:
    """POST /auth/prelogin — kdf_salt and auth_version, needed to derive what a login sends."""
    response = _post(f"{_base_url()}/auth/prelogin", json={"username": username})
    _handle_error(response)
    return response.json()


def login(username: str, *, auth_key: str | None = None, login_password: str | None = None) -> dict:
    """POST /auth/login — tokens, kdf_salt and the wrapped vault key.

    ``login_password`` is the version 1 value. Only vault_access.sign_in may send it.
    """
    response = _post(
        f"{_base_url()}/auth/login",
        json=_drop_none(username=username, auth_key=auth_key, login_password=login_password),
    )
    _handle_error(response)
    return response.json()


def upgrade_account(
    access_token: str, *, login_password: str, auth_key: str, encrypted_vek: str, vek_iv: str
) -> dict:
    """POST /auth/upgrade — move the account to encryption v2. Answers like a login."""
    response = _post(
        f"{_base_url()}/auth/upgrade",
        headers=_auth_headers(access_token),
        json={
            "login_password": login_password,
            "auth_key": auth_key,
            "encrypted_vek": encrypted_vek,
            "vek_iv": vek_iv,
        },
    )
    _handle_error(response)
    return response.json()


def migrate_password(username: str, old_login_password: str, new_master_password: str) -> dict:
    """POST /auth/migrate — swap old password hash for new master-password hash."""
    response = _post(
        f"{_base_url()}/auth/migrate",
        json={
            "username": username,
            "old_login_password": old_login_password,
            "new_master_password": new_master_password,
        }
    )
    _handle_error(response)
    return response.json()


def refresh_access_token(refresh_token: str) -> tuple[str, str]:
    """POST /auth/refresh - returns a fresh (access_token, refresh_token) pair.

    The presented token is single-use: the server revokes it and mints a successor
    on every call, so a 401 from here can also mean another client already rotated
    the chain. ``refresh_session_tokens`` is the entry point that handles that.
    """
    response = _post(
        f"{_base_url()}/auth/refresh",
        json={"refresh_token": refresh_token}
    )
    _handle_error(response)
    data = response.json()
    return data["access_token"], data["refresh_token"]


def refresh_session_tokens(used: "str | None" = None) -> tuple[str, str]:
    """Refresh the stored session, surviving a rotation another client performed.

    Refresh tokens are single-use and the CLI, the MCP server and the dashboard all
    share one keychain entry, so the 401 we get back may simply mean somebody else
    refreshed a moment ago and the store now holds a newer token. Re-read the store
    once and retry with it. An unchanged store (or no stored token) means the chain
    really is dead, and the original SessionExpiredError propagates unchanged.

    ``used`` lets a caller that already read the session pass its refresh token in,
    so the healthy path costs no extra keychain read.
    """
    from session import load_session

    if used is None:
        used = load_session().get("refresh_token")
    try:
        return refresh_access_token(used)
    except SessionExpiredError:
        current = load_session().get("refresh_token")
        if not current or current == used:
            raise
        return refresh_access_token(current)


def logout(access_token: str, refresh_token: str) -> None:
    """POST /auth/logout - revokes the refresh token on the server"""
    response = _post(
        f"{_base_url()}/auth/logout",
        headers=_auth_headers(access_token),
        json={"refresh_token": refresh_token}
    )
    _handle_error(response)
    
    
def me(access_token: str, refresh_token: str | None = None) -> dict:
    """GET /auth/me - return the current user's profile. With a refresh token, renews an old login."""
    def _call(token: str) -> dict | None:
        response = _get(f"{_base_url()}/auth/me", headers=_auth_headers(token))
        if response.status_code == 401 and refresh_token:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result
    
    
    
    
# Vault endpoints
def _binding(entry_id: str | None, format_version: int) -> dict:
    """The id a version 2 blob was encrypted for. Nothing for version 1, as before 0.9."""
    return {} if format_version == 1 else {"id": entry_id, "format_version": format_version}


def add_vault_entry(
    access_token: str,
    refresh_token: str,
    site_name: str,
    encrypted_blob: str,
    iv: str,
    login_url: str | None = None,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """POST /vault - store a new encrypted entry"""
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/vault",
            headers=_auth_headers(token),
            json={
                "site_name": site_name,
                "encrypted_blob": encrypted_blob,
                "iv": iv,
                "login_url": login_url,
                **_binding(id, format_version),
            },
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def get_vault_entry(
    access_token: str,
    refresh_token: str,
    site_name: str
) -> dict:
    """GET /vault/{site_name} — fetch a single encrypted entry."""
    def _call(token: str) -> dict:
        response = _get(
            f"{_base_url()}/vault/{site_name}",
            headers=_auth_headers(token)
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def list_vault_entries(
    access_token: str,
    refresh_token: str
) -> dict:
    """GET /vault — fetch all entries as lightweight list items."""
    def _call(token: str) -> dict:
        response = _get(
            f"{_base_url()}/vault",
            headers=_auth_headers(token)
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def update_vault_entry(
    access_token: str,
    refresh_token: str,
    site_name: str,
    encrypted_blob: str,
    iv: str,
    login_url: str | None = None,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """PUT /vault/{site_name} — update an existing encrypted entry"""
    def _call(token: str) -> dict:
        response = _put(
            f"{_base_url()}/vault/{site_name}",
            headers=_auth_headers(token),
            json={
                "encrypted_blob": encrypted_blob,
                "iv": iv,
                "login_url": login_url,
                **_binding(id, format_version),
            }
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result

def update_vault_entry_url(
    access_token: str,
    refresh_token: str,
    site_name: str,
    login_url: str,
) -> dict:
    """PUT /vault/{site_name} — update only the login_url field."""
    def _call(token: str) -> dict:
        response = _put(
            f"{_base_url()}/vault/{site_name}",
            headers=_auth_headers(token),
            json={"login_url": login_url},
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def delete_vault_entry(
    access_token: str,
    refresh_token: str,
    site_name: str
) -> dict:
    """DELETE /vault/{site_name} — permanently remove an entry."""
    def _call(token: str) -> dict:
        response = _delete(
            f"{_base_url()}/vault/{site_name}",
            headers=_auth_headers(token)
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result



# recovery endpoints
def generate_recovery_codes_api(
    access_token: str,
    codes: list[dict],
    auth_key: str | None = None,
) -> dict:
    """POST /auth/recovery/generate — store a fresh set of recovery codes."""
    response = _post(
        f"{_base_url()}/auth/recovery/generate",
        headers=_auth_headers(access_token),
        json=_drop_none(codes=codes, auth_key=auth_key)
    )
    _handle_error(response)
    return response.json()


def get_remaining_codes(access_token: str) -> dict:
    """GET /auth/recovery/remaining — check how many codes are left."""
    response = _get(
        f"{_base_url()}/auth/recovery/remaining",
        headers=_auth_headers(access_token)
    )
    _handle_error(response)
    return response.json()


def recover_with_code(
    username: str, *, auth: str | None = None, recovery_code: str | None = None
) -> dict:
    """
    POST /auth/recovery/recover — step 1 of recovery flow.
    Returns encrypted_master (the wrapped vault key), iv, kdf_salt.
    """
    response = _post(
        f"{_base_url()}/auth/recovery/recover",
        json=_drop_none(username=username, auth=auth, recovery_code=recovery_code),
    )
    _handle_error(response)
    return response.json()


def reset_password_api(
    username: str,
    *,
    new_auth_key: str,
    new_encrypted_vek: str,
    new_vek_iv: str,
    auth: str | None = None,
    recovery_code: str | None = None,
) -> dict:
    """
    POST /auth/recovery/reset-password — step 2 of recovery flow.
    Sets the new login and the vault key wrapped with it. Returns remaining_codes count.
    """
    response = _post(
        f"{_base_url()}/auth/recovery/reset-password",
        json=_drop_none(
            username=username,
            auth=auth,
            recovery_code=recovery_code,
            new_auth_key=new_auth_key,
            new_encrypted_vek=new_encrypted_vek,
            new_vek_iv=new_vek_iv,
        ),
    )
    _handle_error(response)
    return response.json()


def add_api_key_entry(
    access_token: str,
    refresh_token: str,
    name: str,
    service_hint: str,
    encrypted_blob: str,
    iv: str,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """POST /apikeys - store a new encrypted API key entry.

    A note belongs inside encrypted_blob. There is no parameter for it here, because the server
    stores a separate ``notes`` field in the clear.
    """
    def _call(token: str) -> dict:
        body: dict[str, str] = {
            "name": name,
            "service_hint": service_hint,
            "encrypted_blob": encrypted_blob,
            "iv": iv,
            **_binding(id, format_version),
        }
        response = _post(
            f"{_base_url()}/apikeys",
            headers=_auth_headers(token),
            json=body,
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def get_api_key_entry(
    access_token: str,
    refresh_token: str,
    name: str,
) -> dict:
    """GET /apikeys/{name} — fetch a single encrypted API key entry."""
    def _call(token: str) -> dict:
        response = _get(
            api_key_item_url(name),
            headers=_auth_headers(token)
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
    
    result= _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    
    return result


def list_api_key_entries(
    access_token: str,
    refresh_token: str,
) -> dict:
    """GET /apikeys — fetch all API key entries as lightweight list items.

    The server pages at 100 rows. Walking the pages here means a leaf-name
    lookup can see a key that would otherwise sit past the first page.
    """
    def _call(token: str) -> dict:
        collected: list = []
        offset = 0
        total = 0
        while True:
            response = _get(
                f"{_base_url()}/apikeys",
                headers=_auth_headers(token),
                params={"limit": 100, "offset": offset},
            )
            if response.status_code == 401:
                return None
            _handle_error(response)
            payload = response.json()
            batch = payload.get("entries") or []
            total = payload.get("total", len(batch))
            collected.extend(batch)
            offset += len(batch)
            if not batch or offset >= total:
                break
        return {"entries": collected, "total": total}

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result
 
 
def update_api_key_entry(
    access_token: str,
    refresh_token: str,
    name: str,
    service_hint: str,
    encrypted_blob: str,
    iv: str,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """PUT /apikeys/{name} — update an existing API key entry. A note goes in the blob."""
    def _call(token: str) -> dict:
        body: dict[str, str] = {
            "service_hint": service_hint,
            "encrypted_blob": encrypted_blob,
            "iv": iv,
            **_binding(id, format_version),
        }
        response = _put(
            api_key_item_url(name),
            headers=_auth_headers(token),
            json=body,
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()
 
    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result
 
 
def delete_api_key_entry(
    access_token: str,
    refresh_token: str,
    name: str,
) -> dict:
    """DELETE /apikeys/{name} — permanently remove an API key entry."""
    def _call(token: str) -> dict:
        response = _delete(
            api_key_item_url(name),
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


# ── Note endpoints ────────────────────────────────────────────────────────────


def add_note_entry(
    access_token: str,
    refresh_token: str,
    title: str,
    category: str | None,
    encrypted_blob: str,
    iv: str,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """POST /notes - store a new encrypted note entry."""
    def _call(token: str) -> dict:
        body: dict[str, str] = {
            "title": title,
            "encrypted_blob": encrypted_blob,
            "iv": iv,
            **_binding(id, format_version),
        }
        if category is not None:
            body["category"] = category
        response = _post(
            f"{_base_url()}/notes",
            headers=_auth_headers(token),
            json=body,
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def get_note_entry(
    access_token: str,
    refresh_token: str,
    title: str,
) -> dict:
    """GET /notes/{title} — fetch a single encrypted note entry."""
    def _call(token: str) -> dict:
        response = _get(
            f"{_base_url()}/notes/{title}",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def list_note_entries(
    access_token: str,
    refresh_token: str,
) -> dict:
    """GET /notes — fetch all note entries as lightweight list items."""
    def _call(token: str) -> dict:
        response = _get(
            f"{_base_url()}/notes",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def update_note_entry(
    access_token: str,
    refresh_token: str,
    title: str,
    category: str | None = None,
    encrypted_blob: str | None = None,
    iv: str | None = None,
    new_title: str | None = None,
    id: str | None = None,  # pylint: disable=redefined-builtin
    format_version: int = 1,
) -> dict:
    """PUT /notes/{title} — update an existing note entry."""
    def _call(token: str) -> dict:
        body: dict[str, str] = _binding(id, format_version)
        if category is not None:
            body["category"] = category
        if encrypted_blob is not None:
            body["encrypted_blob"] = encrypted_blob
        if iv is not None:
            body["iv"] = iv
        if new_title is not None:
            body["title"] = new_title
        response = _put(
            f"{_base_url()}/notes/{title}",
            headers=_auth_headers(token),
            json=body,
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def delete_note_entry(
    access_token: str,
    refresh_token: str,
    title: str,
) -> dict:
    """DELETE /notes/{title} — permanently remove a note entry."""
    def _call(token: str) -> dict:
        response = _delete(
            f"{_base_url()}/notes/{title}",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def export_notes(
    access_token: str,
    refresh_token: str,
) -> list[dict]:
    """GET /notes/export/all — return all note entries with full encrypted blobs."""
    def _call(token: str) -> list[dict]:
        response = _get(
            f"{_base_url()}/notes/export/all",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


# ── Export / Account deletion ──────────────────────────────────────────────────


def export_vault(
    access_token: str,
    refresh_token: str,
) -> list[dict]:
    """GET /vault/export/all — return all vault entries with full encrypted blobs."""
    def _call(token: str) -> list[dict]:
        response = _get(
            f"{_base_url()}/vault/export/all",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def export_api_keys(
    access_token: str,
    refresh_token: str,
) -> list[dict]:
    """GET /apikeys/export/all — return all API key entries with full encrypted blobs."""
    def _call(token: str) -> list[dict]:
        response = _get(
            f"{_base_url()}/apikeys/export/all",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


# ── Backup slots (vault key envelope) ──────────────────────────────────────────
#
# The VEK never travels in cleartext: the client wraps it with a key made from the backup
# passphrase and sends the wrapped bytes and an Argon2 hash. A version 2 restore proves the
# passphrase with a value derived from it. `begin`/`restore` are the public half (a machine with no key material is not
# logged in) and are rate-limited server-side.


def create_key_envelope(
    access_token: str,
    refresh_token: str,
    passphrase_hash: str,
    wrapped_vek: str,
    iv: str,
    kdf_salt: str | None = None,
    auth_key: str | None = None,
    kind: str = "passphrase",
) -> dict:
    """POST /auth/key-envelope/create — store a backup slot."""
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/auth/key-envelope/create",
            headers=_auth_headers(token),
            json=_drop_none(
                kind=kind,
                passphrase_hash=passphrase_hash,
                wrapped_vek=wrapped_vek,
                iv=iv,
                kdf_salt=kdf_salt,
                auth_key=auth_key,
            ),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def get_key_envelope_status(access_token: str, refresh_token: str) -> dict:
    """GET /auth/key-envelope/status — list backup slots (never the key material)."""
    def _call(token: str) -> dict:
        response = _get(
            f"{_base_url()}/auth/key-envelope/status",
            headers=_auth_headers(token),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def rotate_key_envelope(
    access_token: str,
    refresh_token: str,
    passphrase_hash: str,
    wrapped_vek: str,
    iv: str,
    kdf_salt: str | None = None,
    auth_key: str | None = None,
) -> dict:
    """POST /auth/key-envelope/rotate — store a new slot, revoke the others."""
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/auth/key-envelope/rotate",
            headers=_auth_headers(token),
            json=_drop_none(
                kind="passphrase",
                passphrase_hash=passphrase_hash,
                wrapped_vek=wrapped_vek,
                iv=iv,
                kdf_salt=kdf_salt,
                auth_key=auth_key,
            ),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def rotate_vault_key(access_token: str, refresh_token: str, body: dict) -> dict:
    """POST /auth/rotate-key: replace the vault key and everything under it, all or nothing.

    Answers like a login. ``body`` is what ``rotation.prepare`` made.
    """
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/auth/rotate-key",
            headers=_auth_headers(token),
            json=body,
            # The whole vault travels in this one, and a timeout leaves the outcome open.
            timeout=120,
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def change_password(
    access_token: str,
    refresh_token: str,
    *,
    auth_key: str,
    new_auth_key: str,
    new_encrypted_vek: str,
    new_vek_iv: str,
) -> dict:
    """POST /auth/change-password: a new login for the same vault key. Answers like a login."""
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/auth/change-password",
            headers=_auth_headers(token),
            json={
                "auth_key": auth_key,
                "new_auth_key": new_auth_key,
                "new_encrypted_vek": new_encrypted_vek,
                "new_vek_iv": new_vek_iv,
            },
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def revoke_key_envelope(
    access_token: str, refresh_token: str, slot_id: str, auth_key: str | None = None
) -> dict:
    """POST /auth/key-envelope/revoke — retire a single backup slot."""
    def _call(token: str) -> dict:
        response = _post(
            f"{_base_url()}/auth/key-envelope/revoke",
            headers=_auth_headers(token),
            json=_drop_none(slot_id=slot_id, auth_key=auth_key),
        )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result


def begin_key_envelope_restore(
    username: str, *, auth: str | None = None, passphrase: str | None = None
) -> dict:
    """POST /auth/key-envelope/begin — prove the passphrase, receive the wrapped VEK."""
    response = _post(
        f"{_base_url()}/auth/key-envelope/begin",
        json=_drop_none(username=username, auth=auth, passphrase=passphrase),
    )
    _handle_error(response)
    return response.json()


def restore_vault_key(
    username: str,
    *,
    new_auth_key: str,
    new_encrypted_vek: str,
    new_vek_iv: str,
    auth: str | None = None,
    passphrase: str | None = None,
    slot_id: str | None = None,
) -> dict:
    """POST /auth/key-envelope/restore — hand back the VEK wrapped under the new login key."""
    response = _post(
        f"{_base_url()}/auth/key-envelope/restore",
        json=_drop_none(
            username=username,
            auth=auth,
            passphrase=passphrase,
            new_auth_key=new_auth_key,
            new_encrypted_vek=new_encrypted_vek,
            new_vek_iv=new_vek_iv,
            slot_id=slot_id,
        ),
    )
    _handle_error(response)
    return response.json()


def validate_key_envelope_slot(slot_id: str) -> dict:
    """POST /auth/key-envelope/validate — is the slot named by a kit file still active?"""
    response = _post(
        f"{_base_url()}/auth/key-envelope/validate",
        json={"slot_id": slot_id},
    )
    _handle_error(response)
    return response.json()


def delete_account(
    access_token: str,
    refresh_token: str,
    auth_key: str | None = None,
) -> dict:
    """Permanently delete the user's account and all data.

    An account on encryption v2 has to prove the login again with ``auth_key``.
    """
    def _call(token: str) -> dict:
        if auth_key is None:
            response = _delete(f"{_base_url()}/auth/account", headers=_auth_headers(token))
        else:
            response = _post(
                f"{_base_url()}/auth/account/delete",
                headers=_auth_headers(token),
                json={"auth_key": auth_key},
            )
        if response.status_code == 401:
            return None
        _handle_error(response)
        return response.json()

    result = _call(access_token)
    if result is None:
        return _refresh_and_retry(refresh_token, _call)
    return result