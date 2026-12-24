"""Encrypting and decrypting vault entries, whichever version they were stored with.

An entry says its version. New and changed entries are stored as version 2 once the account is on
version 2, because by then no older psamvault is signed in that could not read them.
"""

from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidTag

import crypto
import crypto_v2
from crypto_v2 import API_KEY, NOTE, VAULT  # noqa: F401  (the kinds callers name)

_OLD_OPEN = {
    VAULT: crypto.decrypt_credentials,
    API_KEY: crypto.decrypt_api_key,
    NOTE: crypto.decrypt_note,
}
_OLD_SEAL = {
    VAULT: lambda vek, data: crypto.encrypt_credentials(
        vek, data["username"], data["password"], data.get("notes") or ""
    ),
    API_KEY: lambda vek, data: crypto.encrypt_api_key(
        vek, data["service"], data["api_key"], data.get("notes") or ""
    ),
    NOTE: lambda vek, data: crypto.encrypt_note(
        vek, data["content"], data.get("category") or ""
    ),
}
_NAME_FIELD = {VAULT: "site_name", API_KEY: "name", NOTE: "title"}


def user_id(session: dict) -> str:
    """The account the session belongs to, from its access token."""
    payload = session["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return claims["sub"]


def on_v2(session: dict) -> bool:
    return int(session.get("auth_version") or 1) == 2


def open_row(session: dict, kind: str, row: dict, name: str | None = None) -> dict:
    """The contents of one entry as the server returned it.

    ``name`` is what was asked for. The name the row carries is used when there was no single name,
    as in an export. A login URL in the result is the sealed one. The row's own ``login_url`` is
    only a label the server could have changed.

    Raises InvalidTag.
    """
    try:
        return _open(session, kind, row, name)
    except (KeyError, TypeError, ValueError) as exc:
        # Not hex, not JSON or a missing field: no more readable than a wrong key.
        raise InvalidTag from exc


def _open(session: dict, kind: str, row: dict, name: str | None) -> dict:
    vek = bytes.fromhex(session["vek"])
    if row.get("format_version", 1) == 1:
        data = _OLD_OPEN[kind](vek, encrypted_blob=row["encrypted_blob"], iv=row["iv"])
        if kind == VAULT:
            data["login_url"] = row.get("login_url")
        return data
    return crypto_v2.open_entry(
        vek, user_id(session), kind, row["id"], name or row[_NAME_FIELD[kind]],
        row["encrypted_blob"], row["iv"],
    )


def seal(session: dict, kind: str, name: str, data: dict, row: dict | None = None) -> dict:
    """The fields to store for one entry. ``row`` is the current one when it is being changed."""
    vek = bytes.fromhex(session["vek"])
    if not on_v2(session):
        blob, iv = _OLD_SEAL[kind](vek, data)
        return {"encrypted_blob": blob, "iv": iv}
    entry_id = row["id"] if row else crypto_v2.new_entry_id()
    blob, iv = crypto_v2.seal_entry(vek, user_id(session), kind, entry_id, name, data)
    return {"encrypted_blob": blob, "iv": iv, "id": entry_id, "format_version": 2}
