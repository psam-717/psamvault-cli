"""Secure notes. The text of a note leaves this process only through the reveal route."""

from __future__ import annotations

from flask import jsonify

import api_client
from api_key_names import entry_name_error
from dashboard.api import (
    _auth_or_response, _body, _csrf_or_response, _error, _from_exception, _guard_reveal, _masked,
    _text, _tokens, bp,
)
from entries import NOTE, open_row, seal


def _category(auth: dict, row: dict) -> str:
    """From the encrypted part. The readable copy is a label the server could have changed."""
    try:
        return open_row(auth, NOTE, row).get("category") or ""
    except Exception:  # an entry that does not open is still listed, so it can be deleted
        return row.get("category") or ""


def _public(title: str, category: str, updated_at: object) -> dict:
    return {"title": title, "category": category, "updated_at": str(updated_at or "")[:10]}


@bp.get("/notes")
def note_list():
    auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    try:
        rows = api_client.export_notes(*_tokens(auth))
    except (Exception, SystemExit) as exc:
        return _from_exception(exc, "Could not read the notes", 502)
    return jsonify(
        {"notes": [_public(row["title"], _category(auth, row), row.get("updated_at")) for row in rows]}
    )


@bp.post("/notes")
def note_add():
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    body = _body()
    title, category, content = _text(body, "title").strip(), _text(body, "category").strip(), _text(body, "content")
    error = entry_name_error(title) or (None if "/" not in title else "A title cannot contain /")
    error = error or (None if content else "The note is empty")
    if error:
        return _error(error, 400)
    try:
        api_client.add_note_entry(
            *_tokens(auth), title, category or None,
            **seal(auth, NOTE, title, {"content": content, "category": category}),
        )
    except Exception as exc:
        return _from_exception(exc, "Failed to save")
    return jsonify(_public(title, category, "")), 201


@bp.post("/notes/<path:title>/reveal")
def note_reveal(title: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    try:
        plain = open_row(auth, NOTE, api_client.get_note_entry(*_tokens(auth), title), title)
    except (Exception, SystemExit) as exc:
        return _masked(exc, "Note not found")
    blocked = _guard_reveal("note-get", title)
    return blocked if blocked is not None else jsonify({"content": plain.get("content") or ""})


@bp.patch("/notes/<path:title>")
def note_update(title: str):
    """Text that is left out or empty stays as it is."""
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    try:
        row = api_client.get_note_entry(*_tokens(auth), title)
        current = open_row(auth, NOTE, row, title)
    except (Exception, SystemExit) as exc:
        return _masked(exc, "Note not found")
    body = _body()
    content = _text(body, "content") or current.get("content") or ""
    category = _text(body, "category").strip() if "category" in body else current.get("category") or ""
    try:
        api_client.update_note_entry(
            *_tokens(auth), title, category=category,
            **seal(auth, NOTE, title, {"content": content, "category": category}, row=row),
        )
    except Exception as exc:
        return _from_exception(exc, "Failed to save")
    return jsonify(_public(title, category, row.get("updated_at")))


@bp.delete("/notes/<path:title>")
def note_delete(title: str):
    auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    try:
        api_client.delete_note_entry(*_tokens(auth), title)
    except Exception as exc:
        return _from_exception(exc, "Failed to delete")
    return jsonify({"ok": True})
