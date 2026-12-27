"""What agents may do: the page's side of ``psamvault policy``.

Giving agents more needs the login password, and is then free for five minutes. Taking access away
needs nothing and can be undone. An agent that started the dashboard can change neither, as in the
terminal.
"""

from __future__ import annotations

import copy
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from flask import jsonify

import audit
import mcp_use
import policy
import session as session_store
import vault_access
from dashboard import activity, agents
from dashboard.api import _auth_or_response, _body, _csrf_or_response, _error, _text, bp
from dashboard.cache import CACHE, fresh_auth

CONFIRMED_FOR = 300
UNDO_FOR = 30
MAX_GUESSES = 5
GUESS_PAUSE = 60

STANDARD = "standard"
# How much a rule lets through, least first.
_LOOSENESS = {mcp_use.MODE_ENFORCE: 0, STANDARD: 1, mcp_use.MODE_AUDIT: 2, mcp_use.MODE_OFF: 3}

_lock = threading.Lock()


class WrongPassword(Exception):
    """``message`` is safe to show."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class _Guesses:
    """The check is local, so the server's own limit does not slow a program that tries passwords."""

    def __init__(self) -> None:
        self.failed = 0
        self.blocked_until = 0.0

    def check(self, session: dict, password: str) -> tuple[bytes, str | None]:
        with _lock:
            if time.monotonic() < self.blocked_until:
                raise WrongPassword("Too many wrong passwords. Wait a minute, then try again.")
        if not password:
            raise WrongPassword("Enter your login password.")
        try:
            found = vault_access.confirm_password(session, password)
        except InvalidTag as exc:
            with _lock:
                self.failed += 1
                if self.failed >= MAX_GUESSES:
                    self.failed, self.blocked_until = 0, time.monotonic() + GUESS_PAUSE
            raise WrongPassword("That login password is not correct. Nothing was changed.") from exc
        with _lock:
            self.failed = 0
        return found


GUESSES = _Guesses()


def agent_started_this() -> bool:
    return bool(CACHE.caller and CACHE.caller.is_agent)


def record(action: str, decision: str, entry: str | None = None, **fields) -> None:
    caller = CACHE.caller
    audit.record(
        command=action,
        decision=decision,
        caller=caller.verdict if caller else None,
        entry=entry,
        signals=list(caller.signals) if caller else [],
        tty=caller.tty if caller else None,
        policy_mode=policy.load().reveal,
        **fields,
    )


# ── What the page shows ───────────────────────────────────────────────────────


def _vault_mode(loaded: policy.Policy) -> str:
    return STANDARD if loaded.mcp_use_implicit else loaded.mcp_use


def _item(loaded: policy.Policy, name: str, **about) -> dict:
    """The rules of one entry, and what they come to together with the rule for the whole vault."""
    names = {key: None for key in (*loaded.entry_tools, *loaded.entry_ask, *loaded.entry_modes,
                                   *loaded.entry_hosts)}
    key = policy.matching_entry_key(names, name)
    own_tools = loaded.entry_tools.get(key, []) if key else []
    listed = policy.entry_tools(loaded, name)
    mode = policy.entry_mode(loaded, name) or _vault_mode(loaded)
    cells = {}
    for tool in mcp_use.TOOLS:
        if mode == mcp_use.MODE_OFF:
            cells[tool] = "rule"
        elif tool in own_tools:
            cells[tool] = "you"
        elif tool in listed:
            cells[tool] = "shared"
        elif mode == mcp_use.MODE_AUDIT or (mode == STANDARD and tool in mcp_use.STARTER_TOOLS):
            cells[tool] = "rule"
        else:
            cells[tool] = "blocked"
    wanted = policy.mcp_entry_names(name)
    return {
        "name": name,
        **about,
        "tools": cells,
        "listed": own_tools,
        "hosts": loaded.entry_hosts.get(key, []) if key else [],
        "ask": bool(loaded.entry_ask.get(key)) if key else False,
        "asks": any(flag and rule.strip().casefold() in wanted for rule, flag in loaded.entry_ask.items()),
        "mode": (loaded.entry_modes.get(key) if key else None) or "",
        "effective_mode": mode,
    }


def state() -> dict:
    loaded = policy.load()
    sites = [row.get("site_name") for row in CACHE.entries or []]
    keys = CACHE.api_keys or []
    items = [_item(loaded, name, kind="site") for name in sites if name]
    items += [
        _item(loaded, row["name"], kind="key", project=row.get("project"), label=row.get("key_name"))
        for row in keys if row.get("name")
    ]
    saved = {item["name"].strip().casefold() for item in items}
    others = {
        name.strip(): None
        for name in (*loaded.entry_tools, *loaded.entry_ask, *loaded.entry_modes, *loaded.entry_hosts)
        if name.strip().casefold() not in saved
    }
    return {
        "mode": _vault_mode(loaded),
        "items": items,
        # Rules for a name that is not in the vault. A bare key name covers that key in every project.
        "others": [_item(loaded, name, kind="rule") for name in others],
        "shell": loaded.allow_shell,
        "paths": loaded.export_paths,
        "reveal": loaded.reveal,
        "approval_seconds": loaded.approval_ttl_seconds,
        "warnings": loaded.warnings,
        "read_only": agent_started_this(),
    }


# ── Changing it ───────────────────────────────────────────────────────────────


@dataclass
class _Undo:
    token: str
    before: dict
    after: dict
    until: float


def _mode_looser(entry: str | None, mode: str | None) -> bool:
    loaded = policy.load()
    vault = _vault_mode(loaded)
    if entry is None:
        return _LOOSENESS[mode or STANDARD] > _LOOSENESS[vault]
    now = policy.entry_mode(loaded, entry) or vault
    return _LOOSENESS[mode or vault] > _LOOSENESS[now]


@dataclass
class _Change:
    looser: bool
    decision: str
    run: Callable[[], object]
    fields: dict = field(default_factory=dict)


def _allow_all(entry: str) -> None:
    """List each action that is blocked now. The rule stays, and with it the sites and the asking."""
    for tool, cell in _item(policy.load(), entry)["tools"].items():
        if cell == "blocked":
            policy.add_allow_tool(entry, tool)


def _block_all(entry: str) -> None:
    """The rule first, so that a write that fails halfway never leaves more access than before."""
    now = _item(policy.load(), entry)
    if now["effective_mode"] != mcp_use.MODE_ENFORCE:
        policy.set_entry_modes([entry], mcp_use.MODE_ENFORCE)
    for tool in list(now["listed"]):
        policy.remove_allow_tool(entry, tool)


def _change(name: str, entry: str, value: object) -> _Change:
    """One edit of policy.json, not made yet. The names are those of ``psamvault policy``."""
    text = value.strip() if isinstance(value, str) else ""
    on = value is True
    granted, revoked, changed = audit.DECISION_GRANTED, audit.DECISION_REVOKED, audit.DECISION_SET
    if name == "allow-tool":
        return _Change(True, granted, lambda: policy.add_allow_tool(entry, text), {"tool": text})
    if name == "remove-tool":
        return _Change(False, revoked, lambda: policy.remove_allow_tool(entry, text), {"tool": text})
    if name == "allow-all":
        return _Change(True, granted, lambda: _allow_all(entry))
    if name == "block-all":
        return _Change(False, revoked, lambda: _block_all(entry))
    if name == "allow-host":
        return _Change(True, granted, lambda: policy.add_allow_host(entry, text), {"host": text.lower()})
    if name == "remove-host":
        return _Change(False, revoked, lambda: policy.remove_allow_host(entry, text), {"host": text})
    if name == "ask-each-time":
        return _Change(not on, changed, lambda: policy.set_ask_each_time(entry, on), {"ask": on})
    if name == "allow-path":
        return _Change(True, granted, lambda: policy.add_export_path(text))
    if name == "remove-path":
        return _Change(False, revoked, lambda: policy.remove_export_path(text))
    if name == "allow-shell":
        return _Change(on, changed, lambda: policy.set_allow_shell(on))
    if name not in ("mcp-use", "mode"):
        raise policy.McpUseRejected("That is not a setting.")
    mode = None if text in ("", STANDARD) else text
    if mode is not None and mode not in mcp_use.MODES:
        raise policy.McpUseRejected(f"{text!r} is not a rule.")
    if name == "mcp-use":
        return _Change(
            _mode_looser(None, mode), changed, lambda: policy.set_mcp_use(mode), {"mcp_use": mode}
        )
    return _Change(
        _mode_looser(entry, mode),
        changed,
        lambda: policy.set_entry_modes([entry], mode),
        {"mcp_use": mode},
    )


_FOR_ENTRY = {"allow-tool", "remove-tool", "allow-all", "block-all", "allow-host", "remove-host", "ask-each-time", "mode"}
_REJECTED = (
    policy.HostRejected, policy.ToolRejected, policy.McpUseRejected, policy.PathRejected,
    policy.PolicyDocumentError,
)


@bp.get("/policy")
def policy_state():
    _auth, failure = _auth_or_response()
    return failure if failure is not None else jsonify(state())


@bp.post("/policy")
def policy_change():
    _auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    body = _body()
    name, entry = _text(body, "change"), _text(body, "entry").strip()
    if agent_started_this():
        record(f"policy {name}", audit.DECISION_DENY, entry or None)
        return _error("An agent started this dashboard, so it cannot change permissions.", 403)
    if name in _FOR_ENTRY and not entry:
        return _error("Name the password or key.", 400)
    try:
        change = _change(name, entry, body.get("value"))
        if change.looser and time.monotonic() >= CACHE.confirmed_until:
            return jsonify({"error": "Enter your login password.", "needs": "password"}), 403
        with _lock:
            before = copy.deepcopy(policy.read_document())
            change.run()
            after = policy.read_document()
            CACHE.undo = None
            if after != before and not change.looser:
                CACHE.undo = _Undo(
                    secrets.token_urlsafe(16), before, after, time.monotonic() + UNDO_FOR
                )
            undo = CACHE.undo
    except _REJECTED as exc:
        return _error(exc.message, 400)
    except OSError as exc:
        return _error(f"The settings could not be saved: {exc}", 500)
    if after != before:
        record(f"policy {name}", change.decision, entry or None, **change.fields)
    return jsonify({"state": state(), "undo": undo.token if undo else None})


@bp.post("/policy/undo")
def policy_undo():
    """Take back the last change that gave agents less. Only right after it, and only that one."""
    _auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    with _lock:
        undo, CACHE.undo = CACHE.undo, None
        if (
            undo is None
            or time.monotonic() > undo.until
            or not secrets.compare_digest(undo.token, _text(_body(), "token"))
            or agent_started_this()
        ):
            return _error("It is too late to undo that. Change it back below.", 409)
        try:
            if policy.read_document() != undo.after:
                return _error("The permissions changed in the meantime, so nothing was undone.", 409)
            policy.write_document(undo.before)
        except (policy.PolicyDocumentError, OSError) as exc:
            return _error(f"The settings could not be saved: {exc}", 500)
    record("policy undo", audit.DECISION_SET)
    return jsonify({"state": state(), "undo": None})


@bp.post("/confirm")
def confirm():
    """The login password, before agents get more access. Checked here and never sent anywhere."""
    _auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    try:
        GUESSES.check(fresh_auth(), _text(_body(), "password"))
    except WrongPassword as exc:
        return _error(exc.message, 403)
    CACHE.confirmed_until = time.monotonic() + CONFIRMED_FOR
    return jsonify({"ok": True})


@bp.post("/approve")
def approve_once():
    """``psamvault approve <entry> --for-agent``: one agent may read one entry, one time."""
    _auth, failure = _csrf_or_response()
    if failure is not None:
        return failure
    body = _body()
    entry = _text(body, "entry").strip()
    if agent_started_this():
        record("approve", audit.DECISION_DENY, entry or None)
        return _error("An agent started this dashboard, so it cannot approve anything.", 403)
    if not entry:
        return _error("Name the password, key or note.", 400)
    try:
        GUESSES.check(fresh_auth(), _text(body, "password"))
    except WrongPassword as exc:
        return _error(exc.message, 403)
    seconds = policy.load().approval_ttl_seconds
    token = session_store.mint_approval(entry, seconds)
    record("approve", audit.DECISION_MINTED, entry, token_id=token["token_id"])
    return jsonify({"seconds": seconds})


# ── Who used what ─────────────────────────────────────────────────────────────


@bp.get("/activity")
def activity_list():
    _auth, failure = _auth_or_response()
    return failure if failure is not None else jsonify({"rows": activity.recent()})


@bp.get("/agents")
def agent_list():
    _auth, failure = _auth_or_response()
    if failure is not None:
        return failure
    return jsonify({"agents": agents.overview(activity.recent())})
