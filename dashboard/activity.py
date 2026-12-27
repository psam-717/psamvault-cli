"""The audit trail in words. The trail has names, never a secret, and stays on this computer."""

from __future__ import annotations

import re
from datetime import datetime, timezone

import audit
import mcp_use
from dashboard import agents

LIMIT = 300

# tool: (done, tried)
_TOOLS = {
    "use_credential": ("Used it in a web request", "use it in a web request"),
    "run_with_credential": ("Ran a command with it", "run a command with it"),
    "browser_login": ("Signed in with it", "sign in with it"),
    "export_key_to_mcp_config": ("Wrote it to agent settings", "write it to agent settings"),
    "export_key_to_env_file": ("Wrote it to a .env file", "write it to a .env file"),
    "verify_api_key": ("Checked that it works", "check that it works"),
    "generate_and_store_password": ("Made and saved a password", "make a password"),
}
_COMMANDS = {
    "get": ("Showed the password", "show the password"),
    "ak-get": ("Showed the key", "show the key"),
    "note-get": ("Showed the note", "show the note"),
    "generate": ("Made a password", "make a password"),
    "generate-codes": ("Made new recovery codes", "make new recovery codes"),
    "restore-codes": ("Made new recovery codes", "make new recovery codes"),
    "rotate-key": ("Replaced the vault key", "replace the vault key"),
    "export": ("Exported the vault", "export the vault"),
    "export --plaintext": ("Exported the vault as plain text", "export the vault as plain text"),
    "approve": ("Let an agent see it once", "let an agent see it"),
    "search": ("Searched the vault", "search the vault"),
    "delete": ("Removed its permissions with it", ""),
    "ak-delete": ("Removed its permissions with it", ""),
}
TOOL_LABELS = {
    "use_credential": "Web request",
    "browser_login": "Sign in",
    "verify_api_key": "Check",
    "run_with_credential": "Run a command",
    "export_key_to_env_file": ".env file",
    "export_key_to_mcp_config": "Agent settings",
}
_MODES = {
    mcp_use.MODE_ENFORCE: "Only what I allow",
    mcp_use.MODE_AUDIT: "Allow and record",
    mcp_use.MODE_OFF: "Don't check",
}
_PLAIN = re.compile(r"^[\w.+-]{1,64}$")


def _policy_change(row: dict) -> str:
    action = row["command"].removeprefix("policy ")
    tool = TOOL_LABELS.get(row.get("tool"), row.get("tool"))
    host = row.get("host")
    mode = _MODES.get(row.get("mcp_use"), "Standard")
    return {
        "allow-tool": f"Allowed “{tool}”",
        "remove-tool": f"Stopped allowing “{tool}”",
        "allow-all": "Allowed every action",
        "block-all": "Blocked every action",
        "allow-host": f"Allowed sending it to {host}",
        "remove-host": f"Stopped sending it to {host}",
        "ask-each-time": "Asks you each time" if row.get("ask") else "No longer asks you each time",
        "mcp-use": f"Set the rule to “{mode}”",
        "mode": f"Set its rule to “{mode}”",
        "allow-path": "Allowed a file for keys",
        "remove-path": "Stopped allowing a file for keys",
        "allow-shell": "Changed combined shell commands",
        "undo": "Undid the last change",
    }.get(action, "Changed the permissions")


def _what(row: dict, refused: bool) -> str:
    command = str(row.get("command") or "")
    if command.startswith("policy "):
        return "Tried to change the permissions" if refused else _policy_change(row)
    program = row.get("program")
    if row.get("tool") == "run_with_credential" and isinstance(program, str) and _PLAIN.match(program):
        return f"Tried to run {program}" if refused else f"Ran {program}"
    done, tried = _TOOLS.get(row.get("tool")) or _COMMANDS.get(command) or (command, f"run {command}")
    return f"Tried to {tried}" if refused else done


def _result(row: dict) -> tuple[str, str]:
    """``(tone, words)``"""
    decision, reason = row.get("decision"), row.get("reason")
    if decision == audit.DECISION_DENY:
        words = {
            mcp_use.REASON_ASK_DECLINED: "You said no",
            mcp_use.REASON_ASK_UNANSWERED: "No answer",
        }
        return "refused", words.get(reason, "Refused")
    if decision == audit.DECISION_APPROVED:
        return "allowed", "Allowed once"
    if decision == audit.DECISION_DISCOVERY:
        return "allowed", "Nothing shown"
    if decision in (
        audit.DECISION_GRANTED, audit.DECISION_REVOKED, audit.DECISION_SET, audit.DECISION_MINTED
    ):
        return "allowed", "Changed"
    return "allowed", "You said yes" if row.get("ask") else "Allowed"


def _when(row: dict) -> datetime | None:
    try:
        moment = datetime.strptime(str(row.get("ts")), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc)


def _who(row: dict, moment: datetime, known: list[agents.Connection]) -> tuple[str, str | None]:
    if row.get("caller") == "mcp":
        return "agent", agents.name_of(row.get("pid"), moment, known)
    if row.get("caller") == "agent":
        return "agent", None
    return ("you" if row.get("caller") == "human" else "program"), None


def recent(limit: int = LIMIT) -> list[dict]:
    """The newest rows first."""
    rows = audit.read(audit.AUDIT_FILE)
    if len(rows) < limit:
        rows = audit.read(audit.AUDIT_FILE.with_name(audit.AUDIT_FILENAME + ".1")) + rows
    known = agents.connections()
    found = []
    for row in reversed(rows):
        moment = _when(row) if isinstance(row, dict) else None
        if moment is None:
            continue
        tone, words = _result(row)
        who, agent = _who(row, moment, known)
        found.append({
            "at": moment.isoformat(),
            "who": who,
            "agent": agent,
            "what": _what(row, tone == "refused"),
            "entry": row.get("entry"),
            "tone": tone,
            "result": words,
        })
        if len(found) == limit:
            break
    return found
