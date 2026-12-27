"""The agents connected to psamvault-mcp on this computer.

Every agent session starts its own server, and each server keeps a file in ``~/.psamvault/agents``
(``presence.py`` in psamvault-mcp). This reads those files. The name in them is only what the agent
says it is, so nothing here may decide what an agent is allowed to do.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import CONFIG_DIR

AGENTS_DIR = CONFIG_DIR / "agents"

HEALTHY = "healthy"
ATTENTION = "attention"
SILENT = "silent"
OFF = "off"
_ORDER = {SILENT: 0, ATTENTION: 1, HEALTHY: 2, OFF: 3}

# A server checks in every 30 seconds. Three missed ones are not a hiccup.
LATE_AFTER = timedelta(seconds=100)
# Later than this, a live process with the same id is more likely to be another program.
GONE_AFTER = timedelta(hours=12)

_VAULT_FIX = {
    "locked": "This server can't read the system keychain. Unlock it, then try again.",
    "signed-out": "psamvault is signed out on this computer. Sign in here, and the agent can use it again.",
    "expired": "The login has ended. Sign in here, and the agent can use it again.",
}


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":  # os.kill(pid, 0) would send Ctrl+C there
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            kernel32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _when(value: object) -> datetime | None:
    try:
        return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@dataclass
class Connection:
    """One server, for one session of one agent."""

    row: dict
    started: datetime
    seen: datetime
    ended: datetime | None

    @property
    def pid(self) -> int:
        return self.row["pid"]

    @property
    def name(self) -> str:
        return self.row.get("title") or self.row["name"]

    @property
    def last_alive(self) -> datetime:
        return self.ended or self.seen

    def covers(self, pid: int, moment: datetime) -> bool:
        slack = timedelta(seconds=60)
        return pid == self.pid and self.started - slack <= moment <= self.last_alive + slack

    def status(self, now: datetime) -> str:
        silence = now - self.seen
        if self.ended or silence > GONE_AFTER:
            return OFF
        if silence > LATE_AFTER:
            return SILENT if pid_alive(self.pid) else OFF
        return ATTENTION if self.outdated or self.row.get("vault") in _VAULT_FIX else HEALTHY

    @property
    def outdated(self) -> bool:
        installed = self.row.get("installed_version")
        return bool(installed) and installed != self.row.get("version")

    def fix(self, status: str) -> str:
        if status == SILENT:
            return f"{self.name} stopped checking in, but its process is still there. Restart {self.name}."
        if status != ATTENTION:
            return ""
        if self.outdated:
            return (
                f"psamvault-mcp {self.row['installed_version']} is installed, but {self.name} is still "
                f"running {self.row.get('version')}. Start a new {self.name} session."
            )
        return _VAULT_FIX[self.row["vault"]]


def _read(path: Path) -> Connection | None:
    """A file with anything unexpected in it is left out. Another program could have written it."""
    try:
        row = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(row, dict) or not isinstance(row.get("pid"), int):
        return None
    if not isinstance(row.get("name"), str) or not row["name"]:
        return None
    text = ("name", "title", "client_version", "version", "installed_version", "vault")
    row.update({key: str(row[key])[:64] for key in text if row.get(key) is not None})
    started, seen = _when(row.get("started_at")), _when(row.get("seen_at"))
    if started is None or seen is None:
        return None
    return Connection(row, started, seen, _when(row.get("ended_at")))


def connections(folder: Path | None = None) -> list[Connection]:
    """Every session of the last 30 days, newest first."""
    try:
        paths = [path for path in (folder or AGENTS_DIR).iterdir() if path.suffix == ".json"]
    except OSError:
        return []
    found = [connection for path in paths if (connection := _read(path))]
    return sorted(found, key=lambda connection: connection.started, reverse=True)


def name_of(pid: object, moment: datetime | None, known: list[Connection]) -> str | None:
    """The agent behind an audit row. Ids are used again, so the time has to fit too."""
    if not isinstance(pid, int) or moment is None:
        return None
    return next((item.name for item in known if item.covers(pid, moment)), None)


def overview(rows: list[dict], now: datetime | None = None, folder: Path | None = None) -> list[dict]:
    """What the page lists: each running session, and the last one of an agent that has none.

    ``rows`` is the activity list, newest first, for the last thing each agent did.
    """
    now = now or datetime.now(timezone.utc)
    known = [(item, item.status(now)) for item in connections(folder)]
    running = {item.name for item, status in known if status != OFF}
    shown, closed = [], set()
    for item, status in known:
        if status == OFF:
            if item.name in running or item.name in closed:
                continue
            closed.add(item.name)
        shown.append((item, status))
    shown.sort(key=lambda pair: _ORDER[pair[1]])
    return [_public(item, status, rows) for item, status in shown]


def _public(item: Connection, status: str, rows: list[dict]) -> dict:
    last = next((row for row in rows if row["who"] == "agent" and row["agent"] == item.name), None)
    return {
        "id": f"{item.pid}-{int(item.started.timestamp())}",
        "name": item.name,
        "status": status,
        "fix": item.fix(status),
        "version": item.row.get("version"),
        "outdated": item.outdated,
        "client_version": item.row.get("client_version"),
        "vault": item.row.get("vault"),
        "started_at": item.started.isoformat(),
        "seen_at": item.seen.isoformat(),
        "ended_at": item.ended.isoformat() if item.ended else None,
        "last": last,
    }
