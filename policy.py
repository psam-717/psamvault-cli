"""Reveal policy — who may print a secret, and how long an approval lives.

Also the MCP-use policy in the same file. ``mcp_use`` says whether an
unlisted tool is refused. ``entries.<name>.allow_tools`` names the MCP tools
that may use that entry. ``entries.<name>.ask_each_time`` is the flag a later
MCP elicitation will read. See ``mcp_use.py`` for the decision.

``~/.psamvault/policy.json`` (mode ``0600``), absent means safe defaults, so a
fresh machine is protected with no setup and nothing to configure:

    {
      "reveal": "human-only",          // "human-only" | "strict" | "open"
      "allow_entries": [],             // per-entry allowlist, e.g. ["github.com"]
      "approval_ttl_seconds": 120,     // `approve` token lifetime
      "audit": true
    }

The three modes, and what each does to a caller:

* ``human-only`` (default) — an ``agent`` caller is refused; an ``uncertain``
  caller (a bare pipe, a script, a CI job, any CI-less non-TTY) is allowed and
  audited. This stops the real case (an agent's shell) without breaking existing
  pipes, CI pipelines or every ``CliRunner`` test in the suite.
* ``strict`` — ``agent`` *and* ``uncertain`` are refused. Opt-in, for anyone
  who wants "no TTY, no secret".
* ``open`` — everything is allowed, still audited. The escape hatch for a
  machine where the guardrail is in the way.

A malformed or unreadable policy file never crashes a command: it falls back to
the defaults and reports a warning, because failing closed on a typo would make
the vault unusable, and failing open silently would hide a misconfiguration.

``entries`` is a different list from ``allow_entries``. ``allow_entries`` names
secrets an agent may *reveal*. ``entries.<name>.allow_hosts`` names hosts a
stored secret may be *sent* to. ``entries.<name>.allow_tools`` names MCP tools
that may *use* it, and ``mcp_use`` says whether an unlisted tool is refused
(``audit`` until a human sets ``enforce``). ``entries.<name>.mcp_use`` is the
same switch for one entry. The MCP reads these and does not
write them. Loading validates hosts and tools and records a warning for a bad
one. It does not rewrite the file, so a hand-edited list and every other key
survive.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

import allow_hosts
import mcp_use
from config import CONFIG_DIR

POLICY_FILE = CONFIG_DIR / "policy.json"

MODE_HUMAN_ONLY = "human-only"
MODE_STRICT = "strict"
MODE_OPEN = "open"
MODES = (MODE_HUMAN_ONLY, MODE_STRICT, MODE_OPEN)

DEFAULT_REVEAL_MODE = MODE_HUMAN_ONLY
DEFAULT_APPROVAL_TTL_SECONDS = 120
MIN_APPROVAL_TTL_SECONDS = 15
MAX_APPROVAL_TTL_SECONDS = 3600

ALLOW = "allow"
DENY = "deny"

# Any group/other permission bit on the policy file is a warning: the file says
# who is allowed to print secrets, so it is not secret — but it is ours to write.
_GROUP_OR_WORLD_BITS = stat.S_IRWXG | stat.S_IRWXO


@dataclass
class Policy:
    """A loaded policy: effective values plus where they came from."""

    reveal: str = DEFAULT_REVEAL_MODE
    allow_entries: list[str] = field(default_factory=list)
    approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS
    audit: bool = True
    source: str = "default"
    warnings: list[str] = field(default_factory=list)
    # Effective destination hosts, keyed by the name stored in the file.
    # A value the MCP would ignore, or that cannot take effect, is absent
    # here and named in ``warnings``. The file itself is not rewritten.
    entry_hosts: dict[str, list[str]] = field(default_factory=dict)
    # Effective MCP-use mode. Absent in the file means audit (record, do not
    # refuse). Unknown values are substituted with audit and named in warnings.
    # psamvault-mcp 0.7.0 treats a missing key as enforce. ``mcp_use_implicit``
    # is true only when the key was absent, so an explicit "audit" stays quiet.
    mcp_use: str = mcp_use.DEFAULT_MODE
    mcp_use_implicit: bool = True
    # Effective tool names, keyed by the name stored in the file. An entry
    # with no allow_tools key is absent. A bad token is absent from the list
    # and named in warnings. The file itself is not rewritten.
    entry_tools: dict[str, list[str]] = field(default_factory=dict)
    # Explicit ask_each_time values. Absent key means false and is not stored
    # here. A non-boolean is false, with a warning.
    entry_ask: dict[str, bool] = field(default_factory=dict)
    # ``entries.<name>.mcp_use``: a mode for one entry, instead of ``mcp_use``.
    # Absent key means the entry follows ``mcp_use``. An unknown value is enforce,
    # with a warning: a human meant to treat this entry differently.
    entry_modes: dict[str, str] = field(default_factory=dict)
    # Files the MCP export tools may write besides the agent host's own.
    export_paths: list[str] = field(default_factory=list)
    # ``run_with_credential.allow_shell``. Only JSON true counts.
    allow_shell: bool = False


class HostRejected(Exception):
    """The host must not be written to allow_hosts."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class ToolRejected(Exception):
    """The tool must not be written to allow_tools."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class McpUseRejected(Exception):
    """The mcp_use mode must not be written."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class PathRejected(Exception):
    """The file must not be written to export_paths."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class PolicyDocumentError(Exception):
    """policy.json cannot be edited without losing or guessing at data."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def clamp_ttl(value) -> int:
    """Coerce a requested TTL into the supported window (15s - 1h)."""
    try:
        ttl = int(value)
    except (TypeError, ValueError):
        return DEFAULT_APPROVAL_TTL_SECONDS
    return max(MIN_APPROVAL_TTL_SECONDS, min(MAX_APPROVAL_TTL_SECONDS, ttl))


def load(path: Path | None = None) -> Policy:
    """Load the policy file. Never raises; a bad file means defaults + warning."""
    target = Path(path) if path is not None else POLICY_FILE
    policy = Policy()

    try:
        if not target.exists():
            return policy
        raw = target.read_text(encoding="utf-8")
    except Exception as exc:  # unreadable file — defaults, and say so
        policy.warnings.append(f"could not read {target}: {exc}")
        return policy

    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        policy.warnings.append(
            f"{target} is not valid JSON ({exc.msg}) — using safe defaults"
        )
        return policy

    if not isinstance(data, dict):
        policy.warnings.append(f"{target} must contain a JSON object — using safe defaults")
        return policy

    policy.source = "file"

    mode = data.get("reveal", DEFAULT_REVEAL_MODE)
    if isinstance(mode, str) and mode in MODES:
        policy.reveal = mode
    else:
        policy.warnings.append(
            f"unknown reveal mode {mode!r} — using {DEFAULT_REVEAL_MODE}"
        )

    entries = data.get("allow_entries", [])
    if isinstance(entries, list):
        policy.allow_entries = [str(e) for e in entries if str(e).strip()]
    else:
        policy.warnings.append("allow_entries must be a list — ignored")

    if "approval_ttl_seconds" in data:
        policy.approval_ttl_seconds = clamp_ttl(data.get("approval_ttl_seconds"))
    if isinstance(data.get("audit"), bool):
        policy.audit = data["audit"]

    _load_mcp_use(policy, data)
    _load_entry_hosts(policy, data)
    _load_export_paths(policy, data)
    _load_allow_shell(policy, data)

    # POSIX only: Windows reports 0o666 for every file regardless of its ACLs,
    # so the check would warn on every load there and be worse than useless.
    if os.name == "posix":
        try:
            mode_bits = target.stat().st_mode
            if mode_bits & _GROUP_OR_WORLD_BITS:
                policy.warnings.append(
                    f"{target} is readable by other users — run: chmod 600 {target}"
                )
        except OSError:
            pass

    return policy


def _load_entry_hosts(policy: Policy, data: dict) -> None:
    """Fill ``entry_hosts`` and warn about values that must not be treated as allowed.

    Older files have no ``entries`` key. That is the safe default: nothing
    extra is allowed, and nothing is warned about. A bad value is reported
    and left in the file for the human to remove.
    """
    if "entries" not in data or data.get("entries") is None:
        return
    entries = data.get("entries")
    if not isinstance(entries, dict):
        policy.warnings.append("entries must be an object — ignored")
        return

    for name, spec in entries.items():
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(spec, dict):
            policy.warnings.append(f"entries[{name!r}] must be an object — ignored")
            continue
        hosts = spec.get("allow_hosts", [])
        if hosts is None:
            policy.entry_hosts[name] = []
            _load_entry_tools(policy, name, spec)
            continue
        if not isinstance(hosts, list):
            policy.warnings.append(
                f"entries[{name!r}].allow_hosts must be a list — ignored"
            )
            policy.entry_hosts[name] = []
        else:
            accepted: list[str] = []
            for item in hosts:
                verdict = allow_hosts.judge(str(item), strict=False)
                if verdict.problem or not verdict.normalized:
                    detail = verdict.problem or f"{item!r} is not a hostname"
                    policy.warnings.append(f"entries[{name!r}].allow_hosts: {detail}")
                    continue
                if verdict.normalized not in accepted:
                    accepted.append(verdict.normalized)
            policy.entry_hosts[name] = accepted
        _load_entry_tools(policy, name, spec)


def _load_mcp_use(policy: Policy, data: dict) -> None:
    """Absent ``mcp_use`` is audit. A bad value is audit too.

    Absence is not a ``warnings`` entry. ``policy tools`` and ``policy mcp-use``
    say what it means for each psamvault-mcp version.
    An explicit mode, including ``audit``, clears ``mcp_use_implicit``.
    """
    if "mcp_use" not in data or data.get("mcp_use") is None:
        policy.mcp_use_implicit = True
        return
    mode = data.get("mcp_use")
    if isinstance(mode, str) and mode in mcp_use.MODES:
        policy.mcp_use = mode
        policy.mcp_use_implicit = False
        return
    policy.mcp_use_implicit = False
    policy.warnings.append(f"unknown mcp_use {mode!r} — using {mcp_use.DEFAULT_MODE}")


def _load_entry_tools(policy: Policy, name: str, spec: dict) -> None:
    """Fill tool and ask maps. Does not rewrite the file."""
    if "allow_tools" in spec:
        tools = spec.get("allow_tools")
        if tools is None:
            policy.entry_tools[name] = []
        elif not isinstance(tools, list):
            policy.warnings.append(f"entries[{name!r}].allow_tools must be a list — ignored")
            policy.entry_tools[name] = []
        else:
            accepted: list[str] = []
            for item in tools:
                verdict = mcp_use.judge(str(item), strict=False)
                if not verdict.normalized:
                    detail = verdict.problem or f"{item!r} is not a tool name"
                    policy.warnings.append(f"entries[{name!r}].allow_tools: {detail}")
                    continue
                if verdict.problem:
                    policy.warnings.append(f"entries[{name!r}].allow_tools: {verdict.problem}")
                if verdict.normalized not in accepted:
                    accepted.append(verdict.normalized)
            policy.entry_tools[name] = accepted

    if spec.get("mcp_use") is not None:
        mode = spec["mcp_use"]
        if not isinstance(mode, str) or mode not in mcp_use.MODES:
            policy.warnings.append(f"entries[{name!r}].mcp_use: unknown mode {mode!r} — using enforce")
            mode = mcp_use.MODE_ENFORCE
        policy.entry_modes[name] = mode

    if "ask_each_time" not in spec or spec.get("ask_each_time") is None:
        return
    flag = spec.get("ask_each_time")
    if isinstance(flag, bool):
        policy.entry_ask[name] = flag
        return
    policy.warnings.append(
        f"entries[{name!r}].ask_each_time must be true or false — treated as false"
    )
    policy.entry_ask[name] = False


def _load_export_paths(policy: Policy, data: dict) -> None:
    """Absolute file paths. The MCP ignores a relative one, so it is named here."""
    paths = data.get("export_paths")
    if paths is None:
        return
    if not isinstance(paths, list):
        policy.warnings.append("export_paths must be a list — ignored")
        return
    for item in paths:
        text = item.strip() if isinstance(item, str) else ""
        if not text or not os.path.isabs(os.path.expanduser(text)):
            policy.warnings.append(f"export_paths: {item!r} is not an absolute path — ignored")
            continue
        if text not in policy.export_paths:
            policy.export_paths.append(text)


def _load_allow_shell(policy: Policy, data: dict) -> None:
    spec = data.get("run_with_credential")
    if spec is None:
        return
    if not isinstance(spec, dict):
        policy.warnings.append("run_with_credential must be an object — ignored")
        return
    flag = spec.get("allow_shell")
    if flag is None:
        return
    if isinstance(flag, bool):
        policy.allow_shell = flag
        return
    policy.warnings.append("run_with_credential.allow_shell must be true or false — treated as false")


def matching_entry_key(entries: dict, name: str) -> str | None:
    """The stored key for ``name``. An exact match wins over a case-insensitive one."""
    wanted = name.strip()
    folded = wanted.casefold()
    fallback = None
    for key in entries:
        if not isinstance(key, str):
            continue
        if key == wanted:
            return key
        if key.strip().casefold() == folded and fallback is None:
            fallback = key
    return fallback


def read_document(path: Path | None = None) -> dict:
    """The raw policy object. Missing file is ``{}``.

    Raises :class:`PolicyDocumentError` when the file is unreadable or is not
    a JSON object — the editor must not replace it with a guess.
    """
    target = Path(path) if path is not None else POLICY_FILE
    if not target.exists():
        return {}
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyDocumentError(f"could not read {target}: {exc}") from exc
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        raise PolicyDocumentError(
            f"{target} is not valid JSON ({exc.msg}) — not rewritten"
        ) from exc
    if not isinstance(data, dict):
        raise PolicyDocumentError(f"{target} must contain a JSON object — not rewritten")
    return data


def write_document(data: dict, path: Path | None = None) -> None:
    """Atomically replace the policy file. Owner-only, other keys preserved by the caller."""
    target = Path(path) if path is not None else POLICY_FILE
    payload = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def _is_name(value: object, name: str) -> bool:
    return isinstance(value, str) and value.strip().casefold() == name.strip().casefold()


def names_entry(data: dict, name: str) -> bool:
    """Does the file have rules for exactly this name, or let an agent reveal it?"""
    entries, reveal = data.get("entries"), data.get("allow_entries")
    return (isinstance(entries, dict) and any(_is_name(key, name) for key in entries)) or (
        isinstance(reveal, list) and any(_is_name(item, name) for item in reveal)
    )


def forget_entry(name: str, path: Path | None = None) -> bool:
    """Remove every rule for this name. False when there was none, and then nothing is written.

    Only the exact name, in any case. Rules for a project key's leaf also cover other keys.
    """
    data = read_document(path)
    if not names_entry(data, name):
        return False
    if isinstance(data.get("entries"), dict):
        data["entries"] = {key: spec for key, spec in data["entries"].items() if not _is_name(key, name)}
    if isinstance(data.get("allow_entries"), list):
        data["allow_entries"] = [item for item in data["allow_entries"] if not _is_name(item, name)]
    write_document(data, path)
    return True


def entry_spec(data: dict, name: str, *, create: bool) -> tuple[str | None, dict | None, list | None]:
    """Return ``(key, spec, allow_hosts)`` or raise when the shape cannot be edited."""
    entries = data.get("entries", {})
    if entries is None:
        entries = {}
        if create:
            data["entries"] = entries
    if not isinstance(entries, dict):
        raise PolicyDocumentError("entries must be an object — not rewritten")
    key = matching_entry_key(entries, name)
    if key is None:
        if not create:
            return None, None, None
        key = name.strip()
        if not key:
            raise HostRejected("An entry name is required.")
        entries[key] = {}
        data["entries"] = entries
    spec = entries[key]
    if not isinstance(spec, dict):
        raise PolicyDocumentError(f"entries[{key!r}] must be an object — not rewritten")
    hosts = spec.get("allow_hosts", [])
    if hosts is None:
        hosts = []
    if not isinstance(hosts, list):
        raise PolicyDocumentError(
            f"entries[{key!r}].allow_hosts must be a list — not rewritten"
        )
    return key, spec, hosts


def add_allow_host(entry: str, host: str, path: Path | None = None) -> tuple[str, str, bool]:
    """Append one normalised host. Returns ``(entry_key, host, changed)``.

    ``changed`` is false when that host is already listed. A refused host
    raises :class:`HostRejected` and the file is not opened for writing.
    """
    verdict = allow_hosts.judge(host, strict=True)
    if verdict.problem or not verdict.normalized:
        raise HostRejected(verdict.problem or f"{host!r} is not a hostname.")
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    key, spec, hosts = entry_spec(data, entry, create=True)
    assert key is not None and spec is not None and hosts is not None
    if any(allow_hosts.same_host(str(item), verdict.normalized) for item in hosts):
        return key, verdict.normalized, False
    hosts.append(verdict.normalized)
    spec["allow_hosts"] = hosts
    write_document(data, target)
    return key, verdict.normalized, True


def remove_allow_host(entry: str, host: str, path: Path | None = None) -> tuple[str, list[str]]:
    """Remove every listed value that is this host. Returns ``(entry_key, removed)``.

    A value the grant command would refuse can still be removed: that is how
    a loopback address or a bare suffix leaves the file. ``removed`` is empty
    when nothing matched. The file is not written in that case.
    """
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    key, spec, hosts = entry_spec(data, entry, create=False)
    if key is None or spec is None or hosts is None:
        return entry.strip(), []
    kept: list = []
    removed: list[str] = []
    for item in hosts:
        if allow_hosts.same_host(str(item), host):
            removed.append(str(item))
        else:
            kept.append(item)
    if not removed:
        return key, []
    spec["allow_hosts"] = kept
    write_document(data, target)
    return key, removed


def _tool_list(spec: dict, key: str) -> list:
    tools = spec.get("allow_tools", [])
    if tools is None:
        tools = []
    if not isinstance(tools, list):
        raise PolicyDocumentError(
            f"entries[{key!r}].allow_tools must be a list — not rewritten"
        )
    return tools


def add_allow_tool(entry: str, tool: str, path: Path | None = None) -> tuple[str, str, bool]:
    """Append one tool. Returns ``(entry_key, tool, changed)``.

    ``changed`` is false when that tool is already listed. A tool that does
    not decrypt a secret raises :class:`ToolRejected` and the file is not
    opened for writing. Granting a tool does not set ``mcp_use``.
    """
    verdict = mcp_use.judge(tool, strict=True)
    if verdict.problem or not verdict.normalized or verdict.normalized not in mcp_use.TOOLS:
        raise ToolRejected(verdict.problem or f"{tool!r} is not an MCP tool that uses a stored secret.")
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    key, spec, _hosts = entry_spec(data, entry, create=True)
    assert key is not None and spec is not None
    tools = _tool_list(spec, key)
    if any(mcp_use.normalize_tool(str(item)) == verdict.normalized for item in tools):
        return key, verdict.normalized, False
    tools.append(verdict.normalized)
    spec["allow_tools"] = tools
    write_document(data, target)
    return key, verdict.normalized, True


def remove_allow_tool(entry: str, tool: str, path: Path | None = None) -> tuple[str, list[str]]:
    """Remove every listed value that is this tool. Returns ``(entry_key, removed)``.

    A value the grant command would refuse can still be removed. ``removed``
    is empty when nothing matched. The file is not written in that case.
    """
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    key, spec, _hosts = entry_spec(data, entry, create=False)
    if key is None or spec is None:
        return entry.strip(), []
    tools = _tool_list(spec, key)
    kept: list = []
    removed: list[str] = []
    for item in tools:
        if _same_tool(item, tool):
            removed.append(str(item))
        else:
            kept.append(item)
    if not removed:
        return key, []
    spec["allow_tools"] = kept
    write_document(data, target)
    return key, removed


def _same_tool(stored, query: str) -> bool:
    if str(stored).strip().casefold() == str(query).strip().casefold():
        return True
    left = mcp_use.normalize_tool(str(stored))
    right = mcp_use.normalize_tool(query)
    return bool(left and right and left == right)


def set_ask_each_time(entry: str, enabled: bool, path: Path | None = None) -> tuple[str, bool, bool]:
    """Set ``ask_each_time``. Returns ``(entry_key, enabled, changed)``."""
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    key, spec, _hosts = entry_spec(data, entry, create=True)
    assert key is not None and spec is not None
    current = spec.get("ask_each_time", None)
    if current is enabled:
        return key, enabled, False
    spec["ask_each_time"] = bool(enabled)
    write_document(data, target)
    return key, bool(enabled), True


def set_mcp_use(mode: str | None, path: Path | None = None) -> tuple[str | None, bool]:
    """Set the top-level ``mcp_use`` mode, or remove it when None. Returns ``(mode, changed)``."""
    if mode is not None and mode not in mcp_use.MODES:
        raise McpUseRejected(f"{mode!r} is not an mcp_use mode. Use audit, enforce, or off.")
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    if data.get("mcp_use") == mode:
        return mode, False
    if mode is None:
        del data["mcp_use"]
    else:
        data["mcp_use"] = mode
    write_document(data, target)
    return mode, True


def set_entry_modes(names: list[str], mode: str | None, path: Path | None = None) -> list[str]:
    """Set ``mcp_use`` for each entry, or remove it when ``mode`` is None. One write.

    Returns the policy keys that changed. The file is not written when none did.
    """
    if mode is not None and mode not in mcp_use.MODES:
        raise McpUseRejected(f"{mode!r} is not an mcp_use mode. Use audit, enforce, or off.")
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    changed: list[str] = []
    for name in names:
        key, spec, _hosts = entry_spec(data, name, create=mode is not None)
        if key is None or spec is None or spec.get("mcp_use") == mode:
            continue
        if mode is None:
            del spec["mcp_use"]
        else:
            spec["mcp_use"] = mode
        changed.append(key)
    if changed:
        write_document(data, target)
    return changed


def same_file(left: str, right: str) -> bool:
    """One file, however it is spelled: ``~``, ``..``, a link, or Windows case."""
    def real(value: str) -> str:
        return os.path.normcase(os.path.realpath(os.path.expanduser(value.strip())))

    return real(str(left)) == real(str(right))


def judge_export_path(value: str) -> str:
    """The absolute path to store. Raises :class:`PathRejected` when it is not one file."""
    text = (value or "").strip()
    if not text:
        raise PathRejected("A file path is required.")
    if text.endswith(("/", os.sep)):
        raise PathRejected(f"{value!r} is a folder. Name the file itself, for example its .env.")
    target = os.path.abspath(os.path.expanduser(text))
    if os.path.isdir(target):
        raise PathRejected(f"{target} is a folder. Name the file itself, for example its .env.")
    own = os.path.realpath(CONFIG_DIR)
    real = os.path.normcase(os.path.realpath(target))
    if real == os.path.normcase(own) or real.startswith(os.path.normcase(own) + os.sep):
        raise PathRejected(f"{target} belongs to psamvault. Exporting a key there would damage it.")
    return target


def _names_file(item: object, value: str) -> bool:
    """The stored value allows this file. A relative one is ignored on load, so it allows nothing."""
    if not isinstance(item, str) or not os.path.isabs(os.path.expanduser(item.strip())):
        return False
    return same_file(item, value)


def export_path_allowed(value: str, path: Path | None = None) -> bool:
    """Whether a stored value already allows this file."""
    target = Path(path) if path is not None else POLICY_FILE
    return any(_names_file(item, value) for item in _path_list(read_document(target)))


def _path_list(data: dict) -> list:
    paths = data.get("export_paths", [])
    if paths is None:
        return []
    if not isinstance(paths, list):
        raise PolicyDocumentError("export_paths must be a list — not rewritten")
    return paths


def add_export_path(value: str, path: Path | None = None) -> tuple[str, bool]:
    """Append one file. Returns ``(stored_path, changed)``."""
    wanted = judge_export_path(value)
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    paths = _path_list(data)
    if any(_names_file(item, wanted) for item in paths):
        return wanted, False
    paths.append(wanted)
    data["export_paths"] = paths
    write_document(data, target)
    return wanted, True


def listed_export_paths(value: str, path: Path | None = None) -> list[str]:
    """The stored values that are this file, or are written exactly like it."""
    target = Path(path) if path is not None else POLICY_FILE
    return [
        str(item)
        for item in _path_list(read_document(target))
        if str(item).strip() == value.strip()
        or (isinstance(item, str) and item.strip() and value.strip() and same_file(item, value))
    ]


def remove_export_path(value: str, path: Path | None = None) -> list[str]:
    """Remove every stored value that is this file. The file is not written when none is."""
    target = Path(path) if path is not None else POLICY_FILE
    removed = listed_export_paths(value, target)
    if not removed:
        return []
    data = read_document(target)
    data["export_paths"] = [item for item in _path_list(data) if str(item) not in removed]
    write_document(data, target)
    return removed


def _run_with_credential(data: dict) -> dict:
    spec = data.get("run_with_credential")
    if spec is None:
        return {}
    if not isinstance(spec, dict):
        raise PolicyDocumentError("run_with_credential must be an object — not rewritten")
    return spec


def shell_allowed(path: Path | None = None) -> bool:
    """The setting in the file. Unlike :func:`load`, raises when the file cannot be read."""
    return _run_with_credential(read_document(path)).get("allow_shell") is True


def set_allow_shell(enabled: bool, path: Path | None = None) -> bool:
    """Set ``run_with_credential.allow_shell``. Returns whether the file changed."""
    target = Path(path) if path is not None else POLICY_FILE
    data = read_document(target)
    spec = _run_with_credential(data)
    if spec.get("allow_shell") is enabled:
        return False
    spec["allow_shell"] = bool(enabled)
    data["run_with_credential"] = spec
    write_document(data, target)
    return True


def mcp_entry_names(entry: str) -> set[str]:
    """Names ``allow_hosts`` already treats as this entry: the argument and its leaf.

    Compared case-insensitively. ``project/.env/KEY`` also matches a policy key
    ``KEY``. The editor commands do not use this when they write a key.
    """
    text = (entry or "").strip()
    if not text:
        return set()
    names = {text.casefold()}
    leaf = text.rsplit("/", 1)[-1].strip()
    if leaf:
        names.add(leaf.casefold())
    return names


def mcp_use_notice(loaded: Policy) -> str | None:
    """The planned-flip sentence when ``mcp_use`` was not in the file."""
    return mcp_use.absent_default_notice(implicit=loaded.mcp_use_implicit)


def entry_mode(loaded: Policy, entry: str) -> str | None:
    """The mode a human set for this entry alone, or None when it follows ``mcp_use``.

    A policy key with the entry's own name wins over one that is only its leaf. A bare
    name can also be looked up as ``project/.env/KEY``, so a policy key ending in it
    counts too, but only to refuse more: otherwise leaving the project out of the name
    would get around ``enforce``.
    """
    text = (entry or "").strip().casefold()
    leaf = text.rsplit("/", 1)[-1].strip()
    own, by_leaf, longer = [], [], []
    for name, mode in loaded.entry_modes.items():
        key = name.strip().casefold()
        if key == text:
            own.append(mode)
        elif key == leaf:
            by_leaf.append(mode)
        elif key.rsplit("/", 1)[-1].strip() == text:
            longer.append(mode)
    found = own or by_leaf
    if mcp_use.MODE_ENFORCE in found + longer:
        return mcp_use.MODE_ENFORCE
    if mcp_use.MODE_AUDIT in found:
        return mcp_use.MODE_AUDIT
    return mcp_use.MODE_OFF if found else None


def entry_tools(loaded: Policy, entry: str) -> list[str]:
    """Every tool listed for this entry, under its own name or its leaf."""
    wanted = mcp_entry_names(entry)
    tools: list[str] = []
    for name, listed in loaded.entry_tools.items():
        if name.strip().casefold() in wanted:
            tools += [item for item in listed if item not in tools]
    return tools


def mcp_plan(loaded: Policy, entry: str, tool: str) -> mcp_use.McpPlan:
    """The decision the MCP should make for one use of one entry, before elicitation.

    Every policy key whose trimmed name casefolds to the argument or its leaf
    contributes. Tool lists are unioned. ``ask`` is true only under
    ``enforce`` when a match has ``ask_each_time`` and the use is allowed.
    ``notice`` is set when ``mcp_use`` was absent. That is the same name rule
    as ``allow_hosts``. :func:`entry_mode` replaces ``mcp_use`` when it has one.
    """
    wanted = mcp_entry_names(entry)
    tools = entry_tools(loaded, entry)
    own_mode = entry_mode(loaded, entry)
    mode = own_mode or loaded.mcp_use
    flag = False
    for name, enabled in loaded.entry_ask.items():
        if name.strip().casefold() in wanted and enabled:
            flag = True
    decision, reason = mcp_use.decide(mode, tools, tool)
    ask = mcp_use.should_ask(mode, decision, ask_each_time=flag)
    return mcp_use.McpPlan(
        decision=decision,
        reason=reason,
        ask=ask,
        mcp_use=mode,
        notice=None if own_mode else mcp_use_notice(loaded),
    )


def entry_allowed(policy: Policy, entry: str | None) -> bool:
    """Is this entry explicitly allowlisted (case-insensitive exact match)?"""
    if not entry:
        return False
    wanted = entry.strip().casefold()
    return any(wanted == allowed.strip().casefold() for allowed in policy.allow_entries)


def decide(policy: Policy, verdict: str, entry: str | None = None) -> str:
    """Return :data:`ALLOW` or :data:`DENY` for a caller verdict."""
    if verdict == "human":
        return ALLOW
    if entry_allowed(policy, entry):
        return ALLOW
    if policy.reveal == MODE_OPEN:
        return ALLOW
    if verdict == "agent":
        return DENY
    # verdict == "uncertain": a plain pipe or a script, no positive agent signal
    return ALLOW if policy.reveal == MODE_HUMAN_ONLY else DENY
