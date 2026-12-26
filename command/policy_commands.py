"""``psamvault policy`` — where a stored secret may be sent, and which MCP tool may use it.

``allow_entries`` in ``policy.json`` is the reveal list: names an agent may
print. ``entries.<name>.allow_hosts`` is the destination list: hosts the MCP
may send that entry's secret to. ``entries.<name>.allow_tools`` is the MCP
tool list: which tools may use that entry once ``mcp_use`` is ``enforce``.
``ask_each_time`` is the flag a later in-chat question will read.
``entries.<name>.mcp_use`` is a mode for that entry alone.

Grants, revocations, the flag and the mode are a human action. An agent is
refused, and a pipe cannot answer the confirmation, for the same reason
``approve`` requires a real terminal. Listing is not a grant. An agent may
list hosts, tools, and the current mode.

This does not reveal a secret, and it does not override the MCP's block on
loopback, private, and link-local addresses. Granting a tool does not turn
enforcement on. What an absent ``mcp_use`` means depends on the installed
psamvault-mcp: ``audit`` before 0.7.0, ``enforce`` with three tools allowed from
0.7.0.

``export_paths`` lists the files the export tools may write a key into, and
``run_with_credential.allow_shell`` says whether a command may use the shell.
Both are for the whole vault, not for one entry.
"""
from typing import Optional

import typer

import allow_hosts
import api_client
import audit
import caller
import mcp_use
import policy
import session
from error_ui import print_error
from errors import NotFoundError, PsamVaultError

app = typer.Typer(
    name="policy",
    help="Where a secret may be sent, and which MCP tool may use it (not the reveal list)",
)

# What kind of entry a name resolves to. The third item is the api_client reader.
# The result is only a kind. The entry body is never printed.
_LOOKUPS = (
    ("site", "site_name", "get_vault_entry"),
    ("API key", "name", "get_api_key_entry"),
    ("note", "title", "get_note_entry"),
)


@app.callback(invoke_without_command=True)
def policy_help(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo("""
psamvault policy — what psamvault-mcp may do with your secrets
  ──────────────────────────────────────────────────────────────────────────────

  Destinations: where a secret may be sent
    allow-host <entry> <host>            allow one host
    remove-host <entry> <host>           stop allowing it
    hosts [entry]                        list the allowed hosts

  MCP tools: which tool may use a secret
    allow-tool <entry> <tool>            allow one tool
    remove-tool <entry> <tool>           stop allowing it
    ask-each-time <entry> on|off         ask you in chat before each use
    tools [entry]                        list the allowed tools and the mode

  Mode: what happens to a tool you have not listed
    mcp-use                              show the mode
    mcp-use audit|enforce|off            set it for the whole vault
    mode <mode> <entry>...               set it for 1 to 3 entries only
    mode inherit <entry>...              let an entry follow the vault again

  Export files: where an export tool may write a key
    allow-path <file>                    allow one file
    remove-path <file>                   stop allowing it
    paths                                list the allowed files

  Shell: whether run_with_credential may use pipes, && and redirects
    allow-shell                          show the setting
    allow-shell on|off                   change it

  Examples
    psamvault policy allow-host ledger-key api.ledger.example
    psamvault policy allow-tool ledger-key use_credential
    psamvault policy mode enforce ledger-key github.com

  Good to know
    • Only you can change these settings. An agent can list them.
    • None of them shows a secret. To let an agent print one, use  psamvault approve
    • psamvault policy <command> --help  explains one command
""")


def _locate_entry(name: str) -> str | None:
    """Return "site" / "API key" / "note", or None when no entry has this name."""
    session_data = api_client.ensure_session()
    for kind, argument, reader in _LOOKUPS:
        try:
            getattr(api_client, reader)(
                access_token=session_data["access_token"],
                refresh_token=session_data["refresh_token"],
                **{argument: name},
            )
            return kind
        except NotFoundError:
            continue
    return None


def _entry_note(name: str, *, saved: str = "host") -> str | None:
    """Warn when the name is not a vault entry. Never include a secret."""
    if not session.is_logged_in():
        return f"Not logged in, so this did not check whether '{name}' exists."
    try:
        kind = _locate_entry(name)
    except PsamVaultError as exc:
        return (
            f"Could not check whether '{name}' exists ({exc.message}). "
            f"The {saved} will still be saved."
        )
    except typer.Exit:
        return f"Could not check whether '{name}' exists. The {saved} will still be saved."
    if kind is None:
        return (
            f"No vault entry named '{name}' was found (checked sites, API keys and notes). "
            f"The {saved} is saved anyway and applies when an entry with that name exists."
        )
    return None


def _refuse_agent(
    action: str,
    entry: str | None,
    host: str | None = None,
    *,
    tool: str | None = None,
) -> caller.CallerVerdict:
    """Return the human verdict, or exit when the caller is an agent."""
    verdict = caller.classify(with_ancestry=True)
    if verdict.is_agent:
        active = policy.load()
        audit.record(
            command=f"policy {action}",
            decision=audit.DECISION_DENY,
            caller=verdict.verdict,
            entry=entry,
            host=host,
            tool=tool,
            signals=list(verdict.signals),
            tty=verdict.tty,
            policy_mode=active.reveal,
        )
        print_error(
            PsamVaultError(
                f"psamvault policy {action} is blocked in this context (agent terminal detected).",
                hint=(
                    "Run it yourself in a terminal. "
                    "There is no flag an agent can pass to change this."
                ),
            )
        )
        raise typer.Exit(code=1)
    return verdict


def _require_terminal(action: str) -> None:
    if caller.tty_present():
        return
    print_error(
        PsamVaultError(
            f"policy {action} needs a real terminal — stdin and stdout must both be a TTY.",
            hint="An agent or a pipe cannot change a destination allow list. Run this yourself.",
        )
    )
    raise typer.Exit(code=1)


def _confirm(prompt: str, cancelled: str) -> None:
    try:
        accepted = typer.confirm(prompt)
    except typer.Abort:
        accepted = False
    if not accepted:
        typer.echo(cancelled)
        raise typer.Exit(code=1)


def _record(
    action: str,
    decision: str,
    verdict: caller.CallerVerdict,
    entry: str | None,
    host: str | None = None,
    *,
    tool: str | None = None,
    ask: bool | None = None,
    mcp_mode: str | None = None,
) -> None:
    active = policy.load()
    audit.record(
        command=f"policy {action}",
        decision=decision,
        caller=verdict.verdict,
        entry=entry,
        host=host,
        tool=tool,
        ask=ask,
        mcp_use=mcp_mode,
        signals=list(verdict.signals),
        tty=verdict.tty,
        policy_mode=active.reveal,
    )


_RULE = "─" * 45


def _title(text: str) -> None:
    typer.echo(f"  {text}\n  {_RULE}")


def _warnings(loaded: policy.Policy) -> None:
    for warning in loaded.warnings:
        typer.echo(f"  ! {warning}")
    if loaded.warnings:
        typer.echo("")


def _commands(heading: str, rows: list[tuple[str, str]]) -> None:
    """A heading, then one whole command per line with what it does."""
    typer.echo(f"\n  {heading}")
    width = max(len(command) for command, _ in rows)
    for command, effect in rows:
        typer.echo(f"    {command:<{width}}   {effect}")


def _mode_sentence(mode: str) -> str:
    if mode == mcp_use.MODE_ENFORCE:
        return "A tool that is not listed is refused."
    if mode == mcp_use.MODE_OFF:
        return "The tool list is not consulted. Uses are still recorded."
    return "Unlisted tools are recorded and not refused."


def _mcp_names(loaded: policy.Policy) -> list[str]:
    names: list[str] = []
    for name in [*loaded.entry_tools, *loaded.entry_ask, *loaded.entry_modes]:
        if name not in names:
            names.append(name)
    return names


def _fail(exc: Exception) -> None:
    message = getattr(exc, "message", None) or str(exc)
    print_error(PsamVaultError(message))
    raise typer.Exit(code=1)


@app.command("allow-host")
def allow_host(
    entry: str = typer.Argument(..., help="Vault entry name: a site, an API key name, or a note title"),
    host: str = typer.Argument(
        ...,
        help="Hostname to allow, or *.example.com for that domain and its subdomains",
    ),
):
    """
    Allow one destination host for one entry.

    \b
    Examples:
        psamvault policy allow-host ledger-key api.ledger.example
        psamvault policy allow-host github.com '*.ghcr.io'

    \b
    Writes entries["<entry>"].allow_hosts in ~/.psamvault/policy.json.
    A human runs this in a terminal. It does not reveal the secret, and it
    does not change who may print one (that is allow_entries / approve).
    """
    verdict = allow_hosts.judge(host, strict=True)
    if verdict.problem or not verdict.normalized:
        _fail(policy.HostRejected(verdict.problem or f"{host!r} is not a hostname."))
    normalized = verdict.normalized
    caller_verdict = _refuse_agent("allow-host", entry, normalized)
    _require_terminal("allow-host")

    try:
        data = policy.read_document()
        key, _spec, hosts = policy.entry_spec(data, entry, create=False)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if key is not None and hosts is not None and any(
        allow_hosts.same_host(str(item), normalized) for item in hosts
    ):
        typer.echo(f"  {normalized} is already allowed for '{key}'.\n")
        return

    note = _entry_note(entry)
    if note:
        typer.echo(f"  Note: {note}")
    scope = "that host and its subdomains" if normalized.startswith("*.") else "that host"
    typer.echo(
        f"\n  About to allow {normalized} to receive the secret for '{entry}'."
        f"\n  This covers {scope}. It does not reveal the secret."
        f"\n  Loopback, private and link-local addresses stay blocked.\n"
    )
    _confirm(
        f"  Allow '{normalized}' for '{entry}'?",
        "  Cancelled. No host was allowed.\n",
    )
    try:
        stored_key, stored_host, changed = policy.add_allow_host(entry, normalized)
    except (policy.HostRejected, policy.PolicyDocumentError) as exc:
        _fail(exc)
        return
    if not changed:
        typer.echo(f"  {stored_host} is already allowed for '{stored_key}'.\n")
        return
    _record("allow-host", audit.DECISION_GRANTED, caller_verdict, stored_key, stored_host)
    typer.echo(f"  ✓ Allowed {stored_host} for '{stored_key}'.")
    typer.echo(
        "  → psamvault-mcp will send that entry's secret to this host"
        + (" and its subdomains." if stored_host.startswith("*.") else ".")
    )
    typer.echo("  → This does not reveal the secret. Run  psamvault policy hosts  to see the list.\n")


@app.command("remove-host")
def remove_host(
    entry: str = typer.Argument(..., help="Vault entry name the host was allowed for"),
    host: str = typer.Argument(..., help="Hostname to remove from that entry's allow_hosts"),
):
    """
    Remove one destination host from one entry.

    \b
    Examples:
        psamvault policy remove-host ledger-key api.ledger.example

    \b
    A human runs this in a terminal. A value that could not be granted
    (a loopback address, a bare public suffix) can still be removed.
    """
    recorded = allow_hosts.judge(host, strict=False).normalized or host.strip()
    caller_verdict = _refuse_agent("remove-host", entry, recorded)
    _require_terminal("remove-host")
    try:
        key, removed_preview = _peek_removal(entry, host)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not removed_preview:
        print_error(
            PsamVaultError(
                f"{host!r} is not an allow_hosts value for '{entry}'.",
                hint="psamvault policy hosts   lists what is configured.",
            )
        )
        raise typer.Exit(code=1)

    note = _entry_note(entry)
    if note:
        typer.echo(f"  Note: {note}")
    shown = ", ".join(removed_preview)
    typer.echo(
        f"\n  About to stop allowing {shown} for '{key}'."
        f"\n  The secret can no longer be sent there unless the entry already owns that host.\n"
    )
    _confirm(
        f"  Remove '{shown}' from '{key}'?",
        "  Cancelled. No host was removed.\n",
    )
    try:
        stored_key, removed = policy.remove_allow_host(entry, host)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not removed:
        print_error(PsamVaultError(f"{host!r} is not an allow_hosts value for '{entry}'."))
        raise typer.Exit(code=1)
    _record("remove-host", audit.DECISION_REVOKED, caller_verdict, stored_key, recorded)
    typer.echo(f"  ✓ Removed {', '.join(removed)} from '{stored_key}'.\n")


def _peek_removal(entry: str, host: str) -> tuple[str, list[str]]:
    data = policy.read_document()
    key, _spec, hosts = policy.entry_spec(data, entry, create=False)
    if key is None or hosts is None:
        return entry.strip(), []
    removed = [str(item) for item in hosts if allow_hosts.same_host(str(item), host)]
    return key, removed


@app.command("hosts")
def hosts(
    entry: Optional[str] = typer.Argument(
        None, help="Entry to list. Omit to list every entry that has a destination list."
    ),
):
    """
    List destination hosts. Per entry, or every entry.

    \b
    Examples:
        psamvault policy hosts
        psamvault policy hosts ledger-key

    \b
    An agent may run this. It prints hostnames and warnings, never a secret.
    A bad value already in the file is reported here and is not treated as allowed.
    """
    loaded = policy.load()
    _title("Allowed destinations")
    _warnings(loaded)

    if entry is not None:
        key = policy.matching_entry_key(loaded.entry_hosts, entry)
        _print_entry(key or entry, loaded.entry_hosts.get(key, []) if key else [])
        return

    if not loaded.entry_hosts:
        typer.echo("  No extra hosts are allowed.\n")
        typer.echo("  Always allowed")
        typer.echo("    • a site password: its own domain")
        typer.echo("    • an API key: the hosts of its own service")
        _commands("Allow another host", [
            ("psamvault policy allow-host <entry> <host>", "for one entry"),
        ])
        typer.echo("")
        return
    for name, allowed in loaded.entry_hosts.items():
        _print_entry(name, allowed)


def _print_entry(name: str, allowed: list[str]) -> None:
    typer.echo(f"  {name}")
    for host in allowed:
        typer.echo(f"    • {host}")
    if not allowed:
        typer.echo("    (no hosts)")
    typer.echo("")


@app.command("allow-tool")
def allow_tool(
    entry: str = typer.Argument(..., help="Vault entry name: a site, an API key name, or a note title"),
    tool: str = typer.Argument(..., help="MCP tool that may use this entry, for example use_credential"),
):
    """
    Allow one MCP tool to use one entry.

    \b
    Examples:
        psamvault policy allow-tool ledger-key use_credential
        psamvault policy allow-tool github.com browser_login

    \b
    Writes entries["<entry>"].allow_tools in ~/.psamvault/policy.json.
    A human runs this in a terminal. It does not reveal the secret, and it
    does not turn mcp_use from audit to enforce.
    """
    verdict = mcp_use.judge(tool, strict=True)
    if verdict.problem or not verdict.normalized or verdict.normalized not in mcp_use.TOOLS:
        _fail(policy.ToolRejected(
            verdict.problem or f"{tool!r} is not an MCP tool that uses a stored secret."
        ))
    normalized = verdict.normalized
    assert normalized is not None
    caller_verdict = _refuse_agent("allow-tool", entry, tool=normalized)
    _require_terminal("allow-tool")

    try:
        data = policy.read_document()
        key, spec, _hosts = policy.entry_spec(data, entry, create=False)
        already = False
        if key is not None and spec is not None and isinstance(spec.get("allow_tools", []), list):
            already = any(mcp_use.normalize_tool(str(item)) == normalized for item in spec.get("allow_tools", []) or [])
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if already and key is not None:
        typer.echo(f"  {normalized} is already allowed for '{key}'.\n")
        return

    note = _entry_note(entry, saved="tool")
    if note:
        typer.echo(f"  Note: {note}")
    typer.echo(
        f"\n  About to allow {normalized} to use the secret for '{entry}'."
        f"\n  This does not reveal the secret, and it does not turn enforcement on.\n"
    )
    _confirm(
        f"  Allow '{normalized}' for '{entry}'?",
        "  Cancelled. No tool was allowed.\n",
    )
    try:
        stored_key, stored_tool, changed = policy.add_allow_tool(entry, normalized)
    except (policy.ToolRejected, policy.PolicyDocumentError) as exc:
        _fail(exc)
        return
    if not changed:
        typer.echo(f"  {stored_tool} is already allowed for '{stored_key}'.\n")
        return
    _record("allow-tool", audit.DECISION_GRANTED, caller_verdict, stored_key, tool=stored_tool)
    loaded = policy.load()
    typer.echo(f"  ✓ Allowed {stored_tool} to use '{stored_key}'.")
    if loaded.mcp_use_implicit:
        typer.echo("  → mcp_use is not set. psamvault-mcp 0.7.0 or later uses this list; earlier versions only record it.")
    else:
        typer.echo(f"  → mcp_use is {loaded.mcp_use}. {_mode_sentence(loaded.mcp_use)}")
    if loaded.mcp_use == mcp_use.MODE_AUDIT and not loaded.mcp_use_implicit:
        typer.echo("  → Run  psamvault policy mcp-use enforce  when an unlisted tool should be refused.")
    typer.echo("  → This does not reveal the secret. Run  psamvault policy tools  to see the list.\n")


@app.command("remove-tool")
def remove_tool(
    entry: str = typer.Argument(..., help="Vault entry name the tool was allowed for"),
    tool: str = typer.Argument(..., help="MCP tool to remove from that entry's allow_tools"),
):
    """
    Remove one MCP tool from one entry.

    \b
    Examples:
        psamvault policy remove-tool ledger-key use_credential

    \b
    A human runs this in a terminal. A value that could not be granted
    can still be removed.
    """
    recorded = mcp_use.normalize_tool(tool) or tool.strip()
    caller_verdict = _refuse_agent("remove-tool", entry, tool=recorded)
    _require_terminal("remove-tool")
    try:
        key, removed_preview = _peek_tool_removal(entry, tool)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not removed_preview:
        print_error(
            PsamVaultError(
                f"{tool!r} is not an allow_tools value for '{entry}'.",
                hint="psamvault policy tools   lists what is configured.",
            )
        )
        raise typer.Exit(code=1)

    note = _entry_note(entry, saved="tool")
    if note:
        typer.echo(f"  Note: {note}")
    shown = ", ".join(removed_preview)
    typer.echo(
        f"\n  About to stop allowing {shown} to use '{key}'."
        f"\n  That tool can no longer use the secret once mcp_use is enforce.\n"
    )
    _confirm(
        f"  Remove '{shown}' from '{key}'?",
        "  Cancelled. No tool was removed.\n",
    )
    try:
        stored_key, removed = policy.remove_allow_tool(entry, tool)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not removed:
        print_error(PsamVaultError(f"{tool!r} is not an allow_tools value for '{entry}'."))
        raise typer.Exit(code=1)
    canonical = mcp_use.normalize_tool(tool) or recorded
    _record("remove-tool", audit.DECISION_REVOKED, caller_verdict, stored_key, tool=canonical)
    typer.echo(f"  ✓ Removed {', '.join(removed)} from '{stored_key}'.\n")


def _peek_tool_removal(entry: str, tool: str) -> tuple[str, list[str]]:
    data = policy.read_document()
    key, spec, _hosts = policy.entry_spec(data, entry, create=False)
    if key is None or spec is None:
        return entry.strip(), []
    tools = spec.get("allow_tools", [])
    if not isinstance(tools, list):
        raise policy.PolicyDocumentError(
            f"entries[{key!r}].allow_tools must be a list — not rewritten"
        )
    removed = [str(item) for item in tools if _stored_tool_matches(item, tool)]
    return key, removed


def _stored_tool_matches(stored, query: str) -> bool:
    if str(stored).strip().casefold() == str(query).strip().casefold():
        return True
    left = mcp_use.normalize_tool(str(stored))
    right = mcp_use.normalize_tool(query)
    return bool(left and right and left == right)


@app.command("tools")
def tools(
    entry: Optional[str] = typer.Argument(
        None, help="Entry to list. Omit to list every entry that has an MCP tool policy."
    ),
):
    """
    List MCP tools allowed to use each entry, and the mcp_use mode.

    \b
    Examples:
        psamvault policy tools
        psamvault policy tools ledger-key

    \b
    An agent may run this. It prints tool names and the ask-each-time flag,
    never a secret. It does not change the file.
    """
    loaded = policy.load()
    _title("MCP tools")
    _warnings(loaded)
    _print_mode(loaded)
    if loaded.mcp_use_implicit:
        _commands("Keep every tool allowed", [
            ("psamvault policy mcp-use audit", "each use is still recorded"),
        ])
    typer.echo("")
    if entry is not None:
        _print_tools(loaded, entry)
        return
    names = _mcp_names(loaded)
    if not names:
        typer.echo("  No tools are listed for any entry.")
        _commands("Allow a tool", [
            ("psamvault policy allow-tool <entry> <tool>", "for one entry"),
        ])
        typer.echo("")
        return
    for name in names:
        _print_tools(loaded, name)


def _print_mode(loaded: policy.Policy) -> None:
    """The mode of the vault and what it does."""
    if policy.mcp_use_notice(loaded) is None:
        typer.echo(f"  mcp_use: {loaded.mcp_use}")
        typer.echo(f"    {_mode_sentence(loaded.mcp_use)}")
        return
    starters = mcp_use.STARTER_TOOLS
    typer.echo("  mcp_use: not set\n")
    typer.echo("  What that means")
    typer.echo("    • psamvault-mcp 0.7.0 or later:")
    typer.echo(f"        only {', '.join(starters[:-1])} and {starters[-1]} may use a secret,")
    typer.echo("        unless you list another tool for the entry")
    typer.echo("    • psamvault-mcp before 0.7.0:")
    typer.echo("        every tool may use a secret, and each use is recorded")


def _print_mode_help() -> None:
    _commands("Set the mode", [
        ("psamvault policy mcp-use audit", "allow every tool and record each use"),
        ("psamvault policy mcp-use enforce", "refuse a tool you have not listed"),
        ("psamvault policy mcp-use off", "ignore the lists, still record each use"),
    ])
    _commands("Set it for 1 to 3 entries only", [
        ("psamvault policy mode enforce <entry>...", "the other entries stay as they are"),
    ])
    typer.echo("")


def _print_tools(loaded: policy.Policy, entry: str) -> None:
    names = {name: None for name in _mcp_names(loaded)}
    key = policy.matching_entry_key(names, entry)
    allowed = loaded.entry_tools.get(key, []) if key else []
    ask = loaded.entry_ask.get(key, False) if key else False
    own_mode = loaded.entry_modes.get(key) if key else None
    typer.echo(f"  {key or entry}")
    for name in allowed:
        typer.echo(f"    • {name}")
    if not allowed:
        typer.echo("    (no tools)")
    typer.echo(f"    ask_each_time: {'yes' if ask else 'no'}")
    if own_mode:
        typer.echo(f"    mcp_use: {own_mode} (this entry only, psamvault-mcp 0.7.0 or later)")
    typer.echo("")


@app.command("ask-each-time")
def ask_each_time(
    entry: str = typer.Argument(..., help="Vault entry name: a site, an API key name, or a note title"),
    state: str = typer.Argument(..., help="on or off"),
):
    """
    Store whether each MCP use of one entry must be confirmed in chat.

    \b
    Examples:
        psamvault policy ask-each-time ledger-key on
        psamvault policy ask-each-time ledger-key off

    \b
    Writes entries["<entry>"].ask_each_time. A human runs this in a terminal.
    The CLI does not ask at use time. psamvault-mcp will, once it enforces
    this flag. This does not reveal the secret.
    """
    folded = state.strip().lower()
    if folded not in ("on", "off"):
        _fail(policy.McpUseRejected(f"{state!r} is not on or off."))
    enabled = folded == "on"
    caller_verdict = _refuse_agent("ask-each-time", entry)
    _require_terminal("ask-each-time")
    try:
        data = policy.read_document()
        key, spec, _hosts = policy.entry_spec(data, entry, create=False)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if key is not None and spec is not None and spec.get("ask_each_time", None) is enabled:
        typer.echo(f"  ask_each_time is already {'on' if enabled else 'off'} for '{key}'.\n")
        return

    note = _entry_note(entry, saved="flag")
    if note:
        typer.echo(f"  Note: {note}")
    if enabled:
        typer.echo(
            f"\n  About to require an in-chat yes before each MCP use of '{entry}'."
            f"\n  psamvault-mcp asks. This command only stores the flag."
            f"\n  A use that is already refused is not asked. This does not reveal the secret.\n"
        )
    else:
        typer.echo(
            f"\n  About to stop requiring an in-chat yes for '{entry}'."
            f"\n  The tool list is unchanged. This does not reveal the secret.\n"
        )
    _confirm(
        f"  Set ask_each_time {'on' if enabled else 'off'} for '{entry}'?",
        "  Cancelled. ask_each_time was not changed.\n",
    )
    try:
        stored_key, stored_flag, changed = policy.set_ask_each_time(entry, enabled)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not changed:
        typer.echo(f"  ask_each_time is already {'on' if stored_flag else 'off'} for '{stored_key}'.\n")
        return
    _record("ask-each-time", audit.DECISION_SET, caller_verdict, stored_key, ask=stored_flag)
    typer.echo(f"  ✓ ask_each_time is {'on' if stored_flag else 'off'} for '{stored_key}'.")
    typer.echo("  → This does not reveal the secret. Run  psamvault policy tools  to see the flag.\n")


@app.command("mcp-use")
def mcp_use_command(
    mode: Optional[str] = typer.Argument(
        None, help="audit, enforce, or off. Omit to show the current mode."
    ),
):
    """
    Show or set whether an unlisted MCP tool is refused.

    \b
    Examples:
        psamvault policy mcp-use
        psamvault policy mcp-use enforce
        psamvault policy mcp-use audit

    \b
    audit records every use and does not refuse an unlisted tool. enforce
    refuses anything not listed. off does not consult the list. When nothing is
    set, psamvault-mcp 0.7.0 and later allow only use_credential, browser_login
    and verify_api_key, and earlier versions act like audit. Showing the mode is
    allowed for an agent. Setting it is not.
    """
    if mode is None:
        loaded = policy.load()
        _title("MCP-use mode")
        _warnings(loaded)
        _print_mode(loaded)
        if loaded.entry_modes:
            typer.echo("\n  Entries with their own mode (psamvault-mcp 0.7.0 or later)")
            for name, own_mode in loaded.entry_modes.items():
                typer.echo(f"    • {name}: {own_mode}")
        _print_mode_help()
        return

    normalized = mode.strip().lower()
    if normalized not in mcp_use.MODES:
        _fail(policy.McpUseRejected(
            f"{mode!r} is not an mcp_use mode. Use audit, enforce, or off."
        ))
    caller_verdict = _refuse_agent("mcp-use", None)
    _require_terminal("mcp-use")
    try:
        # Compare the raw key. data.get("mcp_use", "audit") treats a missing
        # key as already audit, so the command never writes it and the
        # future-enforce notice keeps printing. Absence is not an explicit audit.
        current = policy.read_document().get("mcp_use")
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if current == normalized:
        typer.echo(f"  mcp_use is already {normalized}.\n")
        return

    loaded = policy.load()
    typer.echo(f"\n  About to set mcp_use to {normalized}.")
    typer.echo(f"  {_mode_sentence(normalized)}")
    if normalized == mcp_use.MODE_ENFORCE and not any(loaded.entry_tools.values()):
        typer.echo("  No entry lists a tool. Every MCP use of a stored secret will be refused until you grant one.")
    typer.echo("  This does not reveal a secret.\n")
    _confirm(
        f"  Set mcp_use to {normalized}?",
        "  Cancelled. mcp_use was not changed.\n",
    )
    try:
        stored, changed = policy.set_mcp_use(normalized)
    except (policy.McpUseRejected, policy.PolicyDocumentError) as exc:
        _fail(exc)
        return
    if not changed:
        typer.echo(f"  mcp_use is already {stored}.\n")
        return
    _record("mcp-use", audit.DECISION_SET, caller_verdict, None, mcp_mode=stored)
    typer.echo(f"  ✓ mcp_use is {stored}.")
    typer.echo(f"  → {_mode_sentence(stored)}")
    typer.echo("  → Run  psamvault policy tools  to see the list.\n")


MAX_ENTRIES = 3
_INHERIT = "inherit"


@app.command("mode")
def entry_mode_command(
    mode: str = typer.Argument(..., help="audit, enforce, off, or inherit to remove the entry's own mode"),
    entries: Optional[list[str]] = typer.Argument(
        None, help="1 to 3 vault entry names. inherit takes any number."
    ),
):
    """
    Give 1 to 3 entries their own mcp_use mode.

    \b
    Examples:
        psamvault policy mode enforce ledger-key
        psamvault policy mode enforce ledger-key github.com pypi
        psamvault policy mode inherit ledger-key

    \b
    The other entries keep following psamvault policy mcp-use. The mode covers
    tools, hosts and export files. inherit removes it again.
    Needs psamvault-mcp 0.7.0 or later: earlier versions ignore it.
    A human runs this in a terminal. It does not reveal a secret.
    """
    wanted = mode.strip().lower()
    if wanted not in (*mcp_use.MODES, _INHERIT):
        _fail(policy.McpUseRejected(
            f"{mode!r} is not a mode for an entry. Use audit, enforce, off, or inherit."
        ))
    names: list[str] = []
    for name in (item.strip() for item in entries or []):
        if name and name.casefold() not in [known.casefold() for known in names]:
            names.append(name)
    if not names:
        _fail(policy.McpUseRejected(
            f"Name at least one entry, for example: psamvault policy mode {wanted} ledger-key. Nothing was changed."
            + ("" if wanted == _INHERIT else f" For the whole vault, use psamvault policy mcp-use {wanted}.")
        ))
    if wanted != _INHERIT and len(names) > MAX_ENTRIES:
        _fail(policy.McpUseRejected(
            f"That is {len(names)} entries, and one change takes 1 to {MAX_ENTRIES}. Nothing was changed. "
            "To change every entry, use psamvault policy mcp-use."
        ))
    caller_verdict = _refuse_agent("mode", ", ".join(names))
    _require_terminal("mode")

    value = None if wanted == _INHERIT else wanted
    try:
        data = policy.read_document()
        pending = []
        for name in names:
            _key, spec, _hosts = policy.entry_spec(data, name, create=False)
            if (spec or {}).get("mcp_use") != value:
                pending.append(name)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not pending:
        shown = ", ".join(names)
        typer.echo(f"  {shown}: " + ("already follows the vault's mode.\n" if value is None else f"mcp_use is already {value}.\n"))
        return

    loaded = policy.load()
    if value is not None:
        for name in pending:
            note = _entry_note(name, saved="mode")
            if note:
                typer.echo(f"  Note: {note}")
    typer.echo(
        "\n  About to let these entries follow the vault's mode again:"
        if value is None
        else f"\n  About to set mcp_use to {value} for:"
    )
    for name in pending:
        typer.echo(f"    • {name}")
    if value is not None:
        typer.echo(f"\n  {_mode_sentence(value)}")
    if value == mcp_use.MODE_ENFORCE:
        bare = [name for name in pending if not policy.entry_tools(loaded, name)]
        if bare:
            typer.echo(
                f"  No tool is listed for {', '.join(bare)}. Every MCP use is refused until you allow one:"
                "\n    psamvault policy allow-tool <entry> <tool>"
            )
    typer.echo("  This does not reveal a secret.\n")
    _confirm(
        f"  Set {wanted} for {len(pending)} {'entry' if len(pending) == 1 else 'entries'}?",
        "  Cancelled. No entry was changed.\n",
    )
    try:
        changed = policy.set_entry_modes(pending, value)
    except (policy.HostRejected, policy.McpUseRejected, policy.PolicyDocumentError) as exc:
        _fail(exc)
        return
    for key in changed:
        _record(f"mode {wanted}", audit.DECISION_SET, caller_verdict, key, mcp_mode=value)
    typer.echo(f"  ✓ {', '.join(changed)}: " + ("follows the vault's mode." if value is None else f"mcp_use is {value}."))
    if value is not None:
        typer.echo("  → Needs psamvault-mcp 0.7.0 or later. Earlier versions ignore a mode set for one entry.")
    typer.echo("  → Run  psamvault policy tools  to see it.\n")


@app.command("allow-path")
def allow_path(
    file: str = typer.Argument(..., help="File an MCP export tool may write a key into, for example ~/project/.env"),
):
    """
    Allow the MCP export tools to write a key into one file.

    \b
    Examples:
        psamvault policy allow-path ~/project/.env

    \b
    export_key_to_env_file and export_key_to_mcp_config write to the agent
    host's own file. Any other file an agent names has to be listed here,
    from psamvault-mcp 0.7.0. Adds one absolute path to export_paths in
    ~/.psamvault/policy.json. A folder does not cover the files in it.
    A human runs this in a terminal. It does not write a key.
    """
    try:
        wanted = policy.judge_export_path(file)
    except policy.PathRejected as exc:
        _fail(exc)
        return
    caller_verdict = _refuse_agent("allow-path", wanted)
    _require_terminal("allow-path")
    try:
        already = policy.export_path_allowed(wanted)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if already:
        typer.echo(f"  {wanted} is already allowed.\n")
        return
    typer.echo(
        f"\n  About to let the MCP export tools write keys into {wanted}."
        "\n  The key is stored there in plaintext, as an exported key always is.\n"
    )
    _confirm(f"  Allow '{wanted}'?", "  Cancelled. No file was allowed.\n")
    try:
        stored, changed = policy.add_export_path(wanted)
    except (policy.PathRejected, policy.PolicyDocumentError) as exc:
        _fail(exc)
        return
    if not changed:
        typer.echo(f"  {stored} is already allowed.\n")
        return
    _record("allow-path", audit.DECISION_GRANTED, caller_verdict, stored)
    typer.echo(f"  ✓ Allowed {stored}.")
    typer.echo("  → Run  psamvault policy paths  to see the list.\n")


@app.command("remove-path")
def remove_path(
    file: str = typer.Argument(..., help="File to take off the export list"),
):
    """
    Stop the MCP export tools from writing into one file.

    \b
    Examples:
        psamvault policy remove-path ~/project/.env

    \b
    A human runs this in a terminal. The file and any key in it stay as they are.
    """
    caller_verdict = _refuse_agent("remove-path", file)
    _require_terminal("remove-path")
    try:
        found = policy.listed_export_paths(file)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if not found:
        print_error(
            PsamVaultError(
                f"{file!r} is not in export_paths.",
                hint="psamvault policy paths   lists what is configured.",
            )
        )
        raise typer.Exit(code=1)
    shown = ", ".join(found)
    typer.echo(f"\n  About to stop allowing {shown}. A key already in it stays there.\n")
    _confirm(f"  Remove '{shown}'?", "  Cancelled. No file was removed.\n")
    try:
        removed = policy.remove_export_path(file)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    _record("remove-path", audit.DECISION_REVOKED, caller_verdict, ", ".join(removed) or shown)
    typer.echo(f"  ✓ Removed {shown}.\n")


@app.command("paths")
def paths():
    """
    List the files the MCP export tools may write besides the agent host's own.

    \b
    An agent may run this. It prints file paths and warnings, never a secret.
    """
    loaded = policy.load()
    _title("Export files")
    _warnings(loaded)
    if not loaded.export_paths:
        typer.echo("  No extra files are allowed. An export still goes to the agent host's own file.")
        _commands("Allow another file", [("psamvault policy allow-path <file>", "one file, not a folder")])
        typer.echo("")
        return
    for item in loaded.export_paths:
        typer.echo(f"  • {item}")
    typer.echo("")


@app.command("allow-shell")
def allow_shell(
    state: Optional[str] = typer.Argument(None, help="on or off. Omit to show the current setting."),
):
    """
    Show or set whether run_with_credential may use a shell.

    \b
    Examples:
        psamvault policy allow-shell
        psamvault policy allow-shell on

    \b
    psamvault-mcp 0.7.0 and later start the program directly, so a pipe, &&,
    a redirect or $(...) is refused while this is off. Turn it on when an agent
    really needs one: the setting covers every entry. A glob such as dist/*
    works either way. Showing it is allowed for an agent. Setting it is not.
    """
    if state is None:
        loaded = policy.load()
        _title("Shell for run_with_credential")
        _warnings(loaded)
        typer.echo(f"  allow_shell: {'on' if loaded.allow_shell else 'off'}")
        typer.echo(
            "    A command may use pipes, && and redirects, for every entry."
            if loaded.allow_shell
            else "    psamvault-mcp 0.7.0 and later refuse a command that needs a shell."
        )
        _commands("Change it", [
            ("psamvault policy allow-shell off", "start programs directly")
            if loaded.allow_shell
            else ("psamvault policy allow-shell on", "allow pipes, && and redirects, for every entry"),
        ])
        typer.echo("")
        return
    folded = state.strip().lower()
    if folded not in ("on", "off"):
        _fail(policy.McpUseRejected(f"{state!r} is not on or off."))
    enabled = folded == "on"
    caller_verdict = _refuse_agent("allow-shell", None)
    _require_terminal("allow-shell")
    try:
        already = policy.shell_allowed() is enabled
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    if already:
        typer.echo(f"  allow_shell is already {folded}.\n")
        return
    if enabled:
        typer.echo(
            "\n  About to let run_with_credential use a shell, for every entry."
            "\n  An agent can then chain commands around the secret, such as piping it somewhere else."
            "\n  This does not reveal a secret.\n"
        )
    else:
        typer.echo("\n  About to stop run_with_credential from using a shell. Plain commands keep working.\n")
    _confirm(f"  Set allow_shell {folded}?", "  Cancelled. allow_shell was not changed.\n")
    try:
        policy.set_allow_shell(enabled)
    except policy.PolicyDocumentError as exc:
        _fail(exc)
        return
    _record(f"allow-shell {folded}", audit.DECISION_SET, caller_verdict, None)
    typer.echo(f"  ✓ allow_shell is {folded}.\n")
