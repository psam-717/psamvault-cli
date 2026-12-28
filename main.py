from output_encoding import use_utf8_when_captured

# First, so that no import, eager option or error below can print before it.
use_utf8_when_captured()

from config import load_public_config

# Non-secret config only. The pepper and the session live in the OS keychain;
# reading it here made --version and --help crash or hang on Linux before
# argparse ever saw the flag. Commands that need a secret load the pepper
# themselves (config.is_configured / config.get_config).
load_public_config()
import importlib.metadata
import os
from typing import Annotated, Optional
import typer

from command.approve_command import approve as approve_cmd
from command.auth_commands import app as auth_app
from command.vault_commands import app as vault_app
from command.recovery_commands import app as recovery_app
from command.api_key_commands import app as apikey_app
from command.browser_commands import app as browser_app
from command.changelog_command import app as changelog_app
from command.upgrade_command import app as update_app
from command.uninstall_command import app as uninstall_app
from command.import_command import app as import_app
from command.export_command import app as export_app
from command.note_commands import app as note_app
from command.note_commands import note_add, note_get, note_list, note_delete, note_update
from command.backup_commands import app as backup_app
from command.policy_commands import app as policy_app
from command.restore_command import restore
from command.rotate_key_command import rotate_key

from update_check import start_update_check, print_update_notice
from changelog import check_and_show_upgrade_notice



app = typer.Typer(
    name="psamvault",
    help=(
        "psamvault — a secure password vault for the terminal.\n\n"
        "Your credentials are encrypted locally before being sent to the server.\n"
        "The server never sees your plaintext passwords.\n\n"
        "Grouped commands — run any of these to see what's inside:\n\n"
        "  psamvault auth       — account commands (signup, login, logout, whoami)\n"
        "  psamvault vault      — credential commands (add, get, update, delete, list)\n"
        "  psamvault ak         — API key commands (ak-add, ak-get, ak-list, ...)\n"
        "  psamvault recovery   — account recovery (generate-codes, recover)\n"
        "  psamvault browser    - browser autofill (open, install)\n"
        "  psamvault changelog  — view version history\n"
        "  psamvault upgrade    — upgrade psamvault in-place\n"
        "  psamvault note       — secure notes (note-add, note-list, ...)\n"
        "  psamvault backup     — keep your vault recoverable (create, verify, status, rotate)\n"
        "  psamvault restore    — regain access on a new machine from a backup\n"
        "  psamvault rotate-key — replace the vault key, so every old copy of it stops working\n"
        "  psamvault approve    — let an agent reveal ONE secret once (needs a real terminal)\n"
        "  psamvault policy     — where a secret may be sent, and which MCP tool may use it\n\n"
        "Or use the short forms directly — psamvault login, psamvault add, psamvault open, etc."
    ),
    no_args_is_help=True,
    result_callback= lambda result, **kwargs: print_update_notice() # runs after every command
)


def _version_callback(value: bool) -> None:
    if value:
        try:
            version = importlib.metadata.version("psamvault")
        except importlib.metadata.PackageNotFoundError:
            import tomllib
            from pathlib import Path
            pyproject = Path(__file__).parent / "pyproject.toml"
            if pyproject.exists():
                with open(pyproject, "rb") as f:
                    version = tomllib.load(f)["project"]["version"]
            else:
                version = "unknown"
        typer.echo(f"psamvault {version}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", "-V", help="Show version and exit", callback=_version_callback),
    ] = None,
    verbose: Annotated[
        Optional[bool],
        typer.Option("--verbose", "-v", help="Show underlying error details"),
    ] = None,
    agent: Annotated[
        Optional[bool],
        typer.Option(
            "--agent",
            help="Declare this process an agent caller: reveal commands and policy changes (allow-host, remove-host, allow-tool, remove-tool, ask-each-time, mcp-use, allow-path, remove-path, allow-shell) are refused",
        ),
    ] = None,
) -> None:
    """psamvault — a secure password vault for the terminal."""
    if verbose:
        import error_ui
        error_ui.enable_verbose()
    if agent:
        # One code path for both ways of declaring an agent: this flag, and
        # PSAMVAULT_AGENT. From the next psamvault-mcp release,
        # run_with_credential exports that variable into the subprocess it
        # spawns. 0.5.5 and earlier do not, so those children are uncertain.
        # Set before any command body runs, so the guardrail sees it everywhere.
        os.environ["PSAMVAULT_AGENT"] = "1"


# ── Include sub-command groups ──────────────────────────────────────────
app.add_typer(auth_app, name="auth", help="Account commands (signup, login, logout, whoami)")
app.add_typer(vault_app, name="vault", help="Credential commands (add, get, update, delete, list)")
app.add_typer(recovery_app, name="recovery", help="Account recovery (generate-codes, recover)")
app.add_typer(apikey_app, name="ak", help="API key commands (ak-add, ak-get, ak-list, ak-update, ak-delete)")
app.add_typer(browser_app, name="browser", help="Browser autofill (open, install)")
app.add_typer(changelog_app, name="changelog", help="View version history")
app.add_typer(update_app, name="upgrade", help="Upgrade psamvault in-place")
app.add_typer(uninstall_app, name="uninstall", help="Uninstall psamvault")
app.add_typer(import_app, name="import", help="Import entries from other password managers")
app.add_typer(export_app, name="export", help="Export vault entries to a JSON file")
app.add_typer(note_app, name="note", help="Secure notes (note-add, note-list, note-get, note-update, note-delete)")
app.add_typer(backup_app, name="backup", help="Back up your vault key and check your recoverability")
app.add_typer(
    policy_app,
    name="policy",
    help="Where a secret may be sent, and which MCP tool may use it",
)

# ── TUI — source kept in repo, command hidden from --help ──────────────
# from tui.app import run_tui

# @app.command(hidden=True)
# def tui() -> None:
#     """Launch the terminal UI (experimental)."""
#     run_tui()


def _tcp_port_busy(port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


def _free_tcp_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _dashboard_port(requested: Optional[int]) -> int:
    """8500 unless it is busy, or the port the user named.

    An omitted ``--port`` falls back to a free port and says so. An explicit
    ``--port`` that is busy stops, so a typo does not silently move.
    """
    default = 8500
    explicit = requested is not None
    port = default if requested is None else requested
    if port < 1 or port > 65535:
        typer.echo("\n ✗ Port must be between 1 and 65535.", err=True)
        raise typer.Exit(code=1)
    if not _tcp_port_busy(port):
        return port
    if explicit:
        typer.echo(f"\n ✗ Port {port} is already in use.", err=True)
        typer.echo(
            " → Stop the other process, or omit --port to let the dashboard pick a free port.",
            err=True,
        )
        raise typer.Exit(code=1)
    fallback = _free_tcp_port()
    typer.echo(f"  Port {default} is in use. The dashboard will listen on {fallback} instead.")
    return fallback


@app.command()
def dashboard(
    port: Optional[int] = typer.Option(
        None,
        "--port",
        help="Listen port. Defaults to 8500. If 8500 is busy and this flag is omitted, a free port is used.",
    ),
) -> None:
    """Launch the web dashboard (clears cached bytecode; binds 8500 or the next free port)."""
    import shutil
    from pathlib import Path

    # Cached bytecode from a previous install would serve the old routes.
    dashboard_dir = Path(__file__).parent / "dashboard"
    for pycache in dashboard_dir.rglob("__pycache__"):
        shutil.rmtree(pycache, ignore_errors=True)

    chosen = _dashboard_port(port)

    from dashboard import create_app
    from dashboard.cache import CACHE
    import webbrowser

    app = create_app(port=chosen)
    url = f"http://localhost:{chosen}"
    # The fragment is not a request. The page reads it and exchanges it once.
    # It is not printed on the success path, so the terminal scrollback is not
    # a second copy of the token. The browser process command line has it
    # until that exchange. See SECURITY.md.
    launch_url = f"{url}/#{CACHE.launch_token}"

    typer.echo(" \n  psamvault dashboard starting...")
    typer.echo(f"  → {url}")
    typer.echo("  Press Ctrl+C to stop.\n")

    try:
        if not webbrowser.open(launch_url):
            raise RuntimeError("webbrowser.open returned False")
    except Exception:
        typer.echo("  ⚠ Could not open browser automatically.")
        typer.echo(f"  → Open this once in your browser:\n  {launch_url}\n")

    from waitress import serve
    serve(app, host="127.0.0.1", port=chosen)

from command.auth_commands import login, logout, signup, whoami, config_show, configure, migrate
from command.vault_commands import add, delete, generate, get, list_entries, site_list, update, search
from command.recovery_commands import generate_codes, remaining_codes, recover
from command.api_key_commands import ak_add, ak_get, ak_delete, ak_list, ak_update
from command.browser_commands import open_site
from command.note_commands import note_add, note_get, note_list, note_delete, note_update

app.command("migrate")(migrate)
app.command("configure")(configure)
app.command("config-show")(config_show)
app.command("signup")(signup)
app.command("login")(login)
app.command("logout")(logout)
app.command("whoami")(whoami)
app.command("add")(add)
app.command("delete")(delete)
app.command("generate")(generate)
app.command("get")(get)
app.command("list")(list_entries)
app.command("site-list")(site_list)
app.command("search")(search)
app.command("update")(update)
app.command("ak-list")(ak_list)
app.command("ak-add")(ak_add)
app.command("ak-get")(ak_get)
app.command("ak-delete")(ak_delete)
app.command("ak-update")(ak_update)
app.command("open")(open_site)
app.command("generate-codes")(generate_codes)
app.command("remaining-codes")(remaining_codes)
app.command("recover")(recover)
app.command("note-add")(note_add)
app.command("note-get")(note_get)
app.command("note-list")(note_list)
app.command("note-delete")(note_delete)
app.command("note-update")(note_update)
app.command("restore")(restore)
app.command("rotate-key")(rotate_key)
app.command("approve")(approve_cmd)

if __name__ == "__main__":
    start_update_check()
    check_and_show_upgrade_notice()
    app()