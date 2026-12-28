import asyncio
import json
import sys
from urllib.parse import urlparse

import typer

import api_client
import browser_launch
import login_flow
from entries import VAULT, open_row
from error_ui import print_error
from errors import NotFoundError, PsamVaultError
from login_flow import build_result

app = typer.Typer(name="browser", help="Browser automation commands")


@app.callback(invoke_without_command=True)
def browser_help(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo("""
  psamvault browser — browser automation commands

  COMMAND    USAGE
  ──────────────────────────────────────────────────────────────────────────────
  open       psamvault open <site>
  open       psamvault open <site> --headless
  open       psamvault open <site> --no-submit
  install    psamvault browser install
""")


def install_command() -> str:
    """What downloads the browser for this psamvault, ready to paste."""
    return "psamvault browser install"


@app.command(name="install")
def install_browser() -> None:
    """Download Playwright's Chromium, for computers with no Chrome or Edge."""
    raise typer.Exit(code=browser_launch.install())


def _launch_failure(site: str, exc: Exception) -> dict:
    """The browser did not start. ``missing`` tells whether installing Chromium helps."""
    text = str(exc)
    missing = bool(getattr(exc, "missing", False))
    reason = text or type(exc).__name__
    return {
        **build_result(
            success=False, site=site, steps=[], error_text=text,
            failed_at="browser_not_installed" if missing else "browser_launch_failed",
            hint=(
                f"The browser for this is not installed yet. Run in a terminal: {install_command()}\n{reason}"
                if missing else f"The browser could not start: {reason}"
            ),
        ),
        "install": install_command() if missing else None,
    }


# ── One-shot mode (regular CLI) ──────────────────────────────────────────


@app.command(name="open")
def open_site(
    site: str | None = typer.Argument(None, help="Site name as stored in your vault, e.g. github.com"),
    headless: bool = typer.Option(False, "--headless", help="Run browser in headless mode"),
    no_submit: bool = typer.Option(False, "--no-submit", help="Fill credentials but do not click submit"),
    json_output: bool = typer.Option(False, "--json", help="Output result as JSON (for programmatic use)"),
    login_url: str | None = typer.Option(None, "--login-url", help="Explicit login page URL"),
    username_selector: str | None = typer.Option(None, "--username-selector", help="CSS selector for the username/email field"),
    password_selector: str | None = typer.Option(None, "--password-selector", help="CSS selector for the password field"),
    submit_selector: str | None = typer.Option(None, "--submit-selector", help="CSS selector for the submit button"),
    timeout_ms: int = typer.Option(8000, "--timeout", help="Per-step detection timeout in milliseconds"),
    browser: str | None = typer.Option(
        None, "--browser", help="Browser to use: auto, chrome, msedge, chromium (or set PSAMVAULT_BROWSER)"
    ),
    daemon: bool = typer.Option(False, "--daemon", hidden=True, help="Run in daemon mode (stdin/stdout protocol)"),
) -> None:
    """Open a browser, navigate to the site's login page, and type your saved credentials."""
    from cryptography.exceptions import InvalidTag

    # ── Daemon mode — no site arg needed (reads from stdin) ────────────────
    if daemon:
        asyncio.run(_run_daemon())
        return

    if site is None:
        typer.echo("Error: Missing argument 'SITE'.", err=True)
        raise typer.Exit(code=1)

    # ── URL scheme validation ──────────────────────────────────────────────
    if login_url:
        _parsed = urlparse(login_url)
        if _parsed.scheme not in ("http", "https"):
            msg = f"login_url scheme '{_parsed.scheme}' is not allowed. Only http and https are permitted."
            if json_output:
                typer.echo(json.dumps({"error": msg}))
            else:
                typer.echo(f" Error: {msg}", err=True)
            raise typer.Exit(code=1)

    def _human(msg: str) -> None:
        if not json_output:
            typer.echo(msg)

    # ── Load session and decrypt ───────────────────────────────────────────
    session = api_client.ensure_session()

    try:
        data = api_client.get_vault_entry(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"],
            site_name=site,
        )
    except NotFoundError:
        msg = f"Entry '{site}' not found."
        if json_output:
            typer.echo(json.dumps({"error": msg}))
        else:
            typer.echo(f"\n ✗ {msg}", err=True)
            typer.echo(" → Use  psamvault list  to see your saved entries.", err=True)
        raise typer.Exit(code=1)
    except PsamVaultError as exc:
        if json_output:
            typer.echo(json.dumps({"error": exc.message}))
        else:
            print_error(exc)
        raise typer.Exit(code=1)

    try:
        credentials = open_row(session, VAULT, data, site)
    except InvalidTag:
        msg = "Decryption failed. Your session may be corrupted — try logging in again."
        if json_output:
            typer.echo(json.dumps({"error": msg}))
        else:
            typer.echo(f" Error: {msg}", err=True)
        raise typer.Exit(code=1)

    _human(f"\n Opening browser for {site}...")
    _human(" Close the browser window when you are done.\n")

    def _report(result: dict) -> None:
        if json_output:
            typer.echo(json.dumps(result, indent=2))
            sys.stdout.flush()  # the dashboard reads this while the window is still open
            return
        if result["success"]:
            _human(f" {result['message']}")
        elif result.get("hint"):
            typer.echo(f" ! {result['hint']}", err=True)
        if result.get("error_text") and result.get("failed_at") == "login_rejected":
            typer.echo(f"   The site says: {result['error_text']}", err=True)

    options = {
        "login_url": login_url,
        "username_selector": username_selector,
        "password_selector": password_selector,
        "submit_selector": submit_selector,
        "timeout_ms": timeout_ms,
        "no_submit": no_submit,
    }
    try:
        success = asyncio.run(
            _sign_in(site, credentials, headless, options, _report, _human, browser_choice=browser)
        )
    except KeyboardInterrupt:
        success = True
    raise typer.Exit(code=0 if success else 1)


async def _sign_in(
    site: str, credentials: dict, headless: bool, options: dict, report, say, browser_choice: str | None = None
) -> bool:
    """Open the browser, sign in, say how it went, and leave the window to the person."""
    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        try:
            browser, _name = await browser_launch.launch(playwright, headless=headless, choice=browser_choice)
        except Exception as exc:
            report(_launch_failure(site, exc))
            return False
        try:
            result = await login_flow.run_login_flow(browser, site, credentials, **options)
            report(result)
            success = result["success"]
            if headless or not browser.contexts:
                return success  # nobody can see this window, so there is nothing to wait for
            say(" The browser window is yours. Close it, or press Ctrl+C here, to finish.\n")
            context = browser.contexts[-1]
            if result["code_needed"] or result["captcha_detected"]:
                if await login_flow.finish_by_hand(context, site):
                    success = True
                    say(f" Signed in to {site}. The session is kept for next time.")
            while browser.is_connected() and context.pages:
                await asyncio.sleep(0.5)
            return success
        finally:
            try:
                await browser.close()
            except Exception:
                pass


# ── Daemon mode (persistent browser, stdin/stdout protocol) ─────────────────


async def _run_daemon() -> None:
    """Run in daemon mode: read JSON commands from stdin, write results to stdout.

    Protocol:
      Request (one JSON object per line):
        {"action": "open", "site": "...", "login_url": "...", ...}
        {"action": "shutdown"}
      Response (one JSON object per line):
        {"success": true, "url": "...", ...}
        {"success": true, "message": "Daemon shutting down"}
    """
    from playwright.async_api import async_playwright
    from cryptography.exceptions import InvalidTag

    session = api_client.ensure_session()
    _session = session

    def _fetch_and_decrypt(site_name: str) -> dict | None:
        try:
            data = api_client.get_vault_entry(
                access_token=_session["access_token"],
                refresh_token=_session["refresh_token"],
                site_name=site_name,
            )
        except NotFoundError:
            print(json.dumps({
                "success": False,
                "error": f"Entry '{site_name}' not found.",
            }), flush=True)
            return None
        except PsamVaultError as exc:
            print(json.dumps({
                "success": False,
                "error": exc.message,
            }), flush=True)
            return None
        try:
            return open_row(_session, VAULT, data, site_name)
        except InvalidTag:
            print(json.dumps({
                "success": False,
                "error": "Decryption failed. Session may be corrupted — try logging in again.",
            }), flush=True)
            return None

    async with async_playwright() as p:
        try:
            browser, _name = await browser_launch.launch(p, headless=False)
        except Exception as exc:
            print(json.dumps(_launch_failure("", exc)), flush=True)
            raise typer.Exit(code=1)

        while line := await asyncio.to_thread(sys.stdin.readline):
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
            except json.JSONDecodeError:
                continue

            action = cmd.get("action", "")

            if action == "shutdown":
                print(json.dumps({
                    "success": True, "message": "Daemon shutting down",
                }), flush=True)
                break

            if action == "open":
                site_name = cmd.get("site", "")
                if not site_name:
                    print(json.dumps({
                        "success": False, "error": "Missing 'site' in command",
                    }), flush=True)
                    continue

                credentials = _fetch_and_decrypt(site_name)
                if credentials is None:
                    continue

                result = await login_flow.run_login_flow(
                    browser,
                    site_name,
                    credentials,
                    login_url=cmd.get("login_url"),
                    username_selector=cmd.get("username_selector"),
                    password_selector=cmd.get("password_selector"),
                    submit_selector=cmd.get("submit_selector"),
                    timeout_ms=cmd.get("timeout_ms", 8000),
                    no_submit=cmd.get("no_submit", False),
                )
                print(json.dumps(result), flush=True)
                continue

            print(json.dumps({
                "success": False, "error": f"Unknown action: {action}",
            }), flush=True)

        await browser.close()
