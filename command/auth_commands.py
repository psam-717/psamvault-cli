import sys
import time

import typer

from crypto import derive_key, derive_master_password, decrypt_vek
import api_client
import keychain
from config import DEFAULT_API_URL, generate_pepper, get_config, is_configured, save_config
from error_ui import print_error
from errors import NetworkError, PsamVaultError, SessionExpiredError
from secret_prompt import secret_prompt
from session import (
    clear_session,
    get_access_token_expiry,
    is_logged_in,
    load_session,
    save_session,
)

from spinner import Spinner
import vault_access

app = typer.Typer(
    name="auth",
    help="Manage your psamvault account - signup, login, and logout",
)

@app.callback(invoke_without_command=True)
def auth_help(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo("""
  psamvault auth — account commands

  COMMAND    USAGE
  ─────────────────────────────────────────────────────
  signup     psamvault signup
  login      psamvault login
  logout     psamvault logout
  whoami     psamvault whoami
""")


@app.command()
def configure():
    """
    Set up psamvault on this machine.

    Run this once after installing psamvault. The API URL is pre-filled
    and a secure pepper is generated automatically — just press Enter
    to accept the defaults.

    \b
    Example:
      psamvault configure
      psamvault auth configure
    """
    typer.echo("\n psamvault setup\n")

    current_url = DEFAULT_API_URL
    if is_configured():
        current = get_config()
        current_url = current["PSAMVAULT_API_URL"]
        typer.echo(" Current configuration:")
        typer.echo(f"   API URL : {current_url}")
        typer.echo("   Pepper  : stored in the OS keychain")
        typer.echo("   Config  : ~/.psamvault/config.env (API URL only)")
        typer.echo("")
        overwrite = typer.confirm(" Overwrite existing configuration?")
        if not overwrite:
            typer.echo("  Cancelled. Configuration unchanged. \n")
            raise typer.Exit()
        typer.echo("")

    typer.echo(" Press Enter to accept the default value shown in brackets.\n")
    api_url = typer.prompt(
        " API URL",
        default=current_url
    ).strip().rstrip("/")

    if not api_url.startswith("http"):
        typer.echo("\n  Error: API URL must start with http:// or https://", err=True)
        raise typer.Exit(code=1)

    # Pepper is generated automatically - no user input needed
    typer.echo(" Generating a secure pepper for your vault...")
    pepper = generate_pepper()

    typer.echo("")
    reachable = True
    with Spinner("Verifying connection to server"):
        try:
            import httpx
            response = httpx.get(f"{api_url}/health", timeout=10)
            response.raise_for_status()
        except Exception:
            reachable = False

    save_config(api_url, pepper)

    typer.echo(
        "  Configuration saved."
        f"\n  API URL : {api_url}"
        "\n  Config  : ~/.psamvault/config.env (API URL only)"
        "\n  Pepper  : stored in the OS keychain\n"
    )
    typer.echo(
        "  Important: the pepper is in the OS keychain"
        " (macOS Keychain, Windows Credential Manager, or Linux Secret Service),"
        " not in ~/.psamvault/config.env."
        "\n  Backing up config.env does not back up the pepper."
        "\n  On a new machine the pepper is different, so keep recovery codes"
        " and run  psamvault backup create  to get back in.\n"
    )
    if not reachable:
        typer.echo(f" Warning: could not reach {api_url}/health")
        typer.echo(" The config was saved anyway - check the URL if the commands fail.\n")
    typer.echo("  You are ready. Run  psamvault signup  to create your account.\n")


@app.command(name="config-show")
def config_show():
    """
    Show the current configuration.

    \b
    Example:
      psamvault config-show
      psamvault auth config-show
    """
    if not is_configured():
        typer.echo(
            "\n  Not configured. Run   psamvault configure  to set up. \n",
            err=True
        )
        raise typer.Exit(code=1)

    current = get_config()

    typer.echo(
        f"\n  API URL  :  {current['PSAMVAULT_API_URL']}"
        f"\n  Pepper   :  stored in the OS keychain"
        f"\n  Config   :  ~/.psamvault/config.env (API URL only)\n"
    )



@app.command()
def signup(
    no_backup: bool = typer.Option(
        False, "--no-backup", help="Skip the vault backup prompt (you can run 'psamvault backup create' later)"
    ),
):
    """
    Create a new psamvault account.

    \b
    Example:
      psamvault signup
      psamvault auth signup
    """
    if not is_configured():
        typer.echo(
            "\n  psamvault is not configured"
            "\n  Run 'psamvault configure'  first. \n",
            err=True
        )
        raise typer.Exit(code=1)

    typer.echo("Create your psamvault account\n")

    username = typer.prompt("Username")
    email = typer.prompt("Email")

    typer.echo(
        "\n Password requirements:"
        "\n  • At least 8 characters"
        "\n  • At least one uppercase letter"
        "\n  • At least one digit\n"
    )
    login_password = secret_prompt("Login password")

    # Validate password rules client-side — the server accepts any 64-char hex master
    # password, so validation must happen here before the user sees a confusing error.
    errors = []
    if len(login_password) < 8:
        errors.append("  • at least 8 characters")
    if not any(c.isupper() for c in login_password):
        errors.append("  • at least one uppercase letter")
    if not any(c.isdigit() for c in login_password):
        errors.append("  • at least one digit")

    if errors:
        typer.echo("\n Error: Password does not meet the requirements:", err=True)
        for e in errors:
            typer.echo(e, err=True)
        typer.echo("", err=True)
        raise typer.Exit(code=1)

    login_password_confirm = secret_prompt("Confirm login password")
    if login_password != login_password_confirm:
        typer.echo("Error: Passwords do not match", err=True)
        raise typer.Exit(code=1)

    typer.echo("")

    try:
        with Spinner("Creating your account"):
            result, _vek, _auth_key = vault_access.new_account(username, email, login_password)
    except typer.Exit:
        raise
    except PsamVaultError as exc:
        print_error(exc)
        raise typer.Exit(code=1)

    typer.echo(f"\n Account created for {result['username']}.")
    typer.echo(
        "\n  Important: your login password also protects your vault encryption."
        "\n  If you lose it, your vault cannot be recovered. Store it safely.\n"
    )
    _offer_vault_backup(result["username"], login_password, no_backup)
    typer.echo("Run  'psamvault login'  to start using your vault.")


def _offer_vault_backup(username: str, password: str, no_backup: bool) -> None:
    """Offer a vault backup right after signup — the moment it is cheapest to do.

    Interactively this prompts. In a script (no terminal) it prints the one-line
    reminder instead, so an automated signup never blocks on a prompt.
    """
    if no_backup:
        typer.echo(
            "\n  ⚠  Vault backup skipped."
            "\n     A lost machine then needs one of your recovery codes:"
            "\n  → Run  psamvault backup create  when you are ready.\n"
        )
        return

    if not sys.stdin.isatty():
        typer.echo(
            "\n  Next: run  psamvault login  then  psamvault backup create  so a lost"
            "\n  machine does not lock you out of your vault.\n"
        )
        return

    typer.echo(
        "\n  A vault backup lets you recover your entries on a new machine."
        "\n  Without one, a lost machine needs a recovery code.\n"
    )
    if not typer.confirm("  Set up a vault backup now?", default=True):
        typer.echo("\n  Skipped. Run  psamvault backup create  later — before you need it.\n")
        return

    from command.backup_commands import _print_kit_advice, _prompt_passphrase, _write_kit
    from crypto import build_kit

    passphrase = _prompt_passphrase()

    try:
        with Spinner("Signing in to store the backup"):
            signed_in = vault_access.sign_in(username, password)
    except Exception as exc:  # noqa: BLE001 - the account exists; never fail signup here
        typer.echo(f"\n  ⚠  Could not set up the backup automatically ({exc}).", err=True)
        typer.echo("  → Run  psamvault login  then  psamvault backup create\n", err=True)
        return

    signed_in.save()
    session = load_session()
    slot, kit_fields = vault_access.make_backup(session, signed_in.vek, passphrase)

    try:
        with Spinner("Storing backup slot"):
            created = api_client.create_key_envelope(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
                auth_key=signed_in.auth_key,
                **slot,
            )
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"\n  ⚠  Could not store the backup slot ({exc}).", err=True)
        typer.echo("  → Run  psamvault backup create\n", err=True)
        return

    kit = build_kit(
        account=username,
        slot_id=created["slot_id"],
        account_kdf_salt=session["kdf_salt"],
        **kit_fields,
    )
    path = _write_kit(kit, None)
    typer.echo(f"  ✓ Backup slot stored (id {created['slot_id'][:8]}…)")
    _print_kit_advice(path)
    typer.echo(f"  You are signed in as {username}.")


def _saved_session_usable() -> bool:
    """Can the session saved on this machine still authenticate? (login path only.)

    ``is_logged_in`` is a presence-marker check and stays one — every other command
    wants that cheap local answer. The marker alone proves nothing about the tokens
    behind it: it survives an expiry and a revoked refresh token, which is how
    "already logged in" outlives a session that ``psamvault restore`` killed. So ask
    the session itself, and refresh it when its access token has already run out. A
    successful refresh is persisted, because the server rotates a single-use token —
    not persisting it would strand the session we just proved works.
    """
    try:
        saved = load_session()
    except keychain.KeychainUnavailable:
        # A locked or missing keychain is not a dead session. Swallowing it
        # here made login say the session could no longer be refreshed.
        raise
    except typer.Exit:
        return False
    except Exception:  # noqa: BLE001 - anything that fails to load is not usable
        return False

    expiry = get_access_token_expiry(saved.get("access_token", ""))
    if expiry is not None and expiry > time.time():
        return True

    try:
        new_access, new_refresh = api_client.refresh_session_tokens(
            saved.get("refresh_token")
        )
    except PsamVaultError:
        return False
    except Exception:  # noqa: BLE001 - never let a session probe break `login`
        return False
    api_client.update_tokens(new_access, new_refresh)
    return True


@app.command()
def login():
    """
    Log in to your psamvault account.

    \b
    Example:
      psamvault login
      psamvault auth login
    """
    if not is_configured():
        typer.echo(
            "\n  psamvault is not configured"
            "\n  Run  'psamvault configure'  first. \n",
            err=True
        )
        raise typer.Exit(code=1)

    if is_logged_in():
        if _saved_session_usable():
            replace = typer.confirm(
                "  A saved session is already on this machine — signing in again"
                " will replace it. Continue?"
            )
            if not replace:
                typer.echo(
                    "\n  Kept the saved session on this machine. Nothing was changed."
                    "\n  → Run  psamvault logout  to drop it, then  psamvault login"
                    "  to sign in as a different user.\n"
                )
                raise typer.Exit(code=0)
        else:
            typer.echo(
                "\n  The saved session on this machine can no longer be refreshed,"
                "\n  so signing in again will replace it.\n"
            )

    typer.echo("Log in to psamvault\n")

    username = typer.prompt("Username")
    login_password = secret_prompt("Login password")

    typer.echo("")

    try:
        with Spinner("Authenticating"):
            signed_in = vault_access.sign_in(username, login_password)
    except typer.Exit:
        raise
    except NetworkError as exc:
        typer.echo("\n  ✗ Could not reach the psamvault server.", err=True)
        typer.echo(f"  → {exc.hint or 'Check your internet connection and PSAMVAULT_API_URL'}", err=True)
        raise typer.Exit(code=1)
    except SessionExpiredError:
        # A 401 from /auth/login means the derived password did not match the account.
        # That is not only "a new machine": the same 401 appears after a typo, after a
        # restore on another machine replaced the account password, and after this
        # machine's pepper changed. Name every cause — and the way out of the stale
        # session `login` itself leaves behind, since `restore` refuses without --force.
        typer.echo("\n  ✗ Login failed: wrong username or password.", err=True)
        typer.echo(
            "  → Check for a typo: a leading or trailing space is a different password.",
            err=True,
        )
        typer.echo(
            "  → If the password is right, the account no longer matches this machine:",
            err=True,
        )
        typer.echo(
            "     • a restore on another machine replaced the account password",
            err=True,
        )
        typer.echo(
            "     • this machine's pepper changed — psamvault configure was run again,",
            err=True,
        )
        typer.echo("       or the keychain pepper was replaced", err=True)
        typer.echo("  → Get back in with your backup:  psamvault restore", err=True)
        typer.echo(
            "     Already have a session stored here?  psamvault restore --force",
            err=True,
        )
        typer.echo(
            "     — or  psamvault logout  first, then  psamvault login.\n",
            err=True,
        )
        raise typer.Exit(code=1)
    except PsamVaultError as exc:
        print_error(exc)
        raise typer.Exit(code=1)
    except Exception as e:
        typer.echo(f"Error: Could not reach the server. Is it running?\n{e}", err=True)
        raise typer.Exit(code=1)

    # The vault key is stored in the session so vault commands can use it directly
    # without re-deriving or prompting the user again.
    signed_in.save()
    result = signed_in.result

    typer.echo(f"\n Logged in as {username}")
    typer.echo(" Your vault is ready. Try 'psamvault list' to see your entries.")

    if signed_in.upgraded:
        _report_upgrade(signed_in)
    elif signed_in.upgrade_failed:
        typer.echo(
            f"\n  ⚠  Your account could not move to the new encryption: {signed_in.upgrade_failed}."
            "\n     Everything still works. The next  psamvault login  tries again."
        )
    if result.get("old_backup_slots"):
        typer.echo(
            "\n  ⚠  Your backup was made before psamvault 0.9. Restoring from it sends the backup"
            "\n     passphrase to the server."
            "\n  → Run  psamvault backup rotate  and choose a new passphrase."
        )

    if not result["has_recovery_codes"] and not signed_in.upgraded:
        typer.echo(
            "\n  ⚠  You have no recovery codes set up."
            "\n     If you forget your password, you will not be able to recover your account."
            "\n\n  → Run  psamvault generate-codes  now to protect your account.\n"
        )

    _check_for_backup_after_login()


def _report_upgrade(signed_in: vault_access.SignIn) -> None:
    """Say what the upgrade changed, and replace the recovery codes it deleted."""
    typer.echo(
        "\n  ✓ Your account now uses the new encryption. Your password no longer leaves this"
        "\n    machine in a form that could open your vault."
        "\n    • Your other machines were signed out. They need psamvault 0.9 or later."
        "\n    • Agents need psamvault-mcp 0.8 or later to read what you save from now on."
        "\n    • Your old recovery codes were deleted. Nobody can use them any more."
    )
    if sys.stdin.isatty() and typer.confirm("\n  Make new recovery codes now?", default=True):
        from command.recovery_commands import replace_codes

        replace_codes(load_session(), signed_in.vek, signed_in.auth_key)
        return
    typer.echo("  → Run  psamvault generate-codes  to make new ones.")


@app.command()
def migrate():
    """
    One-time account migration to the new authentication scheme.

    Run this once after updating psamvault. It re-hashes your password
    using the new master-password scheme (HMAC + Argon2) and logs you in.
    Your vault data is preserved — nothing is deleted from the server.

    After migration, regenerate your recovery codes with:
      psamvault generate-codes

    \b
    Example:
      psamvault migrate
    """
    if not is_configured():
        typer.echo(
            "\n  psamvault is not configured."
            "\n  Run  'psamvault configure'  first.\n",
            err=True
        )
        raise typer.Exit(code=1)

    typer.echo("\n psamvault account migration\n")
    typer.echo(
        "  This upgrades your account to the new authentication scheme."
        "\n  You will need your current login password.\n"
    )

    username = typer.prompt(" Username")
    old_password = secret_prompt(" Current login password")

    typer.echo("")

    master = derive_master_password(old_password)

    with Spinner("Migrating account"):
        try:
            api_client.migrate_password(username, old_password, master)
        except typer.Exit:
            raise
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    typer.echo("  ✓ Account migrated.\n")

    # Log in automatically with the new credentials so the user is ready to go.
    typer.echo("  Logging you in...\n")
    with Spinner("Authenticating"):
        try:
            result = api_client.login(username, login_password=master)
        except typer.Exit:
            raise
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    login_key = derive_key(master, result["kdf_salt"])
    vek = decrypt_vek(login_key, result["encrypted_vek"], result["vek_iv"])

    save_session(
        access_token=result["access_token"],
        refresh_token=result["refresh_token"],
        kdf_salt=result["kdf_salt"],
        vek=vek.hex(),
        encrypted_vek=result["encrypted_vek"],
        vek_iv=result["vek_iv"],
    )

    typer.echo(f"  ✓ Logged in as {username}.")
    typer.echo("  ✓ Your vault is intact.\n")
    typer.echo(
        "  ⚠  Your old recovery codes are no longer valid."
        "\n  → Run  psamvault generate-codes  now to set up new ones.\n"
    )


@app.command()
def logout():
    """
    Log out and clear your local session.

    Revokes the refresh token on the server and deletes the local session
    file. Your encrypted vault data remains safely stored on the server.

    \b
    Example:
      psamvault logout
      psamvault auth logout
    """
    if not is_logged_in():
        typer.echo("You are not logged in.")
        raise typer.Exit()

    confirm = typer.confirm("Are you sure want to log out?")
    if not confirm:
        typer.echo("Cancelled")
        raise typer.Exit()

    typer.echo("")
    session = api_client.ensure_session()

    try:
        with Spinner("Logging out"):
            api_client.logout(session["access_token"], session["refresh_token"])
    except Exception: # pylint: disable=broad-exception-caught
        # even if the server fails the session will still be cleared
        pass

    clear_session()
    typer.echo(" Logged out. Your vault data remains encrypted on the server")


@app.command()
def whoami():
    """
    Show the currently logged in user.

    Displays your username and email without hitting the vault.
    Useful for confirming which account is active in this session.

    \b
    Example:
      psamvault whoami
      psamvault auth whoami
    """
    if not is_logged_in():
        typer.echo(" You are not logged in. Run psamvault login first")
        raise typer.Exit()

    session = api_client.ensure_session()

    try:
        with Spinner("Fetching profile"):
            result = api_client.me(session["access_token"])
    except PsamVaultError as exc:
        print_error(exc)
        raise typer.Exit(code=1)

    typer.echo(
        f"\n Logged in as: {result['username']} ({result['email']})"
    )


# ── Import detection ────────────────────────────────────────────────────────────


def _check_for_backup_after_login() -> None:
    """After a successful login, check if a backup file exists and offer to import."""
    from pathlib import Path

    desktop = Path.home() / "Desktop"
    if not desktop.exists():
        return

    backups = sorted(
        desktop.glob("psamvault-backup-*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )

    if not backups:
        return

    latest = backups[0]
    typer.echo(
        f"\n  📂 Found a psamvault backup file: {latest.name}"
    )
    should_import = typer.confirm(
        " Would you like to import your saved credentials now?"
    )

    if should_import:
        import subprocess
        import sys
        typer.echo("")
        subprocess.run([sys.argv[0], "import", str(latest)])