import typer
from cryptography.exceptions import InvalidTag

import api_client
import reveal_gate
from config import is_configured
from error_ui import exit_error, print_error
from secret_prompt import secret_prompt
from errors import PsamVaultError, RevealBlockedError
from session import is_logged_in
from spinner import Spinner
import vault_access

app = typer.Typer(
    name="recovery",
    help="Manage recovery codes and reset a forgotten password"
)

@app.callback(invoke_without_command=True)
def recovery_help(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo("""
psamvault recovery - account recovery commands

  COMMAND               USAGE
  ──────────────────────────────────────────────────────────────────────────────
  generate-codes        psamvault generate-codes
  remaining-codes       psamvault remaining-codes
  recover               psamvault recover
""")

RECOVERY_CODE_COUNT = 8


# helpers
def _display_codes(raw_codes: list[str]) -> None:
    """Print recovery codes in a clear, copy-friendly format"""
    typer.echo("\n  ╔══════════════════════════════════════════╗")
    typer.echo("  ║          YOUR RECOVERY CODES             ║")
    typer.echo("  ║  Store these somewhere safe. Each code   ║")
    typer.echo("  ║  can only be used once.                  ║")
    typer.echo("  ╠══════════════════════════════════════════╣")
    for i, code in enumerate(raw_codes, 1):
        content = f"   {i}.  {code}"
        typer.echo(f"  ║{content:<42}║")
    typer.echo("  ╚══════════════════════════════════════════╝\n")


def replace_codes(session: dict, vek: bytes, auth_key: str | None) -> bool:
    """Make 8 new codes, store them and print them. False, with the reason printed, if it failed.

    Printing codes is a reveal, so this asks the gate first.
    """
    try:
        reveal_gate.require_reveal(action="generate-codes", entry=None)
    except RevealBlockedError as exc:
        print_error(exc)
        return False
    with Spinner("Making recovery codes"):
        codes, stored = vault_access.make_codes(session, vek, RECOVERY_CODE_COUNT)
        try:
            api_client.generate_recovery_codes_api(
                access_token=session["access_token"], codes=stored, auth_key=auth_key
            )
        except PsamVaultError as exc:
            print_error(exc)
            return False
    _display_codes(codes)
    typer.echo(" 8 recovery codes stored successfully")
    typer.echo(" Each code can be used once. Write them down now\n")
    return True


def _warn_if_low(remaining: int) -> None:
    """print a warning message if remaining codes are running low"""
    if remaining == 0:
        typer.echo(
            "  Warning: you have no recovery codes left."
            "\n  Run  psamvault generate-codes  while logged in to create a new set.\n"
        )
    elif remaining <=2:
        typer.echo(
            f"  Warning: only {remaining} recovery code(s) remaining."
            f"\n  Consider running  psamvault generate-codes  to get a fresh set.\n"
        )
        
    
# Commands
@app.command(name="generate-codes")
def generate_codes():
    """
    Generate a fresh set of 8 recovery codes while logged in.
 
    Each code can be used once to reset your login password if you forget it.
    Running this replaces all existing codes — store the new ones before
    closing your terminal.
 
    \b
    Example:
      psamvault generate-codes
      psamvault recovery generate-codes
    """
    if not is_logged_in():
        typer.echo(" You are not logged in. Run psamvault login first", err=True)
        raise typer.Exit(code=1)

    # Before the confirm, the password, and the call that replaces the set.
    # A refusal after that call would store codes this caller must not see
    # and leave the account with no usable recovery codes. entry=None so a
    # token minted for one vault entry cannot cover these codes.
    try:
        reveal_gate.require_reveal(action="generate-codes", entry=None)
    except RevealBlockedError as exc:
        exit_error(exc)

    # After the allow audit row, before the confirm and the password prompt.
    # configure stores the pepper in the OS keychain and does not export it.
    # recover() loads that pepper through is_configured() before it asks for
    # anything. The same load has to happen here, or derive_master_password
    # raises "PSAMVAULT_PEPPER is not set". An unconfigured machine stops
    # now, without asking for a password.
    if not is_configured():
        typer.echo(
            "\n  Error: psamvault is not fully configured."
            "\n  Run  psamvault configure  first to set up your device key."
            "\n  Generating recovery codes requires this device's pepper"
            " to derive your master password.\n",
            err=True,
        )
        raise typer.Exit(code=1)

    session = api_client.ensure_session()
    
    typer.echo(
        "\n  This will replace all your existing recovery codes."
        "\n  Save the new ones before closing your terminal.\n"
    )
    confirm = typer.confirm(" Continue?")
    if not confirm:
        typer.echo(" Cancelled")
        raise typer.Exit()
    
    typer.echo("")
    
    login_password = secret_prompt("  Confirm your current login password")

    # Opening the stored vault key proves the password without asking the server.
    try:
        vek, auth_key = vault_access.confirm_password(session, login_password)
    except InvalidTag:
        typer.echo(
            "\n  Error: the password you entered is incorrect."
            "\n  Your recovery codes were NOT updated.\n",
            err=True,
        )
        raise typer.Exit(code=1)

    with Spinner("Storing recovery codes"):
        raw_codes, stored = vault_access.make_codes(session, vek, RECOVERY_CODE_COUNT)
        api_client.generate_recovery_codes_api(
            access_token=session["access_token"], codes=stored, auth_key=auth_key
        )

    _display_codes(raw_codes)

    typer.echo(" 8 recovery codes stored successfully")
    typer.echo(" Each code can be used once. Write them down now\n")


@app.command(name="remaining-codes")
def remaining_codes():
    """
    Check how many recovery codes you have left.
 
    Each code is consumed when used to reset your password. Once all
    8 are used, run  psamvault generate-codes  (while logged in) to
    get a fresh set.
 
    \b
    Example:
      psamvault remaining-codes
      psamvault recovery remaining-codes
    """
    if not is_logged_in():
        typer.echo(" You are not logged in. Run psamvault login first.", err=True)
        raise typer.Exit(code=1)
    
    session = api_client.ensure_session()
    
    with Spinner("Checking recovery codes"):
        result = api_client.get_remaining_codes(session["access_token"])
    
    remaining = result["remaining_codes"]
    
    typer.echo(f"\n {remaining} of 8 recovery code(s) remaining.\n")
    _warn_if_low(remaining)
    
    
@app.command(name="recover")
def recover():
    """
    Reset your login password using a recovery code.

    Use this when you have forgotten your login password. You will need
    one of your saved recovery codes. Only that code is consumed — the
    remaining codes stay valid permanently.

    Your vault entries are NOT re-encrypted — the VEK is static and is
    simply re-wrapped with your new login key.

    \b
    Steps:
      1. Verify your recovery code
      2. Recover the Vault Encryption Key (VEK)
      3. Set a new login password
      4. Re-encrypt the VEK with the new login key
      5. Reset the password on the server

    \b
    Example:
      psamvault recover
      psamvault recovery recover
    """
    if not is_configured():
        typer.echo(
            "\n  Error: psamvault is not fully configured."
            "\n  Run  psamvault configure  first to set up your device key."
            "\n  Recovery requires a consistent device key to derive your master password.\n",
            err=True,
        )
        raise typer.Exit(code=1)

    typer.echo("\n psamvault account recovery\n")
    typer.echo(
        "  You will need one of your saved recovery codes."
        "\n  Have it ready before continuing.\n"
    )
    
    username = typer.prompt(" Username")
    recovery_code = typer.prompt("Recovery code").strip()
    
    typer.echo("")
    
    # Steps 1 and 2 — verify the recovery code and open the vault key with it
    with Spinner("Verifying recovery code"):
        try:
            unlocked = vault_access.unlock_with_code(username, recovery_code)
        except InvalidTag:
            typer.echo(
                "\n  Error: Recovery code is incorrect or has been tampered with.",
                err=True,
            )
            raise typer.Exit(code=1) # pylint: disable=raise-missing-from
        except Exception as e:
            typer.echo(f"\n Error: {e}", err=True)
            raise typer.Exit(code=1)

    typer.echo(" Recovery code verified.\n")

    # Step 3 — set a new login password
    typer.echo(" Set a new login password\n")
    
    new_login_password = secret_prompt(" New login password")
    new_login_password_confirm = secret_prompt(" Confirm new login password")
    
    if new_login_password != new_login_password_confirm:
        typer.echo(" \n Error: Passwords do not match", err=True)
        raise typer.Exit(code=1) 
    
    errors = []
    if len(new_login_password) < 8:
        errors.append("  • at least 8 characters")
    if not any(c.isupper() for c in new_login_password):
        errors.append("  • at least one uppercase letter")
    if not any(c.isdigit() for c in new_login_password):
        errors.append("  • at least one digit")

    if errors:
        typer.echo("\n Error: Password does not meet the requirements:", err=True)
        for e in errors:
            typer.echo(e, err=True)
        typer.echo("", err=True)
        raise typer.Exit(code=1)
    
    typer.echo("")

    # Steps 4 and 5 — wrap the vault key with the new password and store both on the server
    with Spinner("Resetting password on server"):
        reset = vault_access.set_new_password(unlocked, new_login_password)

    # Step 6 — log in with the new password to get a valid session
    with Spinner("Logging in with new password"):
        vault_access.sign_in(username, new_login_password).save()

    typer.echo("  ✓ Password reset successfully.")
    typer.echo(f"  ✓ Logged in as {username}.")
    typer.echo("  ✓ Your vault is intact — no re-encryption needed.")
    remaining = reset.get("remaining_codes") or 0
    if unlocked.used_old_secret:
        typer.echo(
            "  ✓ Your account now uses the new encryption, so your old recovery codes stopped working."
            "\n  → Run  psamvault generate-codes  to make new ones.\n"
        )
    elif remaining:
        typer.echo("  ✓ Your remaining recovery codes are still valid.\n")
    else:
        _warn_if_low(remaining)
