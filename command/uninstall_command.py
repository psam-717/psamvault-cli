"""psamvault uninstall — cleanly remove psamvault with a backup of all credentials."""

import json
import os
from datetime import datetime
from pathlib import Path

import keyring
import keyring.errors
import typer
from cryptography.exceptions import InvalidTag

import keychain

import api_client
from config import CONFIG_DIR, CONFIG_FILE, is_configured
from crypto import export_encrypt
from entries import API_KEY, NOTE, VAULT, on_v2, open_row
from errors import PsamVaultError
from session import (
    SESSION_DIR,
    SESSION_FILE,
    _SESSION_KEYS,
    _SERVICE,
    _VERSION_FILE,
    _VERSION_KEY,
    V2_ACCOUNTS_FILE,
    forget_v2,
    load_session,
)
from secret_prompt import secret_prompt
from spinner import Spinner
import vault_access

app = typer.Typer(
    name="uninstall",
    help="Cleanly remove psamvault with a backup of all your data",
)

_DESKTOP = Path.home() / "Desktop"


def _find_export_path() -> Path:
    """Generate a unique export file path on the Desktop."""
    now = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    return _DESKTOP / f"psamvault-backup-{now}.json"


def _prompt_passphrase(confirm: bool = True) -> str:
    """Prompt for an export passphrase, optionally with confirmation."""
    typer.echo("  E.g.  MyDogBarksAtMidnight!23\n")
    while True:
        passphrase = typer.prompt(
            " Export passphrase",
        )
        if len(passphrase) < 8:
            typer.echo(
                "  Error: passphrase must be at least 8 characters.\n", err=True
            )
            continue
        if confirm:
            confirm_pass = typer.prompt(
                " Confirm export passphrase",
            )
            if passphrase != confirm_pass:
                typer.echo("  Error: passphrases do not match.\n", err=True)
                continue
        return passphrase


def _clear_local_data() -> None:
    """Remove all local psamvault data — keychain, config files, session."""
    # Clear keychain session entries
    for key in (*_SESSION_KEYS, _VERSION_KEY):
        try:
            keychain.call(keyring.delete_password, _SERVICE, key)
        except keyring.errors.PasswordDeleteError:
            pass

    # Clear pepper from keychain
    try:
        keychain.call(keyring.delete_password, _SERVICE, "config.pepper")
    except keyring.errors.PasswordDeleteError:
        pass

    # Remove session.json
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()

    # Remove last_seen_version
    if _VERSION_FILE.exists():
        _VERSION_FILE.unlink()

    # Remove the list of accounts that use the new encryption
    if V2_ACCOUNTS_FILE.exists():
        V2_ACCOUNTS_FILE.unlink()

    # Remove config.env
    if CONFIG_FILE.exists():
        CONFIG_FILE.unlink()

    # Remove .psamvault directory if empty
    try:
        SESSION_DIR.rmdir()
    except OSError:
        pass


def _warn_if_account_deletion_is_unrecoverable(session: dict) -> None:
    """Warn before the account (and every server-side key slot) is deleted.

    Deleting the account destroys the ciphertext *and* the backup slots that wrap the
    vault key. With no active slot, the export file is the only surviving copy of the
    data and the vault key is gone — say that before the user confirms, not after.
    """
    try:
        status = api_client.get_key_envelope_status(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"],
        )
    except Exception:  # noqa: BLE001 - never block an uninstall on a status lookup
        return

    if status.get("active_slots", 0) > 0:
        return

    typer.echo(
        "\n  ⚠  You have NO backup passphrase slot set up."
        "\n     Deleting the account removes the encrypted entries AND the server-side"
        "\n     copy of your vault key. The export file above would then be the only"
        "\n     copy of your data."
        "\n  → Cancel and run  psamvault backup create  first if that is not what you want.\n"
    )


@app.callback(invoke_without_command=True)
def uninstall() -> None:
    """
    Cleanly uninstall psamvault.

    Exports all your site credentials, API keys and secure notes to an encrypted
    backup file on your Desktop, then removes all local psamvault data.

    You can re-import the backup later with: psamvault import
    """
    if not is_configured():
        typer.echo(
            "\n  psamvault is not configured on this machine.\n"
            "  Nothing to uninstall.\n",
            err=True,
        )
        raise typer.Exit(code=1)

    # Check if logged in
    from session import is_logged_in

    if not is_logged_in():
        typer.echo(
            "\n  You are not logged in. Run 'psamvault login' first,\n"
            "  or use 'psamvault import' to import from a backup file.\n",
            err=True,
        )
        raise typer.Exit(code=1)

    typer.echo(
        "\n"
        "  ╔══════════════════════════════════════════════════════════════╗\n"
        "  ║               psamvault Clean Uninstall                     ║\n"
        "  ╠══════════════════════════════════════════════════════════════╣\n"
        "  ║  This will:                                                 ║\n"
        "  ║  ✓ Export all your data to an encrypted backup on Desktop   ║\n"
        "  ║  ✓ Clear your local config, session, and keychain data      ║\n"
        "  ║  ✓ Optionally delete your account from the server           ║\n"
        "  ╚══════════════════════════════════════════════════════════════╝\n"
    )

    proceed = typer.confirm(" Continue?")
    if not proceed:
        typer.echo("  Cancelled.\n")
        raise typer.Exit()

    session = api_client.ensure_session()

    export_path = _find_export_path()

    # ── Step 1: Fetch and decrypt all vault entries ─────────────────────
    typer.echo("")
    credentials = []
    unreadable: list[str] = []
    with Spinner("Fetching vault entries"):
        try:
            raw_entries = api_client.export_vault(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
        except typer.Exit:
            raise
        except Exception as e:
            typer.echo(f"\n  Error: Could not fetch vault entries.\n  {e}\n", err=True)
            raise typer.Exit(code=1)

    # Reload session in case tokens were rotated
    session = load_session()

    with Spinner("Decrypting credentials"):
        for entry in raw_entries:
            try:
                decrypted = open_row(session, VAULT, entry)
            except Exception:
                unreadable.append(entry["site_name"])
                continue

            cred = {
                "site_name": entry["site_name"],
                "username": decrypted["username"],
                "password": decrypted["password"],
                "notes": decrypted.get("notes", ""),
            }
            if decrypted.get("login_url"):
                cred["login_url"] = decrypted["login_url"]
            credentials.append(cred)

    # ── Step 2: Fetch and decrypt all API keys ──────────────────────────
    api_keys = []
    with Spinner("Fetching API key entries"):
        try:
            raw_api_keys = api_client.export_api_keys(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
        except typer.Exit:
            raise
        except Exception as e:
            # The next step offers to delete the account, so the backup has to be complete.
            typer.echo(f"\n  Error: Could not fetch API keys. Nothing was removed.\n  {e}\n", err=True)
            raise typer.Exit(code=1)

    # Again, for the same reason as above
    session = load_session()

    with Spinner("Decrypting API keys"):
        for entry in raw_api_keys:
            try:
                decrypted = open_row(session, API_KEY, entry)
            except Exception:
                unreadable.append(entry["name"])
                continue

            api_keys.append({
                "name": entry["name"],
                "service": decrypted["service"],
                "api_key": decrypted["api_key"],
                "notes": decrypted.get("notes", ""),
            })

    # ── Step 3: Fetch and decrypt all secure notes ──────────────────────
    notes = []
    with Spinner("Fetching secure notes"):
        try:
            raw_notes = api_client.export_notes(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
        except typer.Exit:
            raise
        except Exception as e:
            typer.echo(f"\n  Error: Could not fetch secure notes. Nothing was removed.\n  {e}\n", err=True)
            raise typer.Exit(code=1)

    session = load_session()

    with Spinner("Decrypting secure notes"):
        for entry in raw_notes:
            try:
                decrypted = open_row(session, NOTE, entry)
            except Exception:
                unreadable.append(entry["title"])
                continue

            notes.append({
                "title": entry["title"],
                "category": entry.get("category"),
                "content": decrypted.get("content", ""),
            })

    # ── Step 4: Print summary of what will be exported ──────────────────
    typer.echo(
        f"\n  Found: {len(credentials)} credential(s), {len(api_keys)} API key(s), "
        f"{len(notes)} note(s)\n"
    )
    if unreadable:
        typer.echo(
            f"  ⚠  {len(unreadable)} could not be decrypted and will NOT be in the backup:"
            f"\n     {', '.join(unreadable)}\n",
            err=True,
        )

    # ── Step 5: Get export passphrase ───────────────────────────────────
    passphrase = _prompt_passphrase(confirm=True)

    # ── Step 6: Encrypt and write the backup file ───────────────────────
    export_data = {
        "version": 1,
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "credentials": credentials,
        "api_keys": api_keys,
        "notes": notes,
    }

    with Spinner("Encrypting backup file"):
        try:
            envelope = export_encrypt(export_data, passphrase)
            _DESKTOP.mkdir(parents=True, exist_ok=True)
            export_path.write_text(envelope)
            os.chmod(export_path, 0o600)
        except Exception as e:
            typer.echo(f"\n  Error: Failed to write backup file.\n  {e}\n", err=True)
            raise typer.Exit(code=1)

    typer.echo(f"  ✓ Backup saved to: {export_path}\n")

    # ── Step 7: Ask about server data ───────────────────────────────────
    _warn_if_account_deletion_is_unrecoverable(session)

    delete_server = typer.confirm(
        " Delete your account and all data from the server?"
        "\n  (Your backup file will still work either way)"
    )

    if delete_server:
        auth_key = None
        username = None
        if on_v2(session):
            # The server asks for the login again. A stolen session cannot delete the account.
            while auth_key is None:
                password = secret_prompt("  Login password, to confirm")
                try:
                    _vek, auth_key = vault_access.confirm_password(session, password)
                except InvalidTag:
                    typer.echo("  That password is not correct.", err=True)
            try:
                username = api_client.me(session["access_token"])["username"]
            except PsamVaultError:
                pass
        with Spinner("Deleting account from server"):
            try:
                api_client.delete_account(
                    access_token=session["access_token"],
                    refresh_token=session["refresh_token"],
                    auth_key=auth_key,
                )
                if username:
                    forget_v2(username)
                typer.echo("  ✓ Account and all data deleted from server.")
            except typer.Exit:
                raise
            except Exception as e:
                typer.echo(
                    f"  Warning: Could not delete account from server.\n  {e}", err=True
                )

    # ── Step 8: Clear local data ────────────────────────────────────────
    with Spinner("Clearing local psamvault data"):
        _clear_local_data()

    typer.echo(
        "\n"
        "  ────────────────────────────────────────────────────────\n"
        "  ✓ psamvault has been cleanly removed from this machine.\n"
        "\n"
        f"  Your backup is at:\n"
        f"    {export_path}\n"
        "\n"
        "  To restore, run:\n"
        "    1. psamvault configure\n"
        "    2. psamvault login\n"
        "    3. psamvault import\n"
        "\n"
        "  Keep your backup passphrase safe — you'll need it to import.\n"
    )