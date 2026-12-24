"""psamvault rotate-key — replace the vault key so that every old copy of it stops working."""

import shutil
from collections import Counter
from pathlib import Path
from typing import Optional

import typer
from cryptography.exceptions import InvalidTag

import api_client
import reveal_gate
import rotation
from command.backup_commands import (
    _print_kit_advice,
    _prompt_passphrase,
    _require_session,
    _write_kit,
)
from command.recovery_commands import _display_codes
from crypto import build_kit
from entries import API_KEY, NOTE, VAULT, on_v2
from error_ui import exit_error
from errors import PsamVaultError
from secret_prompt import secret_prompt
from session import load_session
from spinner import Spinner

_WORDS = {VAULT: ("site", "sites"), API_KEY: ("API key", "API keys"), NOTE: ("note", "notes")}


def _counts(vault: list[rotation.Entry]) -> str:
    counted = Counter(entry.kind for entry in vault)
    parts = [f"{counted[kind]} {words[counted[kind] != 1]}" for kind, words in _WORDS.items()]
    return f"{parts[0]}, {parts[1]} and {parts[2]}"


def _read(session: dict) -> list[rotation.Entry]:
    with Spinner("Reading your vault"):
        return rotation.read_vault(session)


def _clear_old_dashboard_sessions() -> None:
    """Dashboards before 0.8 left the vault key in files here. Nothing reads them any more."""
    shutil.rmtree(Path.home() / ".psamvault" / "flask_sessions", ignore_errors=True)


def rotate_key(
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Check that every entry can be re-encrypted, and change nothing"
    ),
    out: Optional[Path] = typer.Option(
        None, "--out", help="Where to write the new kit file (default: Desktop)"
    ),
):
    """Replace your vault key and re-encrypt every entry with the new one.

    Use it when something that holds your key may be in the wrong hands: a kit file, a recovery
    code, a machine you no longer have, or a copy of an old login. Those copies stop working.
    To change only the backup passphrase, use  psamvault backup rotate.

    \b
    Example:
      psamvault rotate-key --dry-run
      psamvault rotate-key
    """
    try:
        if not dry_run:
            # It prints recovery codes. A refusal after the swap would hide the only copy.
            reveal_gate.require_reveal(action="rotate-key", entry=None)
        session = _require_session()
        if not on_v2(session):
            typer.echo(
                "\n  Your account still uses the old encryption."
                "\n  → Run  psamvault login  once to move it, then run this again.\n",
                err=True,
            )
            raise typer.Exit(code=1)
        vault = _read(session)
        if dry_run:
            typer.echo(
                f"\n  ✓ {_counts(vault)} can be re-encrypted. Nothing was changed."
                "\n  → Run  psamvault rotate-key  to do it.\n"
            )
            return
        _rotate(session, vault, out)
    except PsamVaultError as exc:
        exit_error(exc)


def _rotate(session: dict, vault: list[rotation.Entry], out: Optional[Path]) -> None:
    typer.echo(
        "\n  Replace your vault key\n"
        f"\n  This re-encrypts {_counts(vault)} with a new key. Afterwards:"
        "\n    • every old kit file, backup and recovery code stops working"
        "\n    • every other machine has to log in again, with the same password"
        "\n    • you get 8 new recovery codes and a new kit file\n"
        "\n  Either all of it happens or none of it.\n"
    )
    if not typer.confirm("  Continue?"):
        typer.echo("  Cancelled. Nothing was changed.\n")
        return
    password = secret_prompt("  Login password")
    typer.echo("\n  Now a new backup. Do not use the old backup passphrase again.\n")
    passphrase = _prompt_passphrase()

    # The questions can take a while. Start from the vault as it is now.
    session = api_client.ensure_session()
    username = api_client.me(session["access_token"])["username"]
    vault = _read(session)
    try:
        with Spinner("Re-encrypting your vault"):
            prepared = rotation.prepare(session, username, password, passphrase, vault)
    except InvalidTag:
        typer.echo("\n  Error: that login password is not correct. Nothing was changed.\n", err=True)
        raise typer.Exit(code=1)  # pylint: disable=raise-missing-from
    with Spinner("Replacing the vault key"):
        done = rotation.swap(session, prepared, password)

    # The codes first. They exist nowhere else, and everything after this can be done again.
    typer.echo(f"\n  ✓ Your vault key was replaced. {_counts(vault)} re-encrypted.")
    _display_codes(prepared.codes)
    typer.echo("  Each code can be used once. Write them down now, and destroy the old ones.\n")
    _clear_old_dashboard_sessions()
    _save_kit(prepared, done, session["kdf_salt"], out)
    if not done.saved:
        raise PsamVaultError(
            "The vault key was replaced, but this machine could not store the new session",
            hint="Run  psamvault login",
        )

    if len(_read(load_session())) != len(vault):
        raise PsamVaultError(
            "The vault has a different number of entries than before",
            hint="Another machine may have changed it just now. Check with  psamvault list",
        )
    typer.echo("  ✓ Every entry was read back with the new key.")
    typer.echo("  → On your other machines, run  psamvault login.\n")


def _save_kit(
    prepared: rotation.Prepared, done: rotation.Rotated, kdf_salt: str, out: Optional[Path]
) -> None:
    kit = build_kit(
        account=prepared.username,
        slot_id=done.slot_id,
        account_kdf_salt=kdf_salt,
        **prepared.kit_fields,
    )
    try:
        path = _write_kit(kit, out)
    except OSError as exc:
        typer.echo(
            f"  Error: the kit file could not be written: {exc}"
            "\n  → Your new backup passphrase works without it. Run  psamvault backup create"
            "  for a kit file.\n",
            err=True,
        )
        return
    _print_kit_advice(path)
