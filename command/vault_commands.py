import secrets
import threading
import time
import string
from typing import Optional
from spinner import Spinner

import pyperclip
import typer
from cryptography.exceptions import InvalidTag

import api_client
import policy_cleanup
import reveal_gate
from api_key_names import parse_api_key_name, prepare_list_items
from api_key_view import print_api_key_groups, rows_with_notes
from command.api_key_commands import _search_api_keys
from crypto import decrypt_credentials, encrypt_credentials
from error_ui import exit_error, print_error
from errors import ConflictError, NotFoundError, PsamVaultError, RevealBlockedError
from secret_prompt import secret_prompt
from session import load_session

app = typer.Typer(
    name="vault",
    help="Vault commands",
    
)

@app.callback(invoke_without_command=True)
def vault_help(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        typer.echo("""
  psamvault vault — credential commands
 
  COMMAND      USAGE
  ──────────────────────────────────────────────────────────────────────────────
  add          psamvault add <site> --user <username> --pass <password>
  add          psamvault add <site> --user <username> --pass <password> --notes <notes>
  add          psamvault add <site> --user <username> --pass <password> --login-url <url>
  get          psamvault get <site>
  get          psamvault get <site> --copy
  list         psamvault list                  (sites + API keys combined)
  site-list    psamvault site-list             (site credentials only)
  update       psamvault update <site> --pass <new_password>
  update       psamvault update <site> --user <new_user> --pass <new_password>
  update       psamvault update <site> --notes <new_notes>
  delete       psamvault delete <site>
  generate     psamvault generate
  generate     psamvault generate --length <number>
  generate     psamvault generate --length <number> --no-symbols
  generate     psamvault generate --save <site> --user <username>              
""")
        
FORBIDDEN_SITE_CHARS = set('\\/"\'' " <>|?*&#%")

def _validate_site_name(site: str) -> None:
    """Raise a user-friendly error if the site name contains forbidden characters."""
    if not site.strip():
        typer.echo("Error: Site name cannot be blank", err=True)
        raise typer.Exit(code=1)
    
    found = [c for c in site if c in FORBIDDEN_SITE_CHARS]
    if found:
        unique = "".join(dict.fromkeys(found)) # deduplicate, preserve order
        typer.echo(
            f"Error: Site name contains invalid character(s): {' '.join(repr(c) for c in unique)}\n"
            f"  Forbidden characters: \\ / \" ' < > | ? * & # %\n"
            f"  Valid examples: github.com, my-site_1, email@gmail.com, my_app",
            err=True
        )
        raise typer.Exit(code=1)
    
    
def _get_session_and_key() -> tuple[dict, bytes]:
    """
    Load the session and return the Vault Encryption Key.
    The VEK is stored directly in the session after being decrypted at login —
    no key derivation needed here.
    """
    session = api_client.ensure_session()
    key = bytes.fromhex(session["vek"])
    return session, key


@app.command()
def add(
    site: str = typer.Argument(..., help="Site name, e.g. github.com"),
    user: str = typer.Option(..., "--user", "-u", help="Username or email for the site"),
    password: Optional[str] = typer.Option(
        None, "--pass", "-p", help="Password (omit to be prompted securely)"
    ),
    notes: Optional[str] = typer.Option(None, "--notes", "-n", help="Optional notes"),
    login_url: Optional[str] = typer.Option(
        None, "--login-url", help="Login page URL for use with  psamvault open  (e.g. https://github.com/login)"
    ),
):
    """
    Add a new credential entry to your vault.

    The credentials are encrypted locally before being sent to the server.
    The server never sees your plaintext password.

    \b
    Example:
        psamvault add github.com --user me@example.com --pass secret
        psamvault add github.com --user me@example.com --pass secret --notes "2FA enabled"
        psamvault add github.com --user me@example.com --login-url https://github.com/login
        psamvault add github.com --user me@example.com   (prompts for password)
    """
    _validate_site_name(site)

    if login_url is not None and not login_url.startswith(("http://", "https://")):
        typer.echo("Error: --login-url must start with http:// or https://", err=True)
        raise typer.Exit(code=1)

    if password is None:
        password = secret_prompt(f"Password for {site}")

    typer.echo("")
    session, key = _get_session_and_key()

    encrypted_blob, iv = encrypt_credentials(
        key,
        username=user,
        password=password,
        notes=notes or ""
    )

    with Spinner(f"Saving credentials for {site}"):
        try:
            api_client.add_vault_entry(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
                site_name=site,
                encrypted_blob=encrypted_blob,
                iv=iv,
                username_hint=user,
                login_url=login_url,
            )
        except ConflictError:
            typer.echo(
                f"\n ✗ Entry for '{site}' already exists in your vault.",
                err=True,
            )
            typer.echo(f" → Use  psamvault update {site}  to modify it.", err=True)
            raise typer.Exit(code=1)
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    typer.echo(f" Credential for {site} saved successfully\n")


@app.command()
def get(
    site: str = typer.Argument(..., help="Site name to retrieve, e.g. github.com"),
    copy: bool = typer.Option(
        False, "--copy", "-c",
        help="Copy the password to clipboard instead of displaying it"
    )
):
    """
    Retrieve and decrypt credentials for a site.
 
    Fetches the encrypted entry from the server and decrypts it locally
    using your master password. The plaintext password is displayed once.
 
    \b
    Example:
        psamvault get github.com
        psamvault vault get github.com
        
    """
    _validate_site_name(site)
    
    session, key = _get_session_and_key()
    
    with Spinner(f"Fetching credentials for {site}"):
        try:
            data = api_client.get_vault_entry(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
                site_name=site
            )
        except NotFoundError:
            typer.echo(
                f"\n ✗ Entry '{site}' was not found in your vault.",
                err=True,
            )
            typer.echo(" → Use  psamvault list  to see your saved entries.", err=True)
            raise typer.Exit(code=1)
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    
    try:
        credentials = decrypt_credentials(
            key,
            encrypted_blob=data["encrypted_blob"],
            iv=data["iv"]
        )
    except InvalidTag:
        typer.echo(
            "Error: Decryption failed. Your master password may be incorrect",
            err=True
        )
        raise typer.Exit(code=1) # pylint: disable=raise-missing-from
    
    # The reveal gate sits at the emit point (after the fetch and the decrypt),
    # so a failed lookup never consumes an approval token. It covers --copy too:
    # the clipboard is a reveal.
    try:
        reveal_gate.require_reveal(action="get", entry=site)
    except RevealBlockedError as exc:
        exit_error(exc)

    typer.echo(f"\n  Site:      {site}")
    typer.echo(f"  Username:  {credentials['username']}")

    if copy:
        pyperclip.copy(credentials["password"])
        typer.echo("  Password: [copied to clipboard - clears in 30 seconds]")

        def _clear():
            time.sleep(30)
            try:
                if pyperclip.paste() == credentials["password"]:
                    pyperclip.copy("")
            except Exception:
                pass
        threading.Thread(target=_clear, daemon=True).start()
    else:
        typer.echo(f"  Password:  {credentials['password']}")

    if credentials.get("notes"):
        typer.echo(f"  Notes:     {credentials['notes']}")

    login_url = data.get("login_url")
    if login_url:
        link = f"\033]8;;{login_url}\033\\{login_url}\033]8;;\033\\"
        typer.echo(f"  Login URL: {link}")

    typer.echo()
    
    
@app.command(name="site-list")
def site_list():
    """
    List all site credential entries in your vault.

    Shows site names and username hints only — does not decrypt any entries.
    Use  psamvault get <site>  to retrieve the full credentials for a site.

    \b
    Example:
        psamvault site-list
        psamvault vault site-list
    """
    session = api_client.ensure_session()

    with Spinner("Fetching your vault"):
        data = api_client.list_vault_entries(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"]
        )

    entries = data["entries"]
    total = data["total"]

    if total == 0:
        typer.echo("Your vault is empty. Use psamvault add to store credentials\n")
        return

    typer.echo(f"\n  {'SITE':<35} {'USERNAME HINT':<30} {'UPDATED'}")
    typer.echo(f"  {'-'*35} {'-'*30} {'-'*20}")

    for entry in entries:
        updated = entry["updated_at"][:10]
        hint = entry["username_hint"] or "-"
        typer.echo(f" {entry['site_name']:<35} {hint:<30} {updated}")

    typer.echo(f"\n {total} entr{'y' if total == 1 else 'ies'} in your vault.\n")


def _search_credentials(vek: bytes, entries: list[dict], query: str) -> list[dict]:
    """Bulk-fetch, decrypt, and filter site credentials by a search query.

    Searches site_name, decrypted username, and decrypted notes (case-insensitive).
    Does NOT search the password field. Skips entries that fail to decrypt.

    Args:
        vek:      32-byte Vault Encryption Key.
        entries:  List of vault entry dicts (from export_vault()).
        query:    Search query string.

    Returns:
        List of dicts with keys: site_name, username, password, notes, login_url.
    """
    query_lower = query.lower()
    results: list[dict] = []

    for entry in entries:
        try:
            decrypted = decrypt_credentials(
                vek,
                encrypted_blob=entry["encrypted_blob"],
                iv=entry["iv"],
            )
        except InvalidTag:
            continue

        username = (decrypted.get("username") or "")
        notes = (decrypted.get("notes") or "")
        site_name = entry.get("site_name") or ""

        if (
            query_lower in site_name.lower()
            or query_lower in username.lower()
            or query_lower in notes.lower()
        ):
            results.append({
                "site_name": site_name,
                "username": username,
                "password": decrypted.get("password") or "",
                "notes": notes,
                "login_url": entry.get("login_url", ""),
            })

    return results


def _search_notes(vek: bytes, entries: list[dict], query: str) -> list[dict]:
    """Bulk-fetch, decrypt, and filter secure notes by a search query.

    Searches title, decrypted content, and category (case-insensitive).
    Skips entries that fail to decrypt.

    Args:
        vek:      32-byte Vault Encryption Key.
        entries:  List of note entry dicts (from export_notes()).
        query:    Search query string.

    Returns:
        List of dicts with keys: title, content, category.
    """
    from crypto import decrypt_note
    from cryptography.exceptions import InvalidTag

    query_lower = query.lower()
    results: list[dict] = []

    for entry in entries:
        try:
            decrypted = decrypt_note(
                vek,
                encrypted_blob=entry["encrypted_blob"],
                iv=entry["iv"],
            )
        except (InvalidTag, ValueError):
            continue

        title = entry.get("title") or ""
        content = decrypted.get("content") or ""
        category = decrypted.get("category") or ""

        if (
            query_lower in title.lower()
            or query_lower in content.lower()
            or query_lower in category.lower()
        ):
            results.append({
                "title": title,
                "content": content,
                "category": category,
            })

    return results


@app.command(name="list")
def list_entries():
    """
    List all entries in your vault — site credentials, API keys, and secure notes.

    Shows a combined overview of all entry types. API key notes are decrypted on
    this machine to show them. No password, key value or secure note is shown.
    Use  psamvault site-list  for sites only,  psamvault ak-list  for API keys only,
    or  psamvault note-list  for notes only.

    \b
    Example:
        psamvault list
        psamvault vault list
    """
    session = api_client.ensure_session()

    with Spinner("Fetching your vault"):
        site_data = api_client.list_vault_entries(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"]
        )

    # Reload session — the first call may have rotated the tokens, revoking
    # the old refresh token. Using stale tokens for the next call would fail.
    session = load_session()

    with Spinner("Fetching your API keys"):
        exported_keys = api_client.export_api_keys(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"]
        )

    # Reload session again
    session = load_session()

    with Spinner("Fetching your notes"):
        note_data = api_client.list_note_entries(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"]
        )

    site_entries = site_data["entries"]
    site_total = site_data["total"]
    ak_entries = rows_with_notes(bytes.fromhex(session["vek"]), exported_keys)
    note_entries = note_data["entries"]
    note_total = note_data["total"]

    # ── Site credentials ──────────────────────────────────────────────────────
    typer.echo(f"\n  SITE CREDENTIALS")
    typer.echo(f"  {'─'*80}")

    if site_total == 0:
        typer.echo("  No site credentials stored. Use  psamvault add  to store one.")
    else:
        typer.echo(f"  {'SITE':<35} {'USERNAME HINT':<30} {'UPDATED'}")
        typer.echo(f"  {'-'*35} {'-'*30} {'-'*20}")
        for entry in site_entries:
            updated = entry["updated_at"][:10]
            hint = entry["username_hint"] or "-"
            typer.echo(f"  {entry['site_name']:<35} {hint:<30} {updated}")
        typer.echo(f"\n  {site_total} site entr{'y' if site_total == 1 else 'ies'}.")

    # ── API keys ──────────────────────────────────────────────────────────────
    # Same renderer as `ak-list`: project groups, folded backup copies, standalone last.
    typer.echo(f"\n  API KEYS")
    typer.echo(f"  {'─'*80}")

    if not ak_entries:
        typer.echo("  No API keys stored. Use  psamvault ak-add  to store one.")
    else:
        print_api_key_groups(prepare_list_items(ak_entries))

    # ── Notes ───────────────────────────────────────────────────────────────────
    typer.echo(f"\n  SECURE NOTES")
    typer.echo(f"  {'─'*80}")

    if note_total == 0:
        typer.echo("  No notes stored. Use  psamvault note-add  to store one.")
    else:
        typer.echo(f"  {'TITLE':<35} {'CATEGORY':<20} {'UPDATED'}")
        typer.echo(f"  {'-'*35} {'-'*20} {'-'*20}")
        for entry in note_entries:
            updated = entry["updated_at"][:10]
            cat = entry.get("category") or "-"
            typer.echo(f"  {entry['title']:<35} {cat:<20} {updated}")
        typer.echo(f"\n  {note_total} note{'s' if note_total != 1 else ''} in your vault.")

    typer.echo()


@app.command()
def update(
    site: str = typer.Argument(..., help="Site name to update, e.g. github.com"),
    user: Optional[str] = typer.Option(None, "--user", "-u", help="New username or email"),
    password: Optional[str] = typer.Option(None, "--pass", "-p", help="New password"),
    notes: Optional[str] = typer.Option(None, "--notes", "-n", help="New notes"),
    login_url: Optional[str] = typer.Option(
        None, "--login-url", help="New login page URL for use with  psamvault open"
    ),
):
    """
    Update the credentials for an existing vault entry.

    Fetches the current entry, decrypts it, merges your changes, then
    re-encrypts and sends the updated blob with a fresh IV.

    \b
    Example:
        psamvault update github.com --pass mynewpassword
        psamvault update github.com --user newuser@example.com --pass newpass
        psamvault vault update github.com --notes "2FA disabled"
        psamvault update github.com --login-url https://github.com/login

    """
    _validate_site_name(site)

    if login_url is not None and not login_url.startswith(("http://", "https://")):
        typer.echo("Error: --login-url must start with http:// or https://", err=True)
        raise typer.Exit(code=1)

    session, key = _get_session_and_key()

    with Spinner(f"Fetching current entry for {site}"):
        try:
            current_data = api_client.get_vault_entry(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
                site_name=site
            )
        except NotFoundError:
            typer.echo(
                f"\n ✗ Entry '{site}' was not found in your vault.",
                err=True,
            )
            typer.echo(" → Use  psamvault list  to see your saved entries.", err=True)
            raise typer.Exit(code=1)
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    # Reload session — the fetch above may have rotated the tokens.
    session = load_session()

    try:
        current = decrypt_credentials(
            key,
            encrypted_blob=current_data["encrypted_blob"],
            iv=current_data["iv"]
        )
    except InvalidTag:
        typer.echo(
            "Error: Decryption failed. Your master password may be incorrect",
            err=True
        )
        raise typer.Exit(code=1) # pylint: disable=raise-missing-from

    # merge — new values override existing; omitted fields keep current values
    updated_user = user or current["username"]
    updated_pass = password or current["password"]
    updated_notes = notes if notes is not None else current.get("notes", "")

    # Re-encrypt with a fresh iv
    encrypted_blob, iv = encrypt_credentials(
        key,
        username=updated_user,
        password=updated_pass,
        notes=updated_notes
    )

    with Spinner(f"Updating credentials for {site}"):
        api_client.update_vault_entry(
            access_token=session["access_token"],
            refresh_token=session["refresh_token"],
            site_name=site,
            encrypted_blob=encrypted_blob,
            iv=iv,
            username_hint=updated_user,
            login_url=login_url,
        )

    typer.echo(f" Credentials for {site} updated successfully\n")


@app.command()
def delete(
    site: str = typer.Argument(..., help="Site name to delete, e.g. github.com")
):
    """
    Permanently delete a vault entry.
 
    This action cannot be undone.
 
    \b
    Example:
        psamvault delete github.com
        psamvault vault delete github.com
    """
    _validate_site_name(site)
    
    confirm = typer.confirm(
        f"Are you sure you want to permanently delete the entry for '{site}'?"
    )

    if not confirm:
        typer.echo("Cancelled")
        raise typer.Exit()
    
    typer.echo("")
    session = api_client.ensure_session()
    
    with Spinner(f"Deleting entry for {site}"):
        try:
            api_client.delete_vault_entry(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
                site_name=site,
            )
        except NotFoundError:
            typer.echo(
                f"\n ✗ Entry '{site}' was not found in your vault.",
                err=True,
            )
            typer.echo(" → Use  psamvault list  to see your saved entries.", err=True)
            raise typer.Exit(code=1)
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)
    
    typer.echo(f" Entry for '{site}' deleted.")
    note = policy_cleanup.after_delete(site, "delete")
    if note:
        typer.echo(f" {note}")
    typer.echo("")
    

# The old floor. A password shorter than this is refused even when fewer
# classes are enabled. The length must also cover one character per class,
# so the bound that is applied is the higher of the two.
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

# Default symbols. string.punctuation is !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
# Dropped, because each one changes the meaning of a shell word, a URL, or
# an HTML attribute when the password is pasted:
#   " '   quotes       shell quoting and HTML attributes
#   `     backtick     command substitution
#   \     backslash    escape
#   $     dollar       shell expansion
#   %     percent      URL percent-encoding
#   &     ampersand    shell background, HTML entity, URL query join
#   | ; < >            shell control and HTML tags
#   # ? /              URL fragment, query, and path
#   ~                  tilde expansion
# Space is not in string.punctuation and is never added.
# Kept: ! @ ^ * ( ) - _ = + [ ] { } : , .
# A few of those (! * brackets) are still special in some shells. Quote the
# password when pasting it into a shell. --all-symbols is the full set.
SAFE_SYMBOLS = "!@^*()-_=+[]{}:,."


def minimum_password_length(class_count: int) -> int:
    """The length floor: 8, or one character per enabled class, whichever is higher."""
    return max(MIN_PASSWORD_LENGTH, class_count)


def character_classes(
    *,
    no_upper: bool = False,
    no_lower: bool = False,
    no_digits: bool = False,
    no_symbols: bool = False,
    all_symbols: bool = False,
) -> list[tuple[str, str]]:
    """Enabled classes as ``(name, alphabet)``, in confirmation order."""
    classes: list[tuple[str, str]] = []
    if not no_upper:
        classes.append(("upper", string.ascii_uppercase))
    if not no_lower:
        classes.append(("lower", string.ascii_lowercase))
    if not no_digits:
        classes.append(("digits", string.digits))
    if not no_symbols:
        symbols = string.punctuation if all_symbols else SAFE_SYMBOLS
        classes.append(("symbols", symbols))
    return classes


def generate_password(length: int, classes: list[tuple[str, str]]) -> str:
    """One character from each enabled class, then an unbiased shuffle.

    ``secrets.choice`` draws each character. ``secrets.SystemRandom().shuffle``
    is Fisher-Yates driven by ``os.urandom``, so the guaranteed characters are
    not left at the front. ``length`` must be at least ``len(classes)``.
    """
    picked = [secrets.choice(alphabet) for _, alphabet in classes]
    pool = "".join(alphabet for _, alphabet in classes)
    picked.extend(secrets.choice(pool) for _ in range(length - len(classes)))
    secrets.SystemRandom().shuffle(picked)
    return "".join(picked)


def _reject_generate_options(
    length: int,
    classes: list[tuple[str, str]],
    *,
    no_symbols: bool,
    all_symbols: bool,
) -> None:
    """Exit with a clear error before any password is drawn."""
    if no_symbols and all_symbols:
        typer.echo(
            "Error: --all-symbols cannot be combined with --no-symbols.",
            err=True,
        )
        raise typer.Exit(code=1)
    if not classes:
        typer.echo(
            "Error: At least one character class must stay enabled. "
            "--no-upper, --no-lower, --no-digits, and --no-symbols together "
            "leave nothing to draw from.",
            err=True,
        )
        raise typer.Exit(code=1)
    if length > MAX_PASSWORD_LENGTH:
        typer.echo(
            f"Error: Password length must be at most {MAX_PASSWORD_LENGTH}.",
            err=True,
        )
        raise typer.Exit(code=1)
    minimum = minimum_password_length(len(classes))
    if length < minimum:
        typer.echo(
            f"Error: Password length must be at least {minimum}. "
            f"The floor is the higher of {MIN_PASSWORD_LENGTH} and the number "
            f"of enabled character classes ({len(classes)}).",
            err=True,
        )
        raise typer.Exit(code=1)


def _print_saved_confirmation(site: str, length: int, classes: list[tuple[str, str]]) -> None:
    """Site, length, and class names. Never the password."""
    names = ", ".join(name for name, _alphabet in classes)
    typer.echo(f" Saved a generated password for {site}.")
    typer.echo(f"   Length:  {length}")
    typer.echo(f"   Classes: {names}\n")


@app.command()
def generate(
    length: int = typer.Option(20, "--length", "-l", help="Password length (default 20, minimum 8, maximum 128)"),
    no_symbols: bool = typer.Option(
        False, "--no-symbols", help="Exclude special characters"
    ),
    no_digits: bool = typer.Option(False, "--no-digits", help="Exclude digits"),
    no_upper: bool = typer.Option(False, "--no-upper", help="Exclude uppercase letters"),
    no_lower: bool = typer.Option(False, "--no-lower", help="Exclude lowercase letters"),
    all_symbols: bool = typer.Option(
        False, "--all-symbols",
        help="Use every punctuation character. The default symbol set leaves out characters that break shells, URLs, and form fields",
    ),
    save: Optional[str] = typer.Option(
        None, "--save", "-s",
        help="Site name to save the generated password to (requires --user). Does not print the password unless --show is passed"
    ),
    user: Optional[str] = typer.Option(
        None, "--user", "-u",
        help="Username to pair with the generated password (used with --save)"
    ),
    show: bool = typer.Option(
        False, "--show",
        help="Print the password when --save is used. Without --save a human still sees the password. An agent is refused whenever it would be printed"
    ),
):
    """
    Generate a cryptographically secure password.

    Uses Python's secrets module — suitable for security-sensitive contexts.
    Each enabled character class appears at least once. Symbols come from a
    safe subset unless --all-symbols is passed.

    With --save the password is stored and not printed, unless --show is
    passed too. Printing is a reveal: an agent is refused, and nothing is
    generated or saved.

    \b
    Examples:
        psamvault generate
        psamvault generate --length 32 --no-symbols
        psamvault generate --save github.com --user me@example.com
        psamvault generate --save github.com --user me@example.com --show
        psamvault vault generate --length 32 --no-digits
    """
    classes = character_classes(
        no_upper=no_upper,
        no_lower=no_lower,
        no_digits=no_digits,
        no_symbols=no_symbols,
        all_symbols=all_symbols,
    )
    _reject_generate_options(
        length, classes, no_symbols=no_symbols, all_symbols=all_symbols
    )

    if save is not None:
        if not user:
            typer.echo(
                "Error: --user is required when using --save",
                err=True,
            )
            raise typer.Exit(code=1)
        _validate_site_name(save)

    # Printing a fresh password is a reveal. Decide that before drawing one,
    # so a refusal writes the audit row and leaves nothing generated or saved.
    # --save without --show stores the value and does not print it.
    will_print = show or save is None
    if will_print:
        try:
            reveal_gate.require_reveal(
                action="generate",
                entry=save if save is not None else None,
            )
        except RevealBlockedError as exc:
            exit_error(exc)

    generated = generate_password(length, classes)

    if save is not None:
        session, key = _get_session_and_key()

        encrypted_blob, iv = encrypt_credentials(
            key,
            username=user,
            password=generated,
        )

        with Spinner(f"Saving generated password for {save}"):
            try:
                api_client.add_vault_entry(
                    access_token=session["access_token"],
                    refresh_token=session["refresh_token"],
                    site_name=save,
                    encrypted_blob=encrypted_blob,
                    iv=iv,
                    username_hint=user,
                )
            except ConflictError:
                typer.echo(
                    f"\n ✗ Entry for '{save}' already exists in your vault.",
                    err=True,
                )
                typer.echo(f" → Use  psamvault update {save}  to modify it.", err=True)
                raise typer.Exit(code=1)
            except PsamVaultError as exc:
                print_error(exc)
                raise typer.Exit(code=1)

        if show:
            typer.echo(f"\n Generated password: {generated}\n")
        _print_saved_confirmation(save, length, classes)
        return

    typer.echo(f"\n Generated password: {generated}\n")


@app.command()
def search(
    query: str = typer.Argument(..., help="Search term — matches site name, username, and notes"),
):
    """Search your vault entries — decrypts and filters locally.

    Searches across both site credentials and API keys. Matches are
    case-insensitive and checked against site name, username/service,
    and notes. Passwords and API key values are never searched.

    \b
    Examples:
        psamvault search github
        psamvault vault search 2FA
        psamvault search "work email"
    """
    session, key = _get_session_and_key()

    # Fetch all vault entries
    site_results = []
    with Spinner("Searching site credentials"):
        try:
            raw_sites = api_client.export_vault(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
            site_results = _search_credentials(key, raw_sites, query)
        except typer.Exit:
            raise
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    # Reload session in case tokens rotated
    session = load_session()
    key = bytes.fromhex(session["vek"])

    # Fetch all API key entries
    ak_results = []
    with Spinner("Searching API keys"):
        try:
            raw_aks = api_client.export_api_keys(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
            ak_results = _search_api_keys(key, raw_aks, query)
        except typer.Exit:
            raise
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    # Reload session again
    session = load_session()
    key = bytes.fromhex(session["vek"])

    # Fetch all secure notes
    note_results = []
    with Spinner("Searching secure notes"):
        try:
            raw_notes = api_client.export_notes(
                access_token=session["access_token"],
                refresh_token=session["refresh_token"],
            )
            note_results = _search_notes(key, raw_notes, query)
        except typer.Exit:
            raise
        except PsamVaultError as exc:
            print_error(exc)
            raise typer.Exit(code=1)

    # Display results
    total = len(site_results) + len(ak_results) + len(note_results)
    if total == 0:
        typer.echo(f"\n No entries matching '{query}' found.")
        typer.echo(" The search checks site names, usernames, and notes.")
        typer.echo(" Try a different search term or use  psamvault list  to see all entries.\n")
        raise typer.Exit()

    typer.echo(f"\n Search results for '{query}' ({total} entr{'y' if total == 1 else 'ies'} found):\n")

    discovery = reveal_gate.Discovery("search")

    # Site credentials
    if site_results:
        typer.echo(" SITE CREDENTIALS")
        for entry in site_results:
            typer.echo(f"\n  Site:      {entry['site_name']}")
            typer.echo(f"  Username:  {entry['username']}")
            typer.echo(f"  Password:  {discovery.hidden_line('site', entry['site_name'])}")
            if entry.get("notes"):
                typer.echo(f"  Notes:     {reveal_gate.Discovery.HIDDEN}")
            if entry.get("login_url"):
                _url = entry["login_url"]
                link = f"\033]8;;{_url}\033\\{_url}\033]8;;\033\\"
                typer.echo(f"  Login URL: {link}")
        typer.echo()

    # API keys
    if ak_results:
        typer.echo(" API KEYS")
        for entry in ak_results:
            parsed = parse_api_key_name(entry["name"])
            typer.echo(f"\n  Name:     {parsed['key_name']}")
            if parsed["namespaced"]:
                typer.echo(f"  Project:  {parsed['display_project']}")
                typer.echo(f"  Source:   {parsed['source']}")
            typer.echo(f"  Service:  {entry['service']}")
            # Reveal by the STORED name: a leaf only resolves when it is unambiguous.
            typer.echo(f"  Key:      {discovery.hidden_line('api-key', entry['name'])}")
            if entry.get("notes"):
                typer.echo(f"  Notes:    {reveal_gate.Discovery.HIDDEN}")
        typer.echo()

    # Secure notes
    if note_results:
        typer.echo(" SECURE NOTES")
        for entry in note_results:
            typer.echo(f"\n  Title:    {entry['title']}")
            if entry.get("category"):
                typer.echo(f"  Category: {entry['category']}")
            typer.echo(f"  Content:  {discovery.hidden_line('note', entry['title'])}")
        typer.echo()
    discovery.close()
    if discovery.is_agent:
        typer.echo(f"\n  {reveal_gate.Discovery.AGENT_FOOTER}\n")
