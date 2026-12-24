"""Replacing the vault key: every entry is encrypted again, and every old copy of the key goes dead.

Changing the backup passphrase only changes a lock. A kit file, a recovery code or a login someone
copied earlier still holds the key itself, so the key has to change to make that copy worthless.

Everything is prepared here and sent in one request, which the server applies completely or not at
all. Nothing here prints.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from time import sleep

from cryptography.exceptions import InvalidTag

import api_client
import crypto
import crypto_v2
import entries
import vault_access
from entries import API_KEY, NOTE, VAULT
from errors import ApiError, NetworkError, NotFoundError, PsamVaultError, SessionExpiredError

MAX_REQUEST_BYTES = 5_000_000
# Seconds before each look at which key the server has, after its answer was lost.
LOOK_AGAIN_AFTER = (0, 5, 15)

# kind: (what the server calls the list, where a row keeps its name)
_LISTS = {VAULT: ("vault", "site_name"), API_KEY: ("api_keys", "name"), NOTE: ("notes", "title")}


class UnreadableEntries(PsamVaultError):
    """Some entries do not open with the current key, so they could not be carried over."""


class OutcomeUnknown(PsamVaultError):
    """The answer was lost and the server cannot be asked."""


@dataclass
class Entry:
    kind: str
    name: str
    row: dict = field(repr=False)
    data: dict = field(repr=False)


@dataclass
class Prepared:
    """The request, and what the owner needs once it went through."""

    username: str
    body: dict = field(repr=False)
    vek: bytes = field(repr=False)
    codes: list[str] = field(repr=False)
    kit_fields: dict = field(repr=False)


@dataclass
class Rotated:
    slot_id: str | None
    revoked_slots: int | None


def read_vault(session: dict) -> list[Entry]:
    """Every entry, decrypted. Raises UnreadableEntries with the names of those that do not open."""
    tokens = session["access_token"], session["refresh_token"]
    rows = {
        VAULT: api_client.export_vault(*tokens),
        API_KEY: api_client.export_api_keys(*tokens),
        NOTE: api_client.export_notes(*tokens),
    }
    found, unreadable = [], []
    for kind, (_list, name_field) in _LISTS.items():
        for row in rows[kind]:
            name = row[name_field]
            try:
                found.append(Entry(kind, name, row, entries.open_row(session, kind, row)))
            except InvalidTag:
                unreadable.append(name)
    if unreadable:
        raise UnreadableEntries(
            f"{len(unreadable)} of your entries cannot be decrypted: {', '.join(unreadable)}",
            hint="Delete them, or save them again with their contents, then run this again",
        )
    return found


def prepare(
    session: dict, username: str, password: str, passphrase: str, vault: list[Entry]
) -> Prepared:
    """Make the new key and encrypt everything with it. Raises InvalidTag on a wrong password."""
    old_vek, auth_key = vault_access.confirm_password(session, password)
    if old_vek.hex() != session["vek"]:
        raise PsamVaultError(
            "This machine's session holds another vault key",
            hint="Run  psamvault login  and try again",
        )
    vek = crypto.generate_vek()
    new = {**session, "vek": vek.hex()}

    lists: dict[str, list] = {name: [] for name, _field in _LISTS.values()}
    for entry in vault:
        sealed = entries.seal(new, entry.kind, entry.name, entry.data, row=entry.row)
        if entries.open_row(new, entry.kind, {**entry.row, **sealed}) != entry.data:
            raise PsamVaultError(f"'{entry.name}' did not survive a test re-encryption")
        lists[_LISTS[entry.kind][0]].append({
            "id": sealed["id"],
            "old_iv": entry.row["iv"],
            "encrypted_blob": sealed["encrypted_blob"],
            "iv": sealed["iv"],
        })

    wrapped, iv = crypto_v2.wrap_vek(crypto_v2.login_keys(password, session["kdf_salt"]).wrap, vek)
    slot, kit_fields = vault_access.make_backup(session, vek, passphrase)
    codes, stored_codes = vault_access.make_codes(session, vek)
    body = {
        "auth_key": auth_key,
        "new_encrypted_vek": wrapped,
        "new_vek_iv": iv,
        **lists,
        "envelope": slot,
        "recovery_codes": stored_codes,
    }
    size = len(json.dumps(body))
    if size > MAX_REQUEST_BYTES:
        raise PsamVaultError(
            f"This vault is too big to re-encrypt in one request ({size / 1_000_000:.1f} MB)",
            hint="Move the largest notes out of the vault and try again",
        )
    return Prepared(username, body, vek, codes, kit_fields)


def swap(session: dict, prepared: Prepared, password: str) -> Rotated:
    """Send the request and save the new session. An error means that nothing changed, unless it is
    OutcomeUnknown."""
    try:
        result = api_client.rotate_vault_key(
            session["access_token"], session["refresh_token"], prepared.body
        )
    except NotFoundError as exc:
        raise PsamVaultError(
            "This server cannot replace the vault key yet", hint="Nothing was changed"
        ) from exc
    except ApiError as exc:
        if type(exc) not in (NetworkError, ApiError):
            raise  # the server said no
        return _find_out(session, prepared, password, exc)
    vault_access.SignIn(result, prepared.vek, prepared.body["auth_key"]).save()
    return Rotated(result["slot_id"], result["revoked_slots"])


def _find_out(session: dict, prepared: Prepared, password: str, lost: PsamVaultError) -> Rotated:
    """The answer was lost, which does not say whether the server did it. The key it holds does.

    The server may still be busy with it, and hanging up does not stop that. So the old session is
    ended first, which refuses a request that is still on its way, and the old key is believed only
    when it is still there after a while.
    """
    still_open: PsamVaultError | None = None
    try:
        api_client.logout(session["access_token"], session["refresh_token"])
    except SessionExpiredError:
        pass  # the rotation ended it already, or it is over for good
    except PsamVaultError as exc:
        still_open = exc
    for pause in LOOK_AGAIN_AFTER:
        sleep(pause)
        try:
            now = vault_access.sign_in(prepared.username, password)
        except PsamVaultError as exc:
            unknown = exc
            continue
        unknown = still_open
        now.save()
        if now.vek == prepared.vek:
            return Rotated(_active_slot(now.result), None)
    if unknown is None:
        raise lost
    raise OutcomeUnknown(
        "The connection was lost, so it is not known whether the vault key was replaced",
        hint="Run  psamvault login  when the server answers again, then  psamvault backup verify  "
        "with the passphrase you just chose. If it matches, the key was replaced: run  "
        "psamvault generate-codes  for new codes. If not, nothing changed",
    ) from unknown


def _active_slot(result: dict) -> str | None:
    """The slot the rotation made. A kit works without its id, so not finding it stops nothing."""
    try:
        slots = api_client.get_key_envelope_status(result["access_token"], result["refresh_token"])
        return next((slot["slot_id"] for slot in slots["slots"] if not slot["revoked"]), None)
    except PsamVaultError:
        return None
