"""Encryption v2: what is sent to the server cannot open anything the server stores.

Version 1 sent the value the vault key is wrapped with, a backup passphrase, or a recovery code. A
server that kept one of them could open the vault. Version 2 stretches each secret once and then
splits it with HKDF into two keys. One wraps the vault key and stays here. The other is sent, and
knowing it gives no way back to the first.

    login password      HMAC with this machine's pepper, then PBKDF2, then the split
    backup passphrase   Argon2id, then the split
    recovery code       Argon2id, then the split

Every step uses the account's own salt, which ``/auth/prelogin`` gives before anything is proven.

Entries are bound to where they belong. The user, the kind of entry and its id are mixed into the
encryption, and the name is sealed inside, so a server cannot answer with another entry's secret.

psamvault-mcp has its own copy of the entry half. ``tests/vectors/crypto_v2.json`` is the same file
in both repositories, and both test suites read it. Change neither side without the other.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from dataclasses import dataclass, field

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PBKDF2_ITERATIONS = 600_000
# RFC 9106, section 4, second recommended option.
ARGON2 = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4}


@dataclass(frozen=True)
class Keys:
    """``wrap`` opens the vault key and never leaves this machine. ``auth`` is what is sent."""

    wrap: bytes = field(repr=False)
    auth: str = field(repr=False)


def _hkdf(key: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(key)


def _pepper() -> bytes:
    pepper = os.getenv("PSAMVAULT_PEPPER", "")
    if not pepper:
        raise RuntimeError(
            "PSAMVAULT_PEPPER is not set. Run 'psamvault configure' to initialise your vault."
        )
    return pepper.encode("utf-8")


def login_keys(password: str, kdf_salt: str) -> Keys:
    """The two keys of a login password.

    The first step is not version 1's ``derive_master_password``. That value has been sent at every
    version 1 login, and a server that kept it could otherwise derive ``wrap`` from it.
    """
    master = hmac.new(
        _hkdf(_pepper(), "psamvault/v2/pepper"), password.encode("utf-8"), hashlib.sha256
    ).digest()
    stretched = hashlib.pbkdf2_hmac(
        "sha256", master, bytes.fromhex(kdf_salt), PBKDF2_ITERATIONS, dklen=32
    )
    return Keys(_hkdf(stretched, "psamvault/v2/wrap"), _hkdf(stretched, "psamvault/v2/auth").hex())


def _argon2_keys(secret: str, kdf_salt: str, purpose: str) -> Keys:
    stretched = hash_secret_raw(
        secret.encode("utf-8"), bytes.fromhex(kdf_salt), hash_len=32, type=Type.ID, **ARGON2
    )
    return Keys(
        _hkdf(stretched, f"psamvault/v2/{purpose}-wrap"),
        _hkdf(stretched, f"psamvault/v2/{purpose}-auth").hex(),
    )


def backup_keys(passphrase: str, kdf_salt: str) -> Keys:
    return _argon2_keys(passphrase, kdf_salt, "slot")


def code_keys(code: str, kdf_salt: str) -> Keys:
    return _argon2_keys(normalise_code(code), kdf_salt, "code")


# ── The vault key ─────────────────────────────────────────────────────────────


def wrap_vek(wrap: bytes, vek: bytes) -> tuple[str, str]:
    """``(wrapped_hex, iv_hex)``"""
    iv = os.urandom(12)
    return AESGCM(wrap).encrypt(iv, bytes(vek), None).hex(), iv.hex()


def unwrap_vek(wrap: bytes, wrapped: str, iv: str) -> bytes:
    """Raises InvalidTag when the secret behind ``wrap`` is not the right one."""
    return AESGCM(wrap).decrypt(bytes.fromhex(iv), bytes.fromhex(wrapped), None)


# ── Recovery codes ────────────────────────────────────────────────────────────

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # base32: no 0, 1, 8 or 9
CODE_LENGTH = 26  # 130 bits


def generate_codes(count: int = 8) -> list[str]:
    """Codes like ``K7QM-2XBT-...``, long enough that nobody can try them all."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(CODE_LENGTH))
        codes.append("-".join(raw[start:start + 4] for start in range(0, CODE_LENGTH, 4)))
    return codes


def normalise_code(code: str) -> str:
    """The code without its dashes and spaces. Digits the alphabet leaves out are misread letters."""
    kept = "".join(character for character in code.upper() if character.isalnum())
    return kept.translate(str.maketrans("018", "OIB"))


def is_v2_code(code: str) -> bool:
    return len(normalise_code(code)) == CODE_LENGTH


def is_v1_code(code: str) -> bool:
    """Exactly what version 1 made: 12 hexadecimal characters, in three groups or in one.

    Such a code is sent as it is, so nothing that could be a mistyped version 2 code may pass.
    """
    return re.fullmatch(r"[0-9A-Fa-f]{4}(-?)[0-9A-Fa-f]{4}\1[0-9A-Fa-f]{4}", code) is not None


# ── Entries ───────────────────────────────────────────────────────────────────

VAULT, API_KEY, NOTE = "vault", "api_key", "note"


class EntryMismatch(InvalidTag):
    """The server answered with an entry that is stored under another name."""


def _bound_to(user_id: str, kind: str, entry_id: str) -> bytes:
    return f"psamvault/v2|{user_id}|{kind}|{entry_id}".encode()


def normalise_name(name: str) -> str:
    """As the server stores names."""
    return name.strip().lower()


def new_entry_id() -> str:
    """Chosen here, because the id has to be known before the entry is encrypted."""
    return str(uuid.uuid4())


def seal_entry(
    vek: bytes, user_id: str, kind: str, entry_id: str, name: str, data: dict
) -> tuple[str, str]:
    """``(encrypted_blob_hex, iv_hex)``"""
    plaintext = json.dumps({**data, "name": normalise_name(name)}).encode("utf-8")
    iv = os.urandom(12)
    sealed = AESGCM(vek).encrypt(iv, plaintext, _bound_to(user_id, kind, entry_id))
    return sealed.hex(), iv.hex()


def open_entry(
    vek: bytes, user_id: str, kind: str, entry_id: str, name: str, encrypted_blob: str, iv: str
) -> dict:
    """Raises InvalidTag when the entry was moved or changed, or the key is not the right one."""
    plaintext = AESGCM(vek).decrypt(
        bytes.fromhex(iv), bytes.fromhex(encrypted_blob), _bound_to(user_id, kind, entry_id)
    )
    data = json.loads(plaintext.decode("utf-8"))
    if data.pop("name", None) != normalise_name(name):
        raise EntryMismatch
    return data
