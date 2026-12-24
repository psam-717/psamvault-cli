import ctypes
import hashlib
import json
import hmac
import os
from datetime import datetime

from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ph = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16
)


def wipe(buf: bytearray) -> None:
    """
    Overwrite a bytearray's contents with zeros in-place.

    This is best-effort — Python may have already copied the data internally,
    and string/bytes objects cannot be wiped. Use for bytearrays holding
    key material after they are no longer needed.
    """
    if buf:
        ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(buf)), 0, len(buf))


def derive_master_password(login_password: str) -> str:
    """
    Derive a strong master password from the user's login password.

    Uses HMAC-SHA256 keyed with a per-device pepper so the result is:
      - Always 64 hex characters (256 bits) regardless of login password strength
      - Completely different from the login password itself
      - Not guessable even if an attacker knows the derivation scheme,
        because they would also need the pepper value

    This frees the user from remembering two passwords. They only ever
    type their login password — the master password is derived automatically
    and never shown or stored in plaintext anywhere.

    Args:
        login_password: The raw login password typed by the user.

    Returns:
        A 64-character hex string used as the master password for key
        derivation. Never transmitted to the server.

    Example:
        login_password  -> "mphil7177214"
        master_password -> "a3f8c2d1e9b47f6c..." (64 hex chars, always)
    """
    pepper = os.getenv("PSAMVAULT_PEPPER", "")
    if not pepper:
        raise RuntimeError(
            "PSAMVAULT_PEPPER is not set. "
            "Run 'psamvault configure' to initialise your vault."
        )
    return hmac.new(
        key=pepper.encode("utf-8"),
        msg=login_password.encode("utf-8"),
        digestmod=hashlib.sha256
    ).hexdigest()


def derive_key(master_password: str, kdf_salt: str) -> bytearray:
    """
    Derive a 256-bit AES encryption key from the master password and kdf_salt.

    Uses PBKDF2-HMAC-SHA256 with 600,000 iterations (NIST recommended minimum).
    The kdf_salt is fetched from the server at login and stored locally —
    it ensures two users with the same master password get different keys.

    Args:
        master_password: The raw master password string typed by the user.
        kdf_salt:        Hex-encoded salt string from the server (stored in session).

    Returns:
        A 32-byte bytearray — the AES-256 encryption key. Call wipe() after use.
        Never store or transmit this.
    """
    return bytearray(hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=master_password.encode("utf-8"),
        salt=bytes.fromhex(kdf_salt),
        iterations=600_000,
        dklen=32
    ))


def encrypt_credentials(
    key: bytes,
    username: str,
    password: str,
    notes: str = ""
) -> tuple[str, str]:
    """
    Encrypt a credential bundle using AES-256-GCM.

    Bundles username, password, and optional notes into a single JSON payload
    before encrypting so the entire object is protected as one unit.

    A fresh random IV is generated on every call — never reuse an IV with
    the same key, as this breaks AES-GCM's security guarantees.

    Args:
        key:      32-byte encryption key from derive_key().
        username: Plaintext username or email for the site.
        password: Plaintext password for the site.
        notes:    Optional plaintext notes (default empty string).

    Returns:
        A tuple of (encrypted_blob_hex, iv_hex) — both hex-encoded strings
        ready to be sent as JSON to the API.
    """
    payload = json.dumps({
        "username": username,
        "password": password,
        "notes": notes,
    }).encode("utf-8")

    iv = os.urandom(12)

    aesgcm = AESGCM(key)
    encrypted_blob = aesgcm.encrypt(iv, payload, None)

    return encrypted_blob.hex(), iv.hex()


def decrypt_credentials(
    key: bytes,
    encrypted_blob: str,
    iv: str,
) -> dict:
    """
    Decrypt a credential bundle using AES-256-GCM.

    AES-GCM is authenticated encryption — if the ciphertext or IV has been
    tampered with, decryption raises an InvalidTag exception rather than
    returning corrupt data silently.

    Args:
        key:            32-byte encryption key from derive_key().
        encrypted_blob: Hex-encoded ciphertext string from the API response.
        iv:             Hex-encoded IV string from the API response.

    Returns:
        A dict with keys: username, password, notes.

    Raises:
        cryptography.exceptions.InvalidTag: If decryption fails due to a
        wrong key or tampered ciphertext.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(
        bytes.fromhex(iv),
        bytes.fromhex(encrypted_blob),
        None
    )
    return json.loads(plaintext.decode("utf-8"))


# recovery code helpers


def generate_recovery_codes(count: int = 8) -> list[str]:
    """
    Generate a set of cryptographically secure recovery codes.

    Each code is formatted as XXXX-XXXX-XXXX (groups of 4 uppercase hex
    characters) — easy to read and write down, hard to guess.

    Args:
        count: Number of codes to generate (default 8).

    Returns:
        A list of raw code strings shown to the user once and never stored.
    """
    codes = []
    for _ in range(count):
        raw = os.urandom(6).hex().upper()
        formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
        codes.append(formatted)
    return codes


def encrypt_master_with_code(
    recovery_code: str,
    master_password: str
) -> tuple[str, str, str]:
    """
    Encrypt the master password using a recovery code as the AES key.

    A fresh random 16-byte salt is generated per call so that two codes with
    the same value produce different AES keys, preventing cross-code attacks.

    Args:
        recovery_code:   Raw recovery code string (e.g. "A1B2-C3D4-E5F6").
        master_password: The user's master password hex string to protect.

    Returns:
        A tuple of (encrypted_master_hex, iv_hex, salt_hex).
    """
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=recovery_code.encode("utf-8"),
        salt=salt,
        iterations=100_000,
        dklen=32
    )

    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted = aesgcm.encrypt(iv, master_password.encode("utf-8"), None)

    return encrypted.hex(), iv.hex(), salt.hex()


def decrypt_master_with_code(
    recovery_code: str,
    encrypted_master: str,
    iv: str,
    salt: str
) -> str:
    """
    Decrypt the master password using a recovery code.

    Args:
        recovery_code:    Raw recovery code typed by the user.
        encrypted_master: Hex-encoded ciphertext from the server.
        iv:               Hex-encoded IV from the server.
        salt:             Hex-encoded per-code PBKDF2 salt from the server.

    Returns:
        The plaintext master password string.

    Raises:
        cryptography.exceptions.InvalidTag: If the recovery code is wrong.
    """
    key = hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=recovery_code.encode("utf-8"),
        salt=bytes.fromhex(salt),
        iterations=100_000,
        dklen=32
    )

    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(
        bytes.fromhex(iv),
        bytes.fromhex(encrypted_master),
        None
    )
    return plaintext.decode("utf-8")


def hash_recovery_code(raw_code: str) -> str:
    """
    Hash a recovery code with Argon2id for secure server-side storage.

    Using Argon2id (memory-hard) instead of SHA-256 makes brute-forcing
    stolen hashes computationally infeasible. The PHC string returned
    includes the salt and parameters, so no separate salt column is needed.

    Args:
        raw_code: The raw recovery code string (e.g. "A1B2-C3D4-E5F6").

    Returns:
        An Argon2id PHC string (~97 chars) safe to store in the DB.
    """
    return _ph.hash(raw_code)


def generate_vek() -> bytes:
    """Generate a cryptographically random 32-byte Vault Encryption Key."""
    return os.urandom(32)


def encrypt_vek(login_key: bytes, vek: bytes) -> tuple[str, str]:
    """
    Encrypt the VEK with the login-derived key using AES-256-GCM.

    Called at signup and again after a password reset to wrap the VEK
    with the new login key. The encrypted result is stored on the server.

    Args:
        login_key: 32-byte key from derive_key(derive_master_password(pw), kdf_salt).
        vek:       32-byte raw Vault Encryption Key.

    Returns:
        (encrypted_vek_hex, vek_iv_hex) — hex strings safe to send as JSON.
    """
    iv = os.urandom(12)
    aesgcm = AESGCM(login_key)
    encrypted = aesgcm.encrypt(iv, vek, None)
    return encrypted.hex(), iv.hex()


def decrypt_vek(login_key: bytes, encrypted_vek: str, vek_iv: str) -> bytearray:
    """
    Decrypt the VEK using the login-derived key.

    Called at login to recover the raw VEK from the server's encrypted copy.

    Args:
        login_key:     32-byte key from derive_key(derive_master_password(pw), kdf_salt).
        encrypted_vek: Hex-encoded ciphertext from the server.
        vek_iv:        Hex-encoded IV from the server.

    Returns:
        A 32-byte bytearray — the Vault Encryption Key. Call wipe() after use.

    Raises:
        cryptography.exceptions.InvalidTag: If the login key is wrong.
    """
    aesgcm = AESGCM(login_key)
    return bytearray(aesgcm.decrypt(
        bytes.fromhex(vek_iv),
        bytes.fromhex(encrypted_vek),
        None
    ))


def encrypt_api_key(
    key: bytes,
    service: str,
    api_key: str,
    notes: str = ""
) -> tuple[str, str]:
    """
    Encrypt an API key bundle using AES-256-GCM.

    Bundles service name, the raw API key, and optional notes into a single
    JSON payload before encrypting — same pattern as encrypt_credentials().

    Args:
        key:     32-byte VEK from the session.
        service: Human-readable service name, e.g. "OpenAI".
        api_key: The plaintext API key string.
        notes:   Optional notes, e.g. "read-only, expires 2025-12".

    Returns:
        (encrypted_blob_hex, iv_hex)
    """
    payload = json.dumps({
        "service": service,
        "api_key": api_key,
        "notes": notes
    }).encode("utf-8")

    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted_blob = aesgcm.encrypt(iv, payload, None)

    return encrypted_blob.hex(), iv.hex()


def decrypt_api_key(
    key: bytes,
    encrypted_blob: str,
    iv: str
) -> dict:
    """
     Decrypt an API key bundle using AES-256-GCM.

    Args:
        key:            32-byte VEK from the session.
        encrypted_blob: Hex-encoded ciphertext from the API response.
        iv:             Hex-encoded IV from the API response.

    Returns:
        A dict with keys: service, api_key, notes.

    Raises:
        cryptography.exceptions.InvalidTag: If decryption fails
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(
        bytes.fromhex(iv),
        bytes.fromhex(encrypted_blob),
        None
    )
    return json.loads(plaintext.decode("utf-8"))


def encrypt_note(
    key: bytes,
    content: str,
    category: str = "",
) -> tuple[str, str]:
    """
    Encrypt a secure note using AES-256-GCM.

    Bundles content and optional category into a single JSON payload
    before encrypting so the entire object is protected as one unit.

    A fresh random IV is generated on every call.

    Args:
        key:      32-byte VEK from the session.
        content:  Plaintext note content.
        category: Optional category, e.g. "ssh", "wifi".

    Returns:
        (encrypted_blob_hex, iv_hex)
    """
    payload = json.dumps({
        "content": content,
        "category": category,
    }).encode("utf-8")

    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted_blob = aesgcm.encrypt(iv, payload, None)

    return encrypted_blob.hex(), iv.hex()


def decrypt_note(
    key: bytes,
    encrypted_blob: str,
    iv: str,
) -> dict:
    """
    Decrypt a secure note using AES-256-GCM.

    Args:
        key:            32-byte VEK from the session.
        encrypted_blob: Hex-encoded ciphertext from the API response.
        iv:             Hex-encoded IV from the API response.

    Returns:
        A dict with keys: content, category.

    Raises:
        cryptography.exceptions.InvalidTag: If decryption fails.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(
        bytes.fromhex(iv),
        bytes.fromhex(encrypted_blob),
        None
    )
    return json.loads(plaintext.decode("utf-8"))


# ── Backup passphrase wrap (recovery kit) ───────────────────────────────────────


# A backup passphrase is a long-lived, reusable restore credential — it deserves a
# higher floor than a login password.
BACKUP_PASSPHRASE_MIN_LENGTH = 12

# PBKDF2 cost for the wrapping key, matching the export passphrase derivation.
BACKUP_KDF_ITERATIONS = 600_000

KIT_KIND = "psamvault-key-envelope"
KIT_FORMAT = 1
# Opened with the keys of crypto_v2.backup_keys. A restore does not send the passphrase.
KIT_FORMAT_V2 = 2
KIT_V2_ALGORITHM = "argon2id+hkdf-sha256"


def hash_passphrase(passphrase: str) -> str:
    """Argon2id-hash a backup passphrase for server-side storage.

    The server only needs this to *authenticate* a restore request, and cannot derive the
    wrapping key from it. A restore request does carry the passphrase itself (see "What the
    server receives" in SECURITY.md).
    """
    return _ph.hash(passphrase)


def wrap_vek_with_passphrase(
    passphrase: str,
    vek: bytes,
    salt: bytes | None = None,
    iterations: int = BACKUP_KDF_ITERATIONS,
) -> tuple[str, str, str]:
    """Wrap the Vault Encryption Key under a backup passphrase.

    Args:
        passphrase: The user-chosen backup passphrase (never stored, never transmitted).
        vek:        The 32-byte Vault Encryption Key.
        salt:       16-byte PBKDF2 salt; a fresh random one is generated when omitted.
        iterations: PBKDF2 iteration count (recorded in the kit so a restore can match it).

    Returns:
        (wrapped_vek_hex, iv_hex, salt_hex)
    """
    salt = salt or os.urandom(16)
    key = _derive_passphrase_key(passphrase, salt, iterations)
    iv = os.urandom(12)
    wrapped = AESGCM(key).encrypt(iv, vek, None)
    return wrapped.hex(), iv.hex(), salt.hex()


def unwrap_vek_with_passphrase(
    passphrase: str,
    wrapped_vek: str,
    iv: str,
    salt: str,
    iterations: int = BACKUP_KDF_ITERATIONS,
) -> bytes:
    """Recover the VEK from a wrapped copy using the backup passphrase.

    Raises:
        cryptography.exceptions.InvalidTag: The passphrase is wrong or the data was tampered with.
    """
    key = _derive_passphrase_key(passphrase, bytes.fromhex(salt), iterations)
    return AESGCM(key).decrypt(bytes.fromhex(iv), bytes.fromhex(wrapped_vek), None)


def build_kit(
    account: str,
    wrapped_vek: str,
    iv: str,
    salt: str,
    slot_id: str | None = None,
    account_kdf_salt: str | None = None,
    iterations: int = BACKUP_KDF_ITERATIONS,
    created_at: datetime | None = None,
    version: int = KIT_FORMAT,
) -> dict:
    """Build the recovery-kit document (the portable half of a backup).

    A kit carries key *material* only — no entry plaintext, no ciphertext, no pepper.
    Anyone who finds the file still has to break PBKDF2-600k on the passphrase, and the
    pepper is deliberately absent (a restore re-derives a fresh one on the new machine).

    `account_kdf_salt` is included because a restore onto a fresh machine has to derive
    the new login key *before* it has a session to ask the server for that salt. It is
    not a secret — the login endpoint hands it to any client that authenticates.

    In a version 2 kit that salt is also the one the passphrase is stretched with.
    """
    if version == KIT_FORMAT_V2:
        from crypto_v2 import ARGON2

        kdf = {"algo": KIT_V2_ALGORITHM, **ARGON2, "salt": salt}
    else:
        kdf = {"algo": "pbkdf2-hmac-sha256", "iterations": iterations, "salt": salt}
    return {
        "kind": KIT_KIND,
        "format": version,
        "account": account,
        "slot_id": slot_id,
        "kdf": kdf,
        "account_kdf_salt": account_kdf_salt,
        "wrapped_vek": wrapped_vek,
        "iv": iv,
        "created_at": (created_at or datetime.utcnow()).isoformat() + "Z",
    }


def kit_to_json(kit: dict) -> str:
    """Serialise a kit for writing to disk."""
    return json.dumps(kit, indent=2)


def parse_kit(text: str) -> dict:
    """Parse and validate a recovery-kit file.

    Raises:
        ValueError: The file is not a kit, uses an unsupported format, or is malformed.
    """
    try:
        kit = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("That file is not valid JSON.") from exc

    if not isinstance(kit, dict) or kit.get("kind") != KIT_KIND:
        raise ValueError("That file is not a psamvault recovery kit.")

    if kit.get("format") not in (KIT_FORMAT, KIT_FORMAT_V2):
        raise ValueError(
            f"Unsupported kit format {kit.get('format')!r} — this psamvault supports "
            f"formats {KIT_FORMAT} and {KIT_FORMAT_V2}. Upgrade psamvault to use this kit."
        )

    kdf = kit.get("kdf") or {}
    if kit["format"] == KIT_FORMAT_V2:
        from crypto_v2 import ARGON2

        # The costs are fixed. A kit that names others was not written by psamvault.
        if {name: kdf.get(name) for name in ("algo", *ARGON2)} != {"algo": KIT_V2_ALGORITHM, **ARGON2}:
            raise ValueError("Unsupported kit KDF.")
        if kit.get("account_kdf_salt") != kdf.get("salt"):
            raise ValueError("Kit salts do not match.")
    elif kdf.get("algo") != "pbkdf2-hmac-sha256":
        raise ValueError(f"Unsupported kit KDF {kdf.get('algo')!r}.")

    for field in ("salt", "iv", "wrapped_vek"):
        value = kdf.get("salt") if field == "salt" else kit.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"Kit is missing '{field}'.")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError(f"Kit field '{field}' is not valid hex.") from exc

    if not kit.get("account"):
        raise ValueError("Kit is missing the account name.")

    return kit


# ── Export / Import encryption ──────────────────────────────────────────────────


def _derive_passphrase_key(
    passphrase: str, salt: bytes, iterations: int = BACKUP_KDF_ITERATIONS
) -> bytes:
    """Derive a 32-byte AES key from a passphrase + salt.

    Shared by the recovery kit (backup passphrase) and the export envelope (export
    passphrase) so both use the same PBKDF2-HMAC-SHA256 strength.
    """
    return hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=passphrase.encode("utf-8"),
        salt=salt,
        iterations=iterations,
        dklen=32,
    )


def _derive_export_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from an export passphrase + random salt.

    Uses PBKDF2-HMAC-SHA256 with 600k iterations — same strength as the
    vault's login key derivation. The salt is stored alongside the encrypted
    data so the passphrase alone is enough to decrypt.

    Args:
        passphrase: The user-chosen export passphrase.
        salt:       16-byte random salt generated at export time.

    Returns:
        A 32-byte AES-256 key.
    """
    return _derive_passphrase_key(passphrase, salt, 600_000)


def export_encrypt(data: dict, passphrase: str) -> str:
    """Encrypt a JSON-serialisable dict for export with AES-256-GCM.

    Wraps the payload in a versioned envelope so the import side knows
    exactly how to handle it. The envelope structure:

        {
            "version": 1,
            "exported_at": "2026-06-05T12:00:00",
            "salt": <hex>,
            "iv":   <hex>,
            "data": <hex-encrypted JSON>
        }

    Args:
        data:       Dict to encrypt (site credentials + API keys).
        passphrase: User-chosen passphrase — NOT stored anywhere.

    Returns:
        A JSON string (the envelope) safe to write to a file.
    """
    salt = os.urandom(16)
    key = _derive_export_key(passphrase, salt)

    payload = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")

    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted = aesgcm.encrypt(iv, payload, None)

    envelope = {
        "version": 1,
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "salt": salt.hex(),
        "iv": iv.hex(),
        "data": encrypted.hex(),
    }
    return json.dumps(envelope, indent=2)


def export_decrypt(envelope_json: str, passphrase: str) -> dict:
    """Decrypt a psamvault export envelope, returning the original data dict.

    Args:
        envelope_json: The JSON string produced by export_encrypt.
        passphrase:    The same passphrase used at export time.

    Returns:
        The decrypted data dict containing 'credentials' and/or 'api_keys'.

    Raises:
        cryptography.exceptions.InvalidTag: Wrong passphrase or tampered file.
        json.JSONDecodeError:               Malformed envelope.
    """
    envelope = json.loads(envelope_json)

    if envelope.get("version") != 1:
        raise ValueError(
            f"Unsupported export version: {envelope.get('version')}. "
            "This version of psamvault supports version 1 only."
        )

    salt = bytes.fromhex(envelope["salt"])
    iv = bytes.fromhex(envelope["iv"])
    encrypted = bytes.fromhex(envelope["data"])

    key = _derive_export_key(passphrase, salt)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(iv, encrypted, None)

    return json.loads(plaintext.decode("utf-8"))