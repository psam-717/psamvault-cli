"""A small psamvault server in memory, for tests that sign in, restore or store entries.

It checks what the real one checks (the secret's version, the hashes, who owns what) and keeps
every request, so a test can say what reached the server. The backend repository runs the real CLI
against the real server. This one is for speed.
"""

from __future__ import annotations

import base64
import json
import uuid
from urllib.parse import unquote, urlparse

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

import crypto
import crypto_v2

STAMP = "2026-12-24T10:00:00+00:00"
KINDS = {"vault": "site_name", "apikeys": "name", "notes": "title"}


def jwt(user_id: str, serial: int = 0) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claims = {"sub": user_id, "type": "access", "exp": 4102444800, "n": serial}
    return f"{part({'alg': 'HS256'})}.{part(claims)}.sig"


def _hash_matches(stored: str, secret: str) -> bool:
    try:
        return PasswordHasher().verify(stored, secret)
    except VerifyMismatchError:
        return False


class FakeServer:
    def __init__(self):
        self.users: dict[str, dict] = {}
        self.requests: list[tuple[str, str, dict]] = []
        self.fail: dict[str, httpx.Response | Exception] = {}
        self._serial = 0
        self._refresh: dict[str, tuple[dict, str]] = {}  # each works once

    # ── arranging ─────────────────────────────────────────────────────────────

    def add_user(self, username, password, *, version, vek=None, salt="ab" * 32) -> dict:
        vek = vek or bytes(range(32))
        if version == 2:
            keys = crypto_v2.login_keys(password, salt)
            secret, (wrapped, iv) = keys.auth, crypto_v2.wrap_vek(keys.wrap, vek)
        else:
            secret = crypto.derive_master_password(password)
            wrapped, iv = crypto.encrypt_vek(bytes(crypto.derive_key(secret, salt)), vek)
        user = {
            "id": str(uuid.uuid4()), "username": username, "version": version, "salt": salt,
            "secret": secret, "encrypted_vek": wrapped, "vek_iv": iv, "tokens": set(),
            "codes": [], "slots": [], "vault": {}, "apikeys": {}, "notes": {},
        }
        self.users[username] = user
        return user

    def add_old_slot(self, user, passphrase, vek=None) -> dict:
        wrapped, iv, salt = crypto.wrap_vek_with_passphrase(passphrase, vek or bytes(range(32)))
        slot = {
            "slot_id": str(uuid.uuid4()), "version": 1, "hash": crypto.hash_passphrase(passphrase),
            "wrapped_vek": wrapped, "iv": iv, "kdf_salt": salt, "revoked": False,
        }
        user["slots"].append(slot)
        return slot

    def add_slot(self, user, passphrase, vek=None) -> dict:
        keys = crypto_v2.backup_keys(passphrase, user["salt"])
        wrapped, iv = crypto_v2.wrap_vek(keys.wrap, vek or bytes(range(32)))
        slot = {
            "slot_id": str(uuid.uuid4()), "version": 2, "hash": crypto.hash_passphrase(keys.auth),
            "wrapped_vek": wrapped, "iv": iv, "kdf_salt": user["salt"], "revoked": False,
        }
        user["slots"].append(slot)
        return slot

    def add_old_codes(self, user, codes, vek=None) -> None:
        for code in codes:
            wrapped, iv, salt = crypto.encrypt_master_with_code(code, (vek or bytes(range(32))).hex())
            user["codes"].append({
                "version": 1, "hash": crypto.hash_recovery_code(code), "encrypted_master": wrapped,
                "iv": iv, "kdf_salt": salt, "used": False,
            })

    def add_old_entry(self, user, site, username, password, vek=None, login_url=None) -> dict:
        blob, iv = crypto.encrypt_credentials(vek or bytes(range(32)), username, password)
        return self._store(user, "vault", site, {
            "encrypted_blob": blob, "iv": iv, "login_url": login_url
        })

    def _store(self, user, kind, name, body, row=None) -> dict:
        row = row if row is not None else {
            "id": body.get("id") or str(uuid.uuid4()), "created_at": STAMP, "login_url": None,
            "username_hint": None, "service_hint": None, "category": None,
        }
        given = {key: value for key, value in body.items() if value is not None}
        row.update(given, updated_at=STAMP)
        if "encrypted_blob" in body:
            row["format_version"] = body.get("format_version", 1)
        row[KINDS[kind]] = name
        user[kind][name] = row
        return row

    # ── reading back ──────────────────────────────────────────────────────────

    def bodies(self, path_end: str) -> list[dict]:
        return [body for _method, path, body in self.requests if path.endswith(path_end)]

    def everything_sent(self) -> str:
        return json.dumps(self.requests)

    # ── answering ─────────────────────────────────────────────────────────────

    def handle(self, method: str, url: str, **kwargs) -> httpx.Response:
        path, body = unquote(urlparse(url).path), kwargs.get("json") or {}
        self.requests.append((method, path, body))
        if path in self.fail:
            failure = self.fail[path]
            if isinstance(failure, Exception):
                raise failure
            return failure
        token = (kwargs.get("headers") or {}).get("Authorization", "").removeprefix("Bearer ")
        try:
            answer = self._route(method, path, body, token)
        except _Refused as refused:
            return httpx.Response(refused.status, json={"detail": refused.detail})
        return httpx.Response(200, json=answer)

    def _session(self, user) -> dict:
        self._serial += 1
        token = jwt(user["id"], self._serial)
        user["tokens"].add(token)
        self._refresh[f"refresh-{self._serial}"] = (user, token)
        return {
            "access_token": token, "refresh_token": f"refresh-{self._serial}",
            "token_type": "bearer", "kdf_salt": user["salt"],
            "encrypted_vek": user["encrypted_vek"], "vek_iv": user["vek_iv"],
            "has_recovery_codes": any(not code["used"] for code in user["codes"]),
            "user_id": user["id"], "auth_version": user["version"],
            "old_backup_slots": sum(
                user["version"] == 2 and slot["version"] == 1 and not slot["revoked"]
                for slot in user["slots"]
            ),
        }

    def _end_sessions(self, user) -> None:
        user["tokens"] = set()
        self._refresh = {k: v for k, v in self._refresh.items() if v[0] is not user}

    def _confirm(self, user, body) -> None:
        if user["version"] == 2 and body.get("auth_key") != user["secret"]:
            raise _Refused(403, "That login password is not correct")

    def _open(self, items, body, old_field, status):
        secret, version = (body["auth"], 2) if "auth" in body else (body[old_field], 1)
        for item in items:
            live = not item.get("used") and not item.get("revoked")
            if live and item["version"] == version and _hash_matches(item["hash"], secret):
                return item
        raise _Refused(status, "No match")

    def _new_login(self, user, body) -> None:
        if "new_auth_key" not in body:
            raise _Refused(409, "Upgrade psamvault")
        if user["version"] == 1:
            user["codes"] = [code for code in user["codes"] if code["version"] == 2]
        user.update(
            version=2, secret=body["new_auth_key"], encrypted_vek=body["new_encrypted_vek"],
            vek_iv=body["new_vek_iv"],
        )
        self._end_sessions(user)

    def _route(self, method, path, body, token) -> dict | list:
        user = self.users.get(body.get("username", ""))
        if path == "/auth/signup":
            user = self.users[body["username"]] = {
                "id": str(uuid.uuid4()), "username": body["username"], "version": 2,
                "salt": body["kdf_salt"], "secret": body["auth_key"], "tokens": set(),
                "encrypted_vek": body["encrypted_vek"], "vek_iv": body["vek_iv"],
                "codes": [], "slots": [], "vault": {}, "apikeys": {}, "notes": {},
            }
            return {"user_id": user["id"], "username": user["username"], "kdf_salt": user["salt"]}
        if path == "/auth/prelogin":
            if user is None:
                return {"kdf_salt": "cd" * 32, "auth_version": 2}
            return {"kdf_salt": user["salt"], "auth_version": user["version"]}
        if path == "/auth/login":
            field = "auth_key" if user and user["version"] == 2 else "login_password"
            if user is None or body.get(field) != user["secret"]:
                raise _Refused(401, "Invalid username or password")
            return self._session(user)
        if path in ("/auth/recovery/recover", "/auth/recovery/reset-password"):
            code = self._open(user["codes"] if user else [], body, "recovery_code", 404)
            if path.endswith("/recover"):
                return {
                    "encrypted_master": code["encrypted_master"], "iv": code["iv"],
                    "kdf_salt": user["salt"], "code_kdf_salt": code["kdf_salt"],
                }
            code["used"] = True
            self._new_login(user, body)
            left = sum(not code["used"] for code in user["codes"])
            return {"detail": "Password reset successfully", "remaining_codes": left}
        if path in ("/auth/key-envelope/begin", "/auth/key-envelope/restore"):
            slot = self._open(user["slots"] if user else [], body, "passphrase", 401)
            if path.endswith("/begin"):
                return {
                    name: slot[name] for name in ("slot_id", "wrapped_vek", "iv", "kdf_salt")
                } | {"account_kdf_salt": user["salt"]}
            self._new_login(user, body)
            return {"detail": "ok", "slot_id": slot["slot_id"], "active_slots": 1}
        if path == "/auth/key-envelope/validate":
            for owner in self.users.values():
                for slot in owner["slots"]:
                    if slot["slot_id"] == body["slot_id"]:
                        return {"exists": True, "revoked": slot["revoked"], "kind": "passphrase"}
            return {"exists": False, "revoked": False}

        if path == "/auth/refresh":
            if body["refresh_token"] not in self._refresh:
                raise _Refused(401, "Invalid refresh token")
            user, old = self._refresh.pop(body["refresh_token"])
            user["tokens"].discard(old)
            return self._session(user)

        user = next((owner for owner in self.users.values() if token in owner["tokens"]), None)
        if user is None:
            raise _Refused(401, "Could not validate credentials")
        return self._signed_in(user, method, path, body, token)

    def _signed_in(self, user, method, path, body, token) -> dict | list:
        if path == "/auth/me":
            return {"user_id": user["id"], "username": user["username"], "email": "a@example.com"}
        if path == "/auth/logout":
            user["tokens"].discard(token)
            return {"detail": "ok"}
        if path == "/auth/upgrade":
            if user["version"] != 1:
                raise _Refused(409, "This account is already upgraded")
            if body["login_password"] != user["secret"]:
                raise _Refused(401, "Invalid username or password")
            user.update(
                version=2, secret=body["auth_key"], encrypted_vek=body["encrypted_vek"],
                vek_iv=body["vek_iv"], codes=[],
            )
            self._end_sessions(user)
            return self._session(user)
        if path == "/auth/rotate-key":
            return self._rotate_key(user, body)
        if path == "/auth/change-password":
            self._confirm(user, body)
            self._new_login(user, body)
            return self._session(user)
        if path == "/auth/recovery/remaining":
            return {"detail": "", "remaining_codes": sum(not code["used"] for code in user["codes"])}
        if path == "/auth/recovery/generate":
            self._confirm(user, body)
            user["codes"] = [
                {
                    "version": user["version"], "hash": code["code_hash"], "used": False,
                    "encrypted_master": code["encrypted_master"], "iv": code["iv"],
                    "kdf_salt": code.get("kdf_salt") or user["salt"],
                }
                for code in body["codes"]
            ]
            return {"detail": "ok", "remaining_codes": len(user["codes"])}
        if path in ("/auth/key-envelope/create", "/auth/key-envelope/rotate"):
            self._confirm(user, body)
            retired = 0
            if path.endswith("/rotate"):
                for slot in user["slots"]:
                    retired += not slot["revoked"]
                    slot["revoked"] = True
            slot = {
                "slot_id": str(uuid.uuid4()), "version": user["version"], "revoked": False,
                "hash": body["passphrase_hash"], "wrapped_vek": body["wrapped_vek"],
                "iv": body["iv"], "kdf_salt": body.get("kdf_salt") or user["salt"],
            }
            user["slots"].append(slot)
            return {
                "detail": "ok", "slot_id": slot["slot_id"], "kind": "passphrase",
                "created_at": STAMP, "active_slots": 1, "revoked_slots": retired,
            }
        if path == "/auth/key-envelope/revoke":
            self._confirm(user, body)
            for slot in user["slots"]:
                if slot["slot_id"] == body["slot_id"]:
                    slot["revoked"] = True
                    return {"detail": "ok", "slot_id": slot["slot_id"], "active_slots": 0}
            raise _Refused(404, "No such backup slot")
        if path == "/auth/key-envelope/status":
            slots = [
                {
                    "slot_id": slot["slot_id"], "kind": "passphrase", "created_at": STAMP,
                    "last_verified_at": None, "revoked": slot["revoked"],
                    "needs_rotation": slot["version"] == 1 and user["version"] == 2 and not slot["revoked"],
                }
                for slot in user["slots"]
            ]
            return {"active_slots": sum(not slot["revoked"] for slot in slots), "slots": slots}
        if (method, path) == ("POST", "/auth/account/delete"):
            self._confirm(user, body)
            del self.users[user["username"]]
            return {"detail": "deleted"}
        return self._entries(user, method, path, body)

    def _rotate_key(self, user, body) -> dict:
        self._confirm(user, body)
        for kind, sent in (("vault", "vault"), ("apikeys", "api_keys"), ("notes", "notes")):
            here = {row["id"]: row["iv"] for row in user[kind].values()}
            if {entry["id"]: entry["old_iv"] for entry in body[sent]} != here:
                raise _Refused(409, "The vault changed. Nothing was changed. Try again")
        for kind, sent in (("vault", "vault"), ("apikeys", "api_keys"), ("notes", "notes")):
            new = {entry["id"]: entry for entry in body[sent]}
            for row in user[kind].values():
                entry = new[row["id"]]
                row.update(
                    encrypted_blob=entry["encrypted_blob"], iv=entry["iv"], format_version=2
                )
        user["codes"] = [
            {
                "version": 2, "hash": code["code_hash"], "used": False, "kdf_salt": user["salt"],
                "encrypted_master": code["encrypted_master"], "iv": code["iv"],
            }
            for code in body["recovery_codes"]
        ]
        retired = 0
        for slot in user["slots"]:
            retired += not slot["revoked"]
            slot["revoked"] = True
        slot = {
            "slot_id": str(uuid.uuid4()), "version": 2, "revoked": False,
            "hash": body["envelope"]["passphrase_hash"], "kdf_salt": user["salt"],
            "wrapped_vek": body["envelope"]["wrapped_vek"], "iv": body["envelope"]["iv"],
        }
        user["slots"].append(slot)
        user.update(
            encrypted_vek=body["new_encrypted_vek"], vek_iv=body["new_vek_iv"]
        )
        self._end_sessions(user)
        return self._session(user) | {"slot_id": slot["slot_id"], "revoked_slots": retired}

    def _entries(self, user, method, path, body) -> dict | list:
        _, kind, *rest = path.split("/", 2)
        rows, name = user[kind], (rest[0].lower() if rest else None)
        if name == "export/all":
            return [dict(row) for row in rows.values()]
        if method == "POST":
            name = body[KINDS[kind]].strip().lower()
            if name in rows:
                raise _Refused(409, "already exists")
            return self._store(user, kind, name, body)
        if name is None:
            hidden = ("encrypted_blob", "iv", "format_version")
            light = [{k: v for k, v in row.items() if k not in hidden} for row in rows.values()]
            return {"entries": light, "total": len(light)}
        if name not in rows:
            raise _Refused(404, f"No entry found for '{name}'")
        if method == "PUT":
            row = rows[name]
            if body.get("id") not in (None, row["id"]):
                raise _Refused(409, "That entry was replaced since it was read. Try again")
            del rows[name]
            return self._store(user, kind, (body.get(KINDS[kind]) or name).lower(), body, row)
        if method == "DELETE":
            del rows[name]
            return {"detail": "deleted"}
        return dict(rows[name])


class _Refused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail
