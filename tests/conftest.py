import os

# Set env vars before any CLI module is imported during test collection.
# load_public_config() only fills env vars that aren't already set, so these
# take precedence over anything in config.env. The null keyring is the CI
# backend: tests must not read or write the developer's OS keychain. A real
# install must not use it — it discards secrets, and configure refuses to
# pretend a pepper was saved.
os.environ.setdefault(
    "PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring"
)
os.environ.setdefault("PSAMVAULT_PEPPER", "a" * 64)
os.environ.setdefault("PSAMVAULT_API_URL", "https://test.example.com")

import httpx
import pytest

import ancestry
import api_client
import audit
import caller
import config
import keychain
import policy
import session
from errors import NetworkError
from tests.fake_server import FakeServer

# ── Shared constants ──────────────────────────────────────────────────────────

TEST_VEK = bytes(range(32))  # deterministic 32-byte key for crypto tests
TEST_ACCESS_TOKEN = "test_access_token"
TEST_REFRESH_TOKEN = "test_refresh_token"


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _reset_keychain_probe():
    """A cached Secret Service connection must not leak from one test into the next."""
    keychain.reset_probe_cache()
    config.reset_pepper_notice()
    api_client._last_renewal = None
    yield
    keychain.reset_probe_cache()
    config.reset_pepper_notice()


@pytest.fixture(autouse=True)
def _guardrail_safe_environment(monkeypatch, tmp_path):
    """Keep the reveal guardrail out of every test's way — and out of the real home.

    Two hazards, both silent if left alone:

    * this suite is often run FROM an agent shell (``AI_AGENT``/``HERMES_AGENT``
      set, and an ancestor under ``...\\hermes-agent\\venv``), which the real
      classifier correctly calls an agent — every reveal test would then be
      refused and every command test would go red for the wrong reason;
    * the policy file and the audit trail live under the user's real
      ``~/.psamvault``, so tests would append to the live audit log.

    Tests that exercise the guardrail itself opt back in explicitly — with
    ``PSAMVAULT_AGENT=1`` or an injected ancestry probe — so the real classifier,
    policy loader and gate all stay under test, just never by accident.
    """
    for name in (
        "PSAMVAULT_AGENT",
        "AI_AGENT",
        "HERMES_AGENT",
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "CI",
        "_HERMES_GATEWAY",
        "HERMES_DESKTOP",
        "TERMINAL_CWD",
        "TERMINAL_ENV",
    ):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setattr(
        caller, "_probe_ancestry", lambda: ancestry.AncestryResult(is_agent=False)
    )
    monkeypatch.setattr(policy, "POLICY_FILE", tmp_path / "policy.json")
    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit.jsonl")
    # Signing in writes this one, whichever way the test fakes the server.
    monkeypatch.setattr(session, "V2_ACCOUNTS_FILE", tmp_path / "v2_accounts.json")


@pytest.fixture
def fake_keychain(monkeypatch):
    """In-memory keychain, so token tests never touch the user's real one."""

    class _Errors:
        class PasswordDeleteError(Exception):
            pass

    class _Keychain:
        errors = _Errors

        def __init__(self):
            self.store: dict[tuple[str, str], str] = {}

        def get_password(self, service, key):
            return self.store.get((service, key))

        def set_password(self, service, key, value):
            self.store[(service, key)] = value

        def delete_password(self, service, key):
            if (service, key) not in self.store:
                raise self.errors.PasswordDeleteError(f"{key} not found")
            del self.store[(service, key)]

    keychain = _Keychain()
    monkeypatch.setattr(session, "keyring", keychain)
    return keychain


@pytest.fixture
def server(monkeypatch, tmp_path, fake_keychain):
    """An in-memory server behind ``api_client``, and an empty keychain and home for the session."""
    fake = FakeServer()

    def request(method, url, **kwargs):
        try:
            return fake.handle(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise NetworkError("Could not reach the psamvault server") from exc

    monkeypatch.setattr(api_client, "_request", request)
    monkeypatch.setattr(session, "SESSION_FILE", tmp_path / "session.json")
    return fake


@pytest.fixture
def vek():
    """Deterministic 32-byte Vault Encryption Key for use in crypto tests."""
    return TEST_VEK


@pytest.fixture
def sample_creds():
    return {"username": "alice@example.com", "password": "s3cr3t", "notes": ""}


@pytest.fixture
def mock_session():
    """Fake session dict that mirrors what load_session() returns."""
    return {
        "access_token": TEST_ACCESS_TOKEN,
        "refresh_token": TEST_REFRESH_TOKEN,
        "kdf_salt": "aa" * 32,
        "vek": TEST_VEK.hex(),
        "encrypted_vek": "bb" * 44,
        "vek_iv": "cc" * 12,
    }
