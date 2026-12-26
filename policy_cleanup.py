"""Take a deleted entry's rules out of policy.json.

Rules are kept by name. Left behind, they would apply to the next entry saved
under that name, without a human allowing anything.
"""
from __future__ import annotations

import api_client
import audit
import caller
import policy
import session


def _still_stored(name: str) -> bool:
    """Is another site or API key saved under this name? The rules of both share one place."""
    current = session.load_session()
    tokens = {"access_token": current["access_token"], "refresh_token": current["refresh_token"]}
    sites = api_client.export_vault(**tokens)  # the plain list stops at 50 sites
    # The first call may have rotated the tokens.
    current = session.load_session()
    tokens = {"access_token": current["access_token"], "refresh_token": current["refresh_token"]}
    keys = api_client.list_api_key_entries(**tokens).get("entries") or []
    names = [row.get("site_name") for row in sites] + [row.get("name") for row in keys]
    wanted = name.strip().casefold()
    return any(isinstance(item, str) and item.strip().casefold() == wanted for item in names)


def after_delete(name: str, command: str) -> str | None:
    """Call once the entry is gone from the vault. Returns a line for the user, or None.

    Never raises: the entry is already deleted.
    """
    try:
        if not policy.names_entry(policy.read_document(), name):
            return None
        try:
            shared = _still_stored(name)
        except (Exception, SystemExit):
            return (
                f"! The rules for '{name}' in policy.json were kept: psamvault could not check whether "
                "another entry has that name. See  psamvault policy tools"
            )
        if shared:
            return f"The rules for '{name}' in policy.json were kept: another entry has the same name."
        if not policy.forget_entry(name):
            return None
    except (policy.PolicyDocumentError, OSError) as exc:
        return f"! The rules for '{name}' in policy.json were not removed: {exc}"
    verdict = caller.classify()
    audit.record(
        command=command,
        decision=audit.DECISION_REVOKED,
        caller=verdict.verdict,
        entry=name,
        signals=list(verdict.signals),
        tty=verdict.tty,
        policy_mode=policy.load().reveal,
    )
    return f"The rules for '{name}' in policy.json were removed too."
