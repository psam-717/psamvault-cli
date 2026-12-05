---
title: Pre-release fixes for 0.8.0
description: Plain-language notes for the four fixes found while checking main at c8a5968, with a link to each fix and its changelog.
order: 100
---

# Pre-release fixes for 0.8.0

These four fixes were found while checking `main` at `c8a5968`, before a 0.8.0 release. Each fix is its own draft pull request, and each has its own draft changelog pull request. Nothing here is merged.

The changelog pull requests all edit `CHANGELOG.unreleased.md` from the same base, so merge them one at a time.

## Recovery codes crash when the pepper is only in the keychain

Fix: [PR #111](https://github.com/psam-717/psamvault-cli/pull/111). Changelog: [PR #112](https://github.com/psam-717/psamvault-cli/pull/112).

After a normal `psamvault configure`, the pepper lives in the OS keychain and is not in the environment. `psamvault generate-codes` still wrote the allow audit row, then crashed with `PSAMVAULT_PEPPER is not set`. `psamvault recover` already loaded that pepper first. `generate-codes` now does the same load before it derives the master password, and an unconfigured machine is told to run `psamvault configure`. The reveal gate is unchanged.

`account_flows.issue_recovery_codes` has the same gap and was not changed. The dashboard loads config at startup, so the page path is covered. A caller that has not loaded config would still hit that error.

## Conflict hints printed the braces

Fix: [PR #113](https://github.com/psam-717/psamvault-cli/pull/113). Changelog: [PR #114](https://github.com/psam-717/psamvault-cli/pull/114).

When `psamvault add` or `psamvault generate --save` finds the site already stored, the hint is supposed to name `psamvault update` and that site. It printed `psamvault update {site}` and `psamvault update {save}` because those two strings were missing the `f` prefix. Both hints are f-strings now, so the site you typed is the site the hint names. A scan of other non-f-strings with `{name}` placeholders found only URL templates in docstrings and a source probe in `scripts/docs-touch-check.py`. Those are not CLI output and were left as written.

## `policy mcp-use audit` did not record audit

Fix: [PR #115](https://github.com/psam-717/psamvault-cli/pull/115). Changelog: [PR #117](https://github.com/psam-717/psamvault-cli/pull/117).

A policy file with no `mcp_use` key still behaves as audit, and the CLI warns that a later release will treat that absence as enforce. Running `psamvault policy mcp-use audit` is how you keep today's mode on purpose. It printed `mcp_use is already audit.` and did not write the key, so the warning never went away. The command was comparing against the default instead of the key in the file. It now writes `"audit"` through `set_mcp_use` when the key is missing, after the same confirm as any other mode change. A file that already says `audit` still gets the "already audit" message and is not rewritten. An agent is still refused.

## The dashboard list said entries had no notes

Fix: [PR #116](https://github.com/psam-717/psamvault-cli/pull/116). Changelog: [PR #118](https://github.com/psam-717/psamvault-cli/pull/118).

The dashboard list showed `has_notes: false` for entries that have notes. `GET /vault` is a lightweight list and does not include the encrypted blob, and the flag was taken from a field that list does not send. The list now comes from one vault export and one API-key export. Those payloads include the ciphertext, so the flag is derived on this machine, and the browser response still has no notes text and no ciphertext. That is one call per collection, the same number as before, rather than one detail call per entry. The export also returns every row, so the dashboard list is no longer capped at the first 50 vault entries.
