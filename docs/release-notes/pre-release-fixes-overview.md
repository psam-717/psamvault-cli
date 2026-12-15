---
title: Pre-release fixes for 0.8.0
description: Plain-language notes for the five fixes found while checking main at c8a5968, with a link to each fix and its changelog, and the merge order.
order: 100
---

# Pre-release fixes for 0.8.0

These five fixes were found while checking `main` at `c8a5968`, before a 0.8.0 release. Each fix is its own draft pull request, and each has its own draft changelog pull request. Nothing here is merged. This page merges last.

## Recovery codes crash when the pepper is only in the keychain

Fix: [PR #111](https://github.com/psam-717/psamvault-cli/pull/111). Changelog: [PR #112](https://github.com/psam-717/psamvault-cli/pull/112).

After a normal `psamvault configure`, the pepper lives in the OS keychain and is not in the environment. `psamvault generate-codes` still wrote the allow audit row, then crashed with `PSAMVAULT_PEPPER is not set`. `psamvault recover` already loaded that pepper first. `generate-codes` now does the same load before it derives the master password, and an unconfigured machine is told to run `psamvault configure`. The reveal gate is unchanged.

## Conflict hints printed the braces

Fix: [PR #113](https://github.com/psam-717/psamvault-cli/pull/113). Changelog: [PR #114](https://github.com/psam-717/psamvault-cli/pull/114).

When `psamvault add` or `psamvault generate --save` finds the site already stored, the hint is supposed to name `psamvault update` and that site. It printed `psamvault update {site}` and `psamvault update {save}` because those two strings were missing the `f` prefix. Both hints are f-strings now, so the site you typed is the site the hint names. A scan of other non-f-strings with `{name}` placeholders found only URL templates in docstrings and a source probe in `scripts/docs-touch-check.py`. Those are not CLI output and were left as written.

## `policy mcp-use audit` did not record audit

Fix: [PR #115](https://github.com/psam-717/psamvault-cli/pull/115). Changelog: [PR #117](https://github.com/psam-717/psamvault-cli/pull/117).

A policy file with no `mcp_use` key still behaves as audit, and the CLI warns that a later release will treat that absence as enforce. Running `psamvault policy mcp-use audit` is how you keep today's mode on purpose. It printed `mcp_use is already audit.` and did not write the key, so the warning never went away. The command was comparing against the default instead of the key in the file. It now writes `"audit"` through `set_mcp_use` when the key is missing, after the same confirm as any other mode change. A file that already says `audit` still gets the "already audit" message and is not rewritten. An agent is still refused.

## The dashboard list said entries had no notes

Fix: [PR #116](https://github.com/psam-717/psamvault-cli/pull/116). Changelog: [PR #118](https://github.com/psam-717/psamvault-cli/pull/118).

The dashboard list showed `has_notes: false` for entries that have notes. `GET /vault` is a lightweight list and does not include the encrypted blob, and the flag was taken from a field that list does not send. The list now comes from one vault export and one API-key export. Those payloads include the ciphertext, so the flag is derived on this machine, and the browser response still has no notes text and no ciphertext. That is one call per collection, the same number as before, rather than one detail call per entry. The export also returns every row, so the dashboard list is no longer capped at the first 50 vault entries.

## Replacing recovery codes on the dashboard had the same pepper gap

Fix: [PR #120](https://github.com/psam-717/psamvault-cli/pull/120). Changelog: [PR #121](https://github.com/psam-717/psamvault-cli/pull/121).

`issue_recovery_codes` derived the master password without loading config. A normally started `pv dashboard` does not hit that gap: `dashboard.create_app()` calls `config.load_config()` before any route runs (`dashboard/__init__.py`), and `psamvault dashboard` is the only production caller of `create_app()`. PR #120 guards `issue_recovery_codes` itself, for a direct caller that never went through `create_app`, and for a dashboard process that is still running when the pepper is configured afterwards. It is not a fix for a crash on a live dashboard that was started after configure. An unconfigured machine is told to run `pv configure`. The reveal gate stays on the route that calls this function. This is independent of PR #111: that pull request changes the CLI command `generate-codes`, and this one changes the dashboard account flow. They do not edit the same lines.

## Merge sequence

Merge in this order. A local simulation that merged these branches, in this order, into a throwaway branch from `main` had no conflicts.

The five fix pull requests do not edit the same lines. #111, #113, #115, and #116 each change a different part of `docs/reference/commands.md` (`generate-codes`, `add` / `generate`, `policy mcp-use`, and `dashboard`). #116 and #120 both change `docs/guides/web-dashboard.md`: #116 edits the on-demand reveal bullet, and #120 edits the Recovery codes step. Those paragraphs do not overlap.

The five changelog pull requests all edit `CHANGELOG.unreleased.md`, and each one inserts its lines in the same three places. Ordering alone does not make five independent diffs apply. The later changelog branches were rebuilt as a stack, and each pull request still targets `main`:

- #112 is branched from `main` and adds only its three lines.
- #114 is #112 plus the three lines for #113.
- #117 is #114 plus the three lines for #115.
- #118 is #117 plus the three lines for #116.
- #121 is #118 plus the three lines for #120.

Until an earlier changelog merges, a later one's diff against `main` also shows the earlier entries, because those commits are in the branch. After you merge in the order below, each changelog merge adds only that pull request's commit. No rebase is required if you follow this order. Merging a later changelog before an earlier one also applies without a conflict, because the later branch already contains the earlier commits, and the earlier pull request then has nothing left to merge. Use the numbered order so each changelog pull request stays the entry for one fix.

1. [PR #111](https://github.com/psam-717/psamvault-cli/pull/111) — fix `generate-codes` pepper load
2. [PR #113](https://github.com/psam-717/psamvault-cli/pull/113) — fix conflict hints
3. [PR #115](https://github.com/psam-717/psamvault-cli/pull/115) — fix `policy mcp-use audit`
4. [PR #116](https://github.com/psam-717/psamvault-cli/pull/116) — fix dashboard `has_notes`
5. [PR #120](https://github.com/psam-717/psamvault-cli/pull/120) — fix dashboard recovery-code pepper load
6. [PR #112](https://github.com/psam-717/psamvault-cli/pull/112) — changelog for #111
7. [PR #114](https://github.com/psam-717/psamvault-cli/pull/114) — changelog for #113
8. [PR #117](https://github.com/psam-717/psamvault-cli/pull/117) — changelog for #115
9. [PR #118](https://github.com/psam-717/psamvault-cli/pull/118) — changelog for #116
10. [PR #121](https://github.com/psam-717/psamvault-cli/pull/121) — changelog for #120
11. [PR #119](https://github.com/psam-717/psamvault-cli/pull/119) — this overview, last
