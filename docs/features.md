---
title: Features
description: The feature map — what each psamvault capability is, when to reach for it, and where its full documentation lives.
order: 30
---

# Features

One paragraph per capability: **what it is** and **when you reach for it**, with a link to the guide or reference page that documents the detail.

## Vault credentials (site logins)

Store a site's username, password, optional notes and optional login URL, encrypted locally before they are sent to the server. Reach for `psamvault add` when you create an account somewhere, `psamvault get` when you need the password in front of you, and `psamvault update` / `psamvault delete` when the login changes or the account goes away. `psamvault list` and `psamvault site-list` show what exists without showing a password. Full detail: [Vault entry commands](reference/commands.md#vault-entry-commands).

## API keys

The same sealed storage, shaped for secrets that belong to a service rather than a person: a name, a service hint, the key value and optional notes. Reach for `psamvault ak-add` when you mint a token for a tool or a project, `psamvault ak-get` when you need to paste it once, and `psamvault ak-update` / `psamvault ak-delete` when a key is rotated or retired. Full detail: [API key commands](reference/commands.md#api-key-commands).

## Secure notes

Encrypted free text with a title and an optional category — for the things that are not a username/password pair: an SSH key, a Wi-Fi password, a set of recovery codes for something else. Note content is encrypted locally before being sent, and `psamvault note-list` shows titles and categories without decrypting anything. Reach for `psamvault note-add` when a secret has no site attached to it. Full detail: [Secure note commands](reference/commands.md#secure-note-commands).

## Search

`psamvault search <query>` looks across site credentials, API keys and notes, matching case-insensitively against the site/entry name, the username or service, and the notes. Matching entries are decrypted and filtered **locally** — passwords and API key values are never searched. No value is ever printed — a match names the command that reveals it (`get` / `ak-get` / `note-get`), so discovery and reveal stay separate. Reach for it when you remember the shape of an entry but not its exact name. Full detail: [Search](reference/commands.md#psamvault-search).

## Secure password generation

`psamvault generate` produces a cryptographically secure password using Python's `secrets` module. Each enabled class (upper, lower, digits, symbols) appears at least once. Symbols default to `!@^*()-_=+[]{}:,.`, which leaves out characters that break a shell word, a URL, or an HTML attribute; `--all-symbols` is the full punctuation set. `--save` writes the result straight into your vault and does not print it unless `--show` is passed. An agent that would see the password is refused before anything is generated or stored. Reach for it instead of inventing a password, and when you are setting up a new account and want the credential stored before you can forget it. Full detail: [Generate a secure password](reference/commands.md#psamvault-generate).

## Browser autofill

`psamvault open <site>` opens Chromium, navigates to the entry's stored login URL, and types your saved username and password into the login form. The browser stays open so you can handle 2FA or CAPTCHAs manually. If no login URL is stored, psamvault looks on the site for the sign-in form or a link to it. It types only on the entry's own site or the site of its saved login URL. Reach for it when typing a long password by hand is the annoying part. Requires the Chromium binary. After `pipx install psamvault`, `playwright` is not on `PATH` — run `"$(pipx environment --value PIPX_LOCAL_VENVS)/psamvault/bin/playwright" install chromium` (see [Installation](installation.md#browser-autofill-setup-one-time)). Full detail: [Open browser and autofill login](reference/commands.md#psamvault-open).

## Web dashboard

A local web dashboard, started with `pv dashboard`, for people who would rather not use the terminal. It manages passwords, API keys and secure notes, shows which agents are connected and whether they work (with psamvault-mcp 0.9.0 or later), sets what agents may do with everything or with one password or key, shows who used what, and handles the login password, recovery codes, backups and the vault key. It listens on `http://localhost:8500`. If that port is busy and you did not pass `--port`, it listens on a free port and prints that URL. `pv dashboard --port 8500` uses the port you named, and stops if it is already taken. The process opens the browser with a one-time token in the URL fragment. The page exchanges that token once for an HttpOnly, SameSite=Strict cookie. The cookie is a session id, not the vault key. Sign in, sign out, a forgotten password (one recovery code), and a new-machine restore (backup passphrase or kit file) are on the page. The password is posted only to this computer. The vault key stays in the local server and the OS keychain. Switching tabs and searching does not call the API. Passwords, API keys, notes, and a freshly generated set of recovery codes are revealed on demand, through the same reveal gate as the terminal, for the process that started the dashboard. A restore on the page that asks for new codes is gated before it starts. A list or a detail response says whether notes exist (`has_notes`) and does not include the text. Saving an entry before that reveal leaves the stored notes as they are. If the login ends, the sign-in page comes back. Reach for it when you want to see and edit the whole vault at once instead of one `get` at a time. Full detail: [Web dashboard](guides/web-dashboard.md).

## Recovery codes

Eight one-time codes you generate while logged in, each of which encrypts your VEK. One code resets your login password without losing your vault data; running `psamvault generate-codes` replaces all existing codes. That command is gated before it asks for your password, so a program is refused and the old codes stay. Reach for recovery codes the moment you are locked out by a forgotten login password — and generate a fresh set today, before that happens. Full detail: [Recovery code commands](reference/commands.md#recovery-code-commands).

## Backup and recovery

A backup here backs up the **key**, not the data: your entries live on the server, encrypted under a key that stays the same until you replace it with `psamvault rotate-key`. `psamvault backup create` stores a passphrase-protected copy of that key in two independent places — a server-side slot and a portable kit file. Reach for it before you lose a machine, and verify it while you still have one. Full detail: [Backup and recovery](guides/backup-and-recovery.md).

## Export and import (a data dump)

`psamvault export` writes an encrypted copy of **the entries themselves** to your Desktop; `psamvault import` re-encrypts them with your current VEK and stores them on the server. This is the artifact that survives server-side data loss, a deleted account, a provider exit, a migration or a handoff — the non-overlapping disaster that a key backup does not cover. Reach for it when the *data* is what is at risk, not your access to it. Full detail: [Export and import](reference/commands.md#export-and-import).

## The agent reveal guardrail

The commands that can print a secret are `get`, `ak-get`, `note-get`, `export --plaintext` (plus `--copy` on any of them), `generate` when it prints, `generate-codes`, and `restore` when it offers recovery codes. Each one classifies its caller first and refuses when the caller is a program, with the capability alternatives printed and an audit row recorded. `generate --save` without `--show` does not print and is not gated. `restore --no-codes` does not print codes and is not gated. Reach for `psamvault approve <entry> --for-agent` when an agent genuinely needs one secret printed once. Full detail: [The agent reveal guardrail](guides/agent-reveal-guardrail.md).

## Destination allow list

psamvault-mcp sends a stored secret only to that entry's own site or service, plus hosts a human has listed under `entries.<name>.allow_hosts` in `policy.json`. Reach for `psamvault policy allow-host` when the MCP refused a destination and you want to allow it, `psamvault policy remove-host` when that destination should stop, and `psamvault policy hosts` to see the list. Granting and removing need your terminal or the dashboard; an agent may list and may not grant. This is not `allow_entries`, and it does not print the secret. Full detail: [Destination allow list](reference/commands.md#destination-allow-list) and [policy.json](reference/configuration.md#policyjson).

## MCP tool allow list

`allow_hosts` is where a secret may be sent. `entries.<name>.allow_tools` is which MCP tool may use it (`use_credential`, `run_with_credential`, `browser_login`, the two export tools, `verify_api_key`). Reach for `psamvault policy allow-tool` to add one, `psamvault policy remove-tool` to take it back, and `psamvault policy tools` to see the list. `psamvault policy ask-each-time` stores a per-entry flag so a later MCP question can ask before each use once `mcp_use` is `enforce`. `audit` and `off` do not ask. `psamvault policy mcp-use enforce` refuses every tool you have not listed, and `audit` refuses none. With neither set, psamvault-mcp 0.7.0 and later allow only `use_credential`, `browser_login` and `verify_api_key`, and earlier versions act like `audit`. `psamvault policy allow-path` lists a file the export tools may write a key into, and `psamvault policy allow-shell` says whether `run_with_credential` may use pipes and `&&`. Granting and the mode change need your terminal, or the dashboard's [Agent permissions](guides/web-dashboard.md#agent-permissions) page. An agent may list. This does not print the secret. Full detail: [MCP tool allow list](reference/commands.md#mcp-tool-allow-list).

## Typed errors and verbose diagnostics

Failures are typed (`PsamVaultError`, `SessionExpiredError`) and printed as a message plus a hint rather than a traceback, so a network failure, an expired session and a wrong passphrase each say what they are and what to do next. Reach for the global `--verbose` / `-v` flag when you need the underlying error detail. Full detail: [Global options](reference/commands.md#global-options).

## Safe upgrades

`psamvault upgrade` detects whether you are on a pipx install, a `uv tool` install or a source checkout and takes the matching path. On the source track it snapshots your `~/.psamvault` state first, stashes local changes, pulls, restores the stash — leaving it parked with instructions if it conflicts — then reinstalls and smoke-tests the result. Reach for it when a new version is out; the changelog for any new versions is shown automatically on the next command you run. Full detail: [Upgrading](guides/upgrading.md).

## Changelog

`psamvault changelog` shows what changed between versions — the latest version only, the full history, or a specific version. Reach for it after an upgrade, or before one, to see what you are getting. Full detail: [Maintenance and upgrade commands](reference/commands.md#maintenance-and-upgrade-commands).

## Command groups

Every command is available at the root level and also under grouped sub-commands (`psamvault auth login`, `psamvault vault add`, …). Reach for the grouped form to discover what a command family contains. Full detail: [Command groups](reference/commands.md#command-groups).
