"""
Changelog for psamvault.

CHANGELOG maps version strings to a list of human-readable change entries.
Keep versions in descending order (newest first) so display loops are simple.
"""

import importlib.metadata
from typing import Optional

from session import get_last_seen_version, set_last_seen_version


CHANGELOG: dict[str, list[str]] = {
    "0.10.3": [
        "New:   `psamvault open` and Open and sign in start the Chrome or Edge you already have, so most computers",
        "       need no browser download. Your own profile is not used. `--browser` or PSAMVAULT_BROWSER picks one:",
        "       auto, chrome, msedge or chromium",
        "New:   `psamvault browser install` downloads a browser for psamvault when you have neither. It leaves the",
        "       browsers of other programs alone",
        "New:   if you have used `psamvault open` before, `psamvault upgrade` checks that a browser still starts,",
        "       and downloads one when none is installed. `--no-browser` skips this",
        "Fixed: a browser that is installed but can't start now gives its own error, instead of the advice to",
        "       install it",
    ],
    "0.10.2": [
        "New:   the dashboard is rebuilt. `pv dashboard` has a side menu that folds, a dark theme by default, and",
        "       four sets of colours in Settings, each in dark and light",
        "New:   the dashboard does almost everything the terminal does: secure notes, one-time approvals, opening",
        "       a site and signing in, backups, replacing the vault key, encrypted export and import, and",
        "       creating an account. You can also change your login password there while signed in",
        "New:   Agent permissions sets what agents may do, for everything or for one password or key. Giving more",
        "       access asks for your login password. Taking it away does not, and can be undone. Allow all allows",
        "       the six actions, and does not change where a secret may be sent or whether you are asked",
        "New:   Connected agents lists the agents that use psamvault-mcp and says whether each one works. It needs",
        "       psamvault-mcp 0.9.0 or later, and a new session of each agent after that upgrade",
        "New:   Activity shows who used or changed what, and what was refused",
        "Changed: lists of passwords and API keys start with 5 rows, and See more shows the rest",
        "Fixed: `psamvault upgrade` right after a release could change nothing and ask for a manual reinstall. It",
        "       now tries again for a minute, and then says to run it again later",
        "Fixed: the dashboard could say your login had ended while it was fine: after an hour without use, or when",
        "       another psamvault had renewed the login or replaced the vault key",
        "Fixed: after `psamvault logout` in a terminal, an open dashboard kept working for up to an hour. It now",
        "       asks for a sign-in",
        "Fixed: `psamvault open` ended in a traceback when its browser was not installed, as after an update of",
        "       Playwright. It now gives the command to install it, and so does the dashboard",
        "Fixed: `psamvault open` and Open and sign in work on many more sites: a sign-in form on the home page, in a",
        "       pop-up, a new tab or a frame, pages that appear slowly, and pages with a cookie notice on top",
        "Fixed: `psamvault open` could say you were signed in after a refused password, or press Sign in with",
        "       Google instead of the form's own button. It now says what the site answered",
        "Fixed: `psamvault open` followed a sign-in link to any site and typed your password there. It now types only",
        "       on the entry's own site or the site of its saved login URL",
        "Fixed: an error from `psamvault open` could contain the password when a site blocked typing. Saved",
        "       browser sessions could be read by other users of the computer. Both are closed",
        "Note:  there is no 0.10.1 on PyPI. A problem was found while testing it",
    ],
    "0.10.0": [
        "New:   `psamvault rotate-key` replaces your vault key and re-encrypts every entry, all or nothing. Use it",
        "       when a kit file, a recovery code or a machine with your vault on it may be in the wrong hands.",
        "       Every old copy of the key stops working. You get a new kit file and 8 new recovery codes, and",
        "       your other machines need `psamvault login`. `--dry-run` checks every entry and changes nothing",
        "Note:  if your account was made before 0.9, running it once also makes useless whatever the server or",
        "       its traffic gave away before the move. It needs the current server",
    ],
    "0.9.0": [
        "New:   what you send to log in, use a recovery code or restore from a backup can no longer open your",
        "       vault. Your account moves over at your next `psamvault login`. Upgrade every machine to 0.9 and",
        "       psamvault-mcp to 0.8 first: the account then refuses older versions, with a message that says so",
        "New:   an entry is bound to your account, its name and its id, and its login URL is sealed inside. A",
        "       server that answers with another entry is caught instead of believed",
        "Changed: the move signs out your other machines and deletes your old recovery codes. `login` offers",
        "       to make new ones. New codes are longer: 26 letters and digits",
        "Changed: replace a backup made before 0.9 with `psamvault backup rotate` and a new passphrase. The old",
        "       one still works with `psamvault restore --old-backup`, which sends its passphrase to the server",
        "Changed: `backup create`, `rotate` and `revoke`, and deleting the account, ask for your login password",
        "Changed: usernames in `list`, `site-list` and the dashboard are read from the encrypted entry. The CLI",
        "       no longer sends or reads the readable copy the server kept",
        "Fixed: `psamvault list` and `site-list` show every site. They stopped at 50",
        "Fixed: `export` and `uninstall` name the entries they could not decrypt instead of skipping them",
    ],
    "0.8.5": [
        "Fixed: deleting a site or an API key now also removes its rules from policy.json: its tools, hosts,",
        "       ask-each-time, own mode and reveal permission. They used to stay, and applied to the next",
        "       entry saved under that name. Rules are kept when another entry still has the name",
    ],
    "0.8.4": [
        "Fixed: on Windows, a command that prints a symbol such as `→` or `✓` stopped with a",
        "       UnicodeEncodeError when an agent, a pipe or a file read its output. Such output is now always",
        "       UTF-8. A terminal is not affected",
    ],
    "0.8.3": [
        "New:   `psamvault policy mode enforce <entry>` gives 1 to 3 entries their own mode, while the",
        "       rest of the vault keeps following `psamvault policy mcp-use`. `inherit` removes it again.",
        "       It needs psamvault-mcp 0.7.0 or later. Earlier versions ignore a mode set for one entry",
        "Changed: `psamvault policy` groups its commands by what they control, one per line. `mcp-use`, `tools`,",
        "       `hosts`, `paths` and `allow-shell` show the current state first, then what it means, then the",
        "       commands that change it",
    ],
    "0.8.2": [
        "New:   `psamvault policy allow-path`, `remove-path` and `paths` manage the files the MCP export tools",
        "       may write a key into, besides the agent host's own. psamvault-mcp 0.6.0 warns about any other",
        "       file an agent names, and 0.7.0 refuses it. A folder is refused, and so is a psamvault file",
        "New:   `psamvault policy allow-shell on` lets `run_with_credential` use a pipe, `&&`, a redirect or",
        "       `$(...)`. psamvault-mcp 0.7.0 starts programs without a shell while this is off. It covers",
        "       every entry",
        "Changed: `psamvault policy tools` and `psamvault policy mcp-use` say what an unset mode means for each",
        "       psamvault-mcp version. From 0.7.0 only `use_credential`, `browser_login` and `verify_api_key`",
        "       may use an entry that lists no tool. `psamvault policy mcp-use audit` keeps every tool allowed",
        "Fixed: `psamvault uninstall` left secure notes out of its backup file, so deleting the account in the",
        "       same step lost them. They are in the file now, and `psamvault import` puts them back. It also",
        "       stops when API keys or notes cannot be fetched, and names entries it cannot decrypt",
        "Note:  the new grants need a real terminal, are refused for an agent and write an audit row, like",
        "       `allow-host` and `allow-tool`. Update to this version before psamvault-mcp 0.6.0",
    ],
    "0.8.1": [
        "Fixed: `psamvault ak-add` and `psamvault ak-update` no longer send the note in plaintext. It was",
        "       already inside the encrypted entry, and 0.5.5 to 0.8.0 also sent a readable copy that the server",
        "       stored. Updating the CLI stops new copies; it does not remove the ones already stored",
        "Fixed: `psamvault ak-list` and `psamvault list` read notes from the encrypted entry, decrypted on this",
        "       machine, so an old note no longer shows after it was edited in the dashboard. A row that cannot",
        "       be decrypted shows `(could not decrypt)` instead of its note",
        "Changed: psamvault-mcp still reads notes from the server's readable copy, so `list_api_keys` shows an",
        "       agent no note for a key added with this version, and the previous note for one updated with it.",
        "       Key names and values are not affected",
        "Tests: the add and update request bodies have no `notes` field and do not contain the note text; the",
        "       lists show the note from the encrypted entry, ignore a readable copy the server still has, and",
        "       never print a key value",
        "Docs:  SECURITY.md says what the server receives, not only what it stores: logging in, using a recovery",
        "       code and restoring from a backup passphrase each send a value that could open that vault, and",
        "       entry labels such as site names and usernames are stored in plaintext. The README, overview,",
        "       backup guide and command reference match it",
    ],
    "0.8.0": [
        "New:   `psamvault generate --save` stores the password and does not print it; `--show` prints it as well.",
        "       A bare `generate` still prints for a human at the terminal. Printing is gated: an agent running",
        "       `generate` without `--save`, or with `--save --show`, is refused before a password is drawn or stored",
        "       (the refusal is an audit row); `--save` without `--show` is allowed. Every enabled class appears at",
        "       least once, length is 8 to 128, and `--no-upper` / `--no-lower` sit beside `--no-digits` /",
        "       `--no-symbols` (all four disabled is refused). Default symbols leave out shell/URL/HTML breakers;",
        "       `--all-symbols` opts into the full punctuation set",
        "New:   `psamvault policy allow-tool`, `remove-tool`, `tools`, `ask-each-time` and `mcp-use` manage the",
        "       MCP tool list and rollout mode in `~/.psamvault/policy.json`. A missing `mcp_use` still means",
        "       `audit` and prints the future-enforce notice; an explicit `audit` silences it. Grants, removals,",
        "       the flag and mode sets are refused for an agent and need a real terminal; listing and showing the",
        "       mode are allowed. Every change writes an audit row and never prints a secret",
        "New:   `psamvault policy allow-host`, `remove-host` and `hosts` manage per-entry destination hosts in",
        "       `policy.json`: names are normalised (case, trailing dot, IDNA), and schemes, paths, ports, IP",
        "       literals, unsafe wildcards, internal names and bare public suffixes are refused. Bad file entries",
        "       are warned about without rewriting the file. Grants and removals are refused for an agent, need",
        "       a terminal and are audited; `allow_entries` remains the reveal list",
        "New:   `pv dashboard --port` selects the listen port. The default is 8500 and moves to a free port",
        "       when busy if `--port` was omitted; an explicit busy port stops and names it. The Origin",
        "       allow-list uses the port actually bound",
        "Fixed: `psamvault generate-codes` loads this machine's pepper from the OS keychain after the reveal",
        "       gate and before the prompts, matching `recover`; an unconfigured machine is told to run",
        "       `configure` and is not asked for a password. Recovery codes and coded restores are gated before",
        "       prompts or account changes (dashboard routes too); no approval token covers them and",
        "       `restore --no-codes` is not gated. `issue_recovery_codes` also loads the keychain pepper for",
        "       direct callers or a pepper configured after startup",
        "Fixed: `psamvault policy mcp-use audit` writes \"audit\" when `mcp_use` is absent, after confirmation;",
        "       an existing `audit` is left untouched and reports already audit. An agent is still refused. MCP",
        "       tool entries now match the way `allow_hosts` matches names: `project/.env/KEY` uses the key",
        "       `KEY`, and several matching keys contribute their tool lists",
        "Fixed: a duplicate `psamvault add` or `psamvault generate --save` prints `psamvault update` plus the",
        "       site name instead of literal `{site}` / `{save}` placeholders",
        "Fixed: the dashboard list derives `has_notes` from one vault export and one API-key export instead of",
        "       the lightweight list (which carries no ciphertext), so entries with notes show the flag; the",
        "       browser response still has no notes text or ciphertext, and the list is no longer capped at 50",
        "       vault entries",
        "Fixed: the dashboard puts a one-time launch token in the URL fragment and exchanges it for an",
        "       HttpOnly, SameSite=Strict cookie; every `/api` route requires the cookie and the dashboard",
        "       Origin. Password/API-key reveals and notes are separate gated routes that audit allow and deny;",
        "       list and detail GETs return `has_notes` and not the notes text; saving does not replace notes",
        "       that were never revealed. Keychain failures return JSON instead of an HTML 500",
        "Fixed: `psamvault --version` and `--help` no longer read the OS keychain; `changelog` and `generate`",
        "       (without `--save`) do not need it either. A missing, locked or default-collection-less keychain",
        "       stops with one actionable line, reuses one Secret Service connection, and the Linux hint uses",
        "       `--replace --unlock`. A legacy `config.env` pepper that disagrees with the keychain stays in",
        "       place with a one-time notice; `login` no longer treats a keychain failure as an expired session;",
        "       `configure` no longer says the pepper is in `config.env` or prints it",
        "Tests: recover the keyring-pepper regressions for `generate-codes` and `issue_recovery_codes`; cover",
        "       `generate --save`/`--show` and the alphabet, policy tool/host matrices, conflict hints, dashboard",
        "       launch cookie, notes reveal, `has_notes` exports and `--port`, recovery-code gating, keyring",
        "       startup/errors, legacy pepper mismatch, and the test environment variables",
        "Docs:  update the command, configuration, guardrail, dashboard, backup, installation, feature-map,",
        "       README and SECURITY guides for `generate --show`, recovery-code gating, policy tool/host",
        "       commands, dashboard session/notes/port behavior, keychain handling and Linux unlock; add the",
        "       0.8.0 pre-release fixes overview to the docs index",
    ],
    "0.7.3": [
        "New:   `psamvault upgrade` upgrades in place through whichever tool owns the install — pipx or",
        "       `uv tool` — and detects which one it is; a `uv tool install` used to be upgraded with pipx,",
        "       which left a second copy of `pv` and `psamvault` shadowing the first on PATH",
        "Fixed: `psamvault upgrade` no longer rebuilds the environment it is running from: `pipx install",
        "       --force` died on the locked interpreter (os error 32 on Windows) and `uv tool install --force`",
        "       removed the environment and left psamvault unimportable (os error 5). The rebuilding reinstall",
        "       runs only from outside that environment, or is printed for you to run once the command exits",
        "Fixed: an upgrade is confirmed by reading the version back from the owning tool, so a recorded source",
        "       that is not the PyPI registry — or a uv install uv reports as pinned, where uv prints nothing to",
        "       upgrade and exits 0 — is reported instead of passed off as success",
        "Changed: `search` prints no value and no free-text field, for any caller: each match names the command",
        "       that reveals it (`get` / `ak-get` / `note-get`), so discovery and reveal are separate commands",
        "       and every reveal is audited against one entry — a visible change to `search` output",
        "Fixed: `search` printed the site and API-key `Notes:` field to every caller, agents included — free",
        "       text the query itself matches, which is where break-glass codes and fallback tokens get written",
        "Fixed: `search` printed the password, the key value and the note content for any caller the reveal",
        "       policy allowed, which made it a bulk reveal beside the per-entry `get` / `ak-get` / `note-get`",
        "       paths it was meant to sit beside",
        "Tests: search is pinned for both callers — no value, no free text, a runnable hint per entry kind, the",
        "       stored name for `ak-get`, one discovery row per invocation — and the upgrade covers both in-place",
        "       routes plus the guard that stops the environment being rebuilt while psamvault runs from it",
        "Docs:  the registry (pipx / uv tool) and source upgrade tracks, the os error 32 and os error 5 causes,",
        "       search's reveal rule in the command reference and the guardrail guide, and the audit trail's",
        "       third decision in SECURITY.md",
    ],
    "0.7.2": [
        "New:   the web dashboard is a React screen on the same local server — tabs and search stay in the",
        "       browser, and `pv dashboard` reads the OS keychain once per process instead of on every click",
        "New:   the logged-out dashboard signs in, resets a forgotten password with one recovery code, and",
        "       restores a new or wiped machine from a backup passphrase or a kit file; sign out revokes the",
        "       server session too, and the vault key and tokens never leave this computer",
        "New:   one helper reads every hidden prompt, and `PSAMVAULT_SHOW_SECRETS=1` makes the login password,",
        "       the backup passphrase and the other fifteen hidden prompts visible instead of hidden",
        "Fixed: `ak-get`, `ak-update` and `ak-delete` accept a project key stored as `project/.env/KEY`; a leaf",
        "       name resolves to the one live row even when backup copies share it, and `ak-list` groups",
        "       project keys and folds backup copies onto the live row",
        "Fixed: a hidden prompt with no terminal to read from fails at once with a non-zero exit and says so,",
        "       instead of blocking for ever printing nothing",
        "Fixed: a failed login names the real causes — a typo (a leading or trailing space is a different",
        "       password), an account password replaced by a restore on another machine, or a pepper changed",
        "       on this machine — and the way out, `restore --force` or `logout` first",
        "Fixed: `login` checks the saved session before asking anything; one that can no longer refresh goes",
        "       straight to the prompts, and declining to replace a working session prints what was kept",
        "Fixed: `restore` warns before the first change and again in the success text that it replaces the",
        "       login password for the whole account and signs out every other machine",
        "Fixed: a refresh that lost the token rotation to another client no longer reports the session as",
        "       expired — the client re-reads the keychain store and retries with the newer token",
        "Fixed: the API key list walks every server page, so a key past the first page is still found",
        "Fixed: the API KEYS section of `list` groups keys under their project and folds backup",
        "       copies onto the live row, with the same renderer `ak-list` uses; a backup-only row no",
        "       longer pushes the date out of line",
        "Fixed: `search` names an API key match by its leaf, project and source instead of the stored",
        "       `project/.env/KEY` string",
        "Fixed: `search` no longer prints a decrypted value to a caller the policy would refuse a",
        "       reveal for - it shows the entries it matched and withholds the value, writing one",
        "       audited deny row per invocation and never spending an approval",
        "Changed: the dashboard Keys tab filters by Standalone, Project-scoped or Project-unscoped, marks",
        "       backup copies stale, and shimmers in the shape of the page while the first load is in flight;",
        "       passwords, API keys and notes stay hidden until Reveal or Copy",
        "Docs:  the user documentation moved out of the README into a `docs/` tree — a landing README,",
        "       installation, a feature map, a guide per feature (backup and recovery, the agent reveal",
        "       guardrail, upgrading, the web dashboard) and complete command and configuration references",
        "Docs:  the command and configuration references record the account-wide effect of a restore, the",
        "       real login-failure causes, project key names and PSAMVAULT_SHOW_SECRETS",
        "Docs:  the `list` entry records its three sections and the API key grouping it shares with",
        "       `ak-list`; the `search` entry records what it matches and that its results print the",
        "       decrypted values",
        "Docs:  the guardrail guide and the search reference record what `search` does with a value",
        "       the caller may not see",
    ],
    "0.6.0": [
        "New:   Backup and recovery — `backup create|verify|status|rotate|revoke` stores the vault key under a",
        "       passphrase, as a server-side slot plus a portable kit file you keep off-device",
        "New:   `restore` regains vault access on a new or wiped machine with no session at all",
        "New:   signup offers to set up a backup; uninstall warns when deleting the account would remove the",
        "       last copy of the vault key",
        "New:   Reveal guardrail — `get`, `ak-get`, `note-get`, `export --plaintext` and `--copy` refuse when the",
        "       caller is an agent, printing the capability alternatives instead of the secret",
        "New:   `approve <entry> --for-agent [--ttl N]` hands an agent ONE reveal of ONE entry from your own",
        "       terminal — single use, 15s-1h, dropped on logout; a whole-vault dump can never be approved",
        "New:   `~/.psamvault/policy.json` chooses who may reveal a secret — human-only (default), strict or",
        "       open — plus a per-entry allowlist; `~/.psamvault/audit.jsonl` records every reveal decision",
        "       and never a secret",
        "New:   a global `--agent` flag and `PSAMVAULT_AGENT` for hosts that set no marker of their own",
        "New:   HTTP 429 raises a typed rate-limit error that says wait, not retry",
        "Fixed: `restore` now really refuses a revoked kit — a broad except was swallowing the refusal",
        "Fixed: `backup verify --kit` names the kit's real server-side slot instead of a sliced placeholder",
        "Fixed: upgrade snapshots can no longer collide on Windows' ~15 ms clock and silently merge",
        "Fixed: a CI job is no longer graded as an agent — `CI=true` is recorded as unattended; an agent in CI",
        "       is still refused by its own markers or ancestry, and policy `strict` still refuses CI",
        "Changed: the guardrail decides at the emit point (after fetch and decrypt) — a failed lookup never",
        "       burns an approval",
        "Changed: `export --plaintext` names how many secrets it will expose before asking; `logout` drops",
        "       every pending approval",
        "Changed: `upgrade` (pipx track) reinstalls the pinned version from PyPI, healing URL/TestPyPI/editable",
        "       install sources",
        "Changed: logging in on a new machine explains the device-key mismatch and points at `restore`",
        "Tests: 98 guardrail tests — the caller ladder, the ancestry rules, the policy matrix, the audit",
        "       schema, every allow/deny path and the approval lifecycle — plus 20 backup, 11 restore and",
        "       crypto kit-coverage tests; the four gated commands are driven through the real CLI",
        "Docs:  README sections for backup & recovery and for the agent reveal guardrail, each with a",
        "       when-to-use trigger table; SECURITY covers key material, kit contents and what the",
        "       guardrail does NOT stop (measured limits, not promises)",
    ],
    "0.5.6": [
        "New:   Typed error handling — accurate messages for not-found, session-expired, network, validation and conflict failures",
        "       ak-get / ak-update / ak-add no longer report session or network problems as 'key not found'",
        "New:   Proactive token refresh — every authed command renews an expiring access token before its first request",
        "       whoami and recovery codes refresh too; the 'run psamvault list' workaround is gone",
        "New:   Safe upgrades — local modifications are auto-stashed, pulled over and restored (conflicts parked with instructions)",
        "       pre-update snapshot of ~/.psamvault state; dependency reinstall + import smoke test; pipx editable-install detection",
        "Changed: Server token lifetimes extended — access 60 min / refresh 90 days, env-configurable",
        "Fixed: whoami exits with a clean reason on session/network errors instead of failing silently",
        "Fixed: search no longer swallows session/network failures",
        "Fixed: update_check Windows crash (NotADirectoryError) on an invalid git repo path",
        "Fixed: raw exception text no longer leaks from signup/migrate/auto-login error paths",
        "Tests:  170-test suite — per-failure-class mapping plus real-git upgrade integration tests",
    ],
    "0.5.5": [
        "New:   Login URL detection for improved login flow",
        "New:   Formatting table for project-based .env keys",
        "New:   Dual-track update check with commit-based notices",
        "New:   Auto-detect install type and run correct upgrade path",
        "New:   run_with_credential MCP tool for credential injection",
        "Fixed: api_client sends notes field on add/update API key requests",
        "Fixed: ak-list displays NOTES column with 30-char truncation",
        "Changed: Standalone keys show NAME / SERVICE / NOTES / UPDATED; project keys show NAME / PATTERN / UPDATED",
    ],
    "0.5.3": [
        "Fixed: ApiError(Exception) replaces typer.Exit(SystemExit) in api_client.py",
        "       (typer.Exit patched https://github.com/fastapi/typer/issues/988)",
        "Fixed: Flask server session survives restarts — persistent secret_key",
        "       generated once at ~/.psamvault/flask_secret_key (0o600 permissions)",
    ],
    "0.5.2": [
        "New:   psamvault search <query> — search vault entries locally",
        "       Searches site credentials and API keys by name, username, service, and notes",
        "       Matching entries are decrypted on-the-fly — passwords are never searched",
    ],
    "0.5.1": [
        "Fixed: Dashboard token sync — always loads from OS keychain (CLI session), never uses stale Flask session tokens",
        "Fixed: Dashboard now catches typer.Exit (SystemExit) gracefully — shows user-friendly toast instead of terminal error flood",
    ],
    "0.5.0": [
        "New:   psamvault dashboard — web dashboard for managing vault entries and API keys",
        "       Flask + Waitress on localhost:8500, CLI-only authentication, auto-login from session",
        "New:   Server-side sessions — VEK and tokens stored on filesystem, not in browser cookie",
        "New:   On-demand password reveal — passwords fetched via fetch(), never in HTML source",
        "Fixed: Plaintext passwords no longer embedded in HTML/JS page source",
        "Fixed: VEK no longer exposed in signed (unencrypted) Flask session cookie",
        "Fixed: XSS vectors in confirm() dialogs and flash message rendering",
        "Fixed: Dashboard auto-cleanup kills stale server processes on startup",
        "Changed: pv tui command hidden from --help (WIP, source files retained in repo)",
        "Changed: pv dashboard server uses Waitress (production-grade, no dev warning)",
    ],
    "0.4.3": [
        "New:   psamvault export — export all credentials to an encrypted backup file on Desktop",
        "New:   psamvault export --plaintext — export as readable JSON (with security warning)",
        "New:   psamvault import — restore credentials from encrypted or plaintext backup",
        "New:   psamvault uninstall — cleanly remove psamvault with full data backup",
        "New:   Auto-detect backup after login — prompts to import if a backup is found on Desktop",
        "New:   Backend endpoints — GET /vault/export/all, GET /apikeys/export/all, DELETE /auth/account",
        "Changed: Passphrase prompts now show visible input with example hint",
    ],
    "0.4.2": [
        "New:   Complete test suite — 4-layer coverage (crypto, CLI, API client, browser)",
        "New:   CI pipeline — GitHub Actions with pytest on Python 3.11/3.12/3.13",
        "New:   pv alias — 'pv' works as shorthand for every psamvault command",
        "New:   Browser CAPTCHA detection, auto-login URL discovery, multi-step form support",
        "Fixed: Clear error message when PSAMVAULT_PEPPER is missing or empty",
        "Fixed: Graceful failure on persistent 401 after token refresh",
        "Changed: Development status from Alpha to Beta",
    ],
    "0.4.1": [
        "New:   psamvault browser — shows command table when run with no subcommand",
        "New:   psamvault --help now lists all command groups with descriptions",
    ],
    "0.4.0": [
        "New:   psamvault open — browser autofill for vault entries via Playwright",
        "New:   --login-url flag on add/update to associate a URL with an entry",
        "New:   psamvault upgrade — upgrade psamvault in-place via pipx",
        "New:   psamvault changelog latest/all/show — richer changelog subcommands",
    ],
    "0.3.0": [
        "New:   psamvault changelog — view the full version history on demand",
        "New:   Auto-shows what changed on first run after pipx upgrade psamvault",
        "New:   scripts/release.py — one-command GitHub release from changelog.py",
    ],
    "0.2.3": [
        "Fixed: first-run 'Refresh token invalid' error in psamvault list, update, and ak-update",
        "       (caused by stale session tokens after token rotation mid-command)",
    ],
    "0.2.2": [
        "New:   psamvault site-list — list site credentials only",
        "New:   psamvault list now shows a combined view of sites + API keys",
    ],
    "0.2.1": [
        "New:   API key commands — ak-add, ak-get, ak-list, ak-update, ak-delete",
        "New:   psamvault migrate — upgrade account from legacy password format",
        "New:   Session and config secrets now stored in the OS keychain",
        "       (macOS Keychain, Windows Credential Manager, Linux Secret Service)",
        "New:   Background update checker — notifies you when a new version is available",
    ],
    "0.1.4": [
        "New:   psamvault --version / -V flag",
        "Fixed: Minor stability and packaging improvements",
    ],
}


def get_latest_version() -> str | None:
    """Return the newest version key from CHANGELOG, or None if empty."""
    if not CHANGELOG:
        return None
    return max(CHANGELOG.keys(), key=version_tuple)


def format_version(v: str) -> str:
    """Return formatted changelog entries for a single version, or an error string."""
    entries = CHANGELOG.get(v)
    if not entries:
        return f"  Version {v} not found in changelog."
    lines = [f"\n  ── v{v} {'─' * (60 - len(v))}"]
    for entry in entries:
        lines.append(f"  {entry}")
    return "\n".join(lines)


def version_tuple(v: str) -> tuple[int, ...]:
    """Convert a version string like '0.3.0' into a comparable tuple of ints."""
    try:
        return tuple(int(x) for x in v.strip().split("."))
    except ValueError:
        return (0,)


_version_tuple = version_tuple  # backward compat for internal callers


def _get_installed_version() -> Optional[str]:
    try:
        return importlib.metadata.version("psamvault")
    except importlib.metadata.PackageNotFoundError:
        return None


def format_changelog(versions: list[str]) -> str:
    """Return a formatted multi-line string for the given list of version keys."""
    lines = []
    for version in versions:
        entries = CHANGELOG.get(version, [])
        if not entries:
            continue
        lines.append(f"\n  ── v{version} {'─' * (60 - len(version))}")
        for entry in entries:
            lines.append(f"  {entry}")
    return "\n".join(lines)


def check_and_show_upgrade_notice() -> None:
    """
    Compare the installed version against the last-seen version stored in
    ~/.psamvault/last_seen_version. If the installed version is newer, print
    only the changelog entries for versions the user has not yet seen, then
    update the stored version. Silently does nothing on any error.
    """
    try:
        installed = _get_installed_version()
        if not installed:
            return

        last_seen = get_last_seen_version()

        # Always update the stored version so future runs stay in sync.
        set_last_seen_version(installed)

        if last_seen is None:
            # First ever run — don't flood with history, just record version.
            return

        if _version_tuple(installed) <= _version_tuple(last_seen):
            return

        # Collect versions newer than last_seen, sorted newest-first.
        new_versions = [
            v for v in CHANGELOG
            if _version_tuple(v) > _version_tuple(last_seen)
        ]
        new_versions.sort(key=_version_tuple, reverse=True)

        if not new_versions:
            return

        import typer
        typer.echo(
            f"\n  🎉 psamvault updated {last_seen} → {installed}  What's new:\n"
            + format_changelog(new_versions)
            + "\n\n  Run  psamvault changelog all  to see the full history.\n",
            err=True,
        )
    except Exception:
        pass  # never let changelog logic break a command
