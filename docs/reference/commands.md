---
title: Commands
description: Every psamvault command and subcommand with its flags, examples and when to run it.
order: 80
---

# Command reference

Every command and subcommand, with its flags, examples and **when to run it**. All commands are available at the root level and also under grouped sub-commands (see [Command groups](#command-groups)).

Flags are listed as the CLI presents them; the short form is first where one exists. Verbose error output is available globally — see [Global options](#global-options).

## Global options

Available on every command:

| Option | What it does |
|---|---|
| `--version`, `-V` | Show version and exit |
| `--verbose`, `-v` | Show underlying error details |
| `--agent` | Declare this process an agent caller: the reveal guardrail refuses secrets (`get`/`ak-get`/`note-get`/`export --plaintext`/`generate` when it would print the password/`generate-codes`, and `restore` when it offers recovery codes). `generate --save` without `--show` does not print, so it is not refused |
| `--install-completion` | Install completion for the current shell |
| `--show-completion` | Show completion for the current shell, to copy it or customize the installation |
| `--help` | Show the command's message and exit |

**When to run the global flags:** `--version` when you need to know what you are running (it is also the version-check command); `--verbose` when a command failed and its one-line message was not enough; `--agent` never by hand — it is for integrations that spawn psamvault, and it is exactly what `PSAMVAULT_AGENT=1` does. See [The agent reveal guardrail](../guides/agent-reveal-guardrail.md).

## Auth and setup commands

### psamvault configure

Set up psamvault on this machine. Run this **once** after installing. It generates your pepper and saves the API URL.

```bash
psamvault configure
```

```
 psamvault configure

 Press Enter to accept the default value shown in brackets.

 API URL [https://psam-vault-backend.onrender.com]:
 Generating a secure pepper for your vault...
 Configuration saved.
 API URL : https://psam-vault-backend.onrender.com
 Config  : ~/.psamvault/config.env (API URL only)
 Pepper  : stored in the OS keychain
```

> ⚠️ **Your pepper is stored in the OS keychain** (macOS Keychain, Windows Credential Manager, or Linux Secret Service). It is tied to this device — configuring psamvault on a new machine generates a different pepper, so your login password alone will not get you in there. Keep your recovery codes up to date, and set up a vault backup (`psamvault backup create`) — either one gets you back in on a new machine. See [Backup and recovery](../guides/backup-and-recovery.md).

**When to run it:** once per machine, immediately after installing, and again on any new or wiped machine *before* `psamvault login` or `psamvault restore`. Without it, every other command that needs the API URL or the pepper fails.

### psamvault config-show

Show the current configuration.

```bash
psamvault config-show
```

**When to run it:** to review the API URL this machine is pointed at, or to confirm `configure` actually completed.

### psamvault signup

Create a new psamvault account.

```bash
psamvault signup
```

Creates your account. Your VEK is generated locally, encrypted with your login key, and only the encrypted copy is sent to the server.

Password requirements:
- At least 8 characters
- At least one uppercase letter
- At least one digit

Signup then offers to set up a vault backup — the cheapest moment to do it. Decline with `--no-backup`; a non-interactive signup prints a reminder instead of prompting.

```bash
psamvault signup              # offers a backup passphrase before it finishes
psamvault signup --no-backup  # skip it; run 'psamvault backup create' later
```

| Option | What it does |
|---|---|
| `--no-backup` | Skip the vault backup prompt (you can run `psamvault backup create` later) |

**When to run it:** once, on a brand-new account. If your *machine* was lost while the account still exists, do **not** sign up again — run `psamvault configure` and then `psamvault restore`.

### psamvault login

Log in to your psamvault account.

```bash
psamvault login
```

Decrypts your VEK locally using your login password. All sensitive session data — tokens, VEK, and kdf_salt — are stored in the **OS keychain**, not on disk. A lightweight presence marker (`~/.psamvault/session.json`) lets psamvault detect that you are logged in without reading any secrets from disk. All vault commands use this session — you won't be prompted for your password again until the session expires.

A failed login is not always a new machine, and `login` no longer says it is. The derived password can miss for three different reasons: a typo (a leading or trailing space is a *different* password — psamvault never trims one), an account password replaced by a restore on another machine, or a pepper that changed on this machine (`psamvault configure` run again, or a replaced keychain pepper). The failure text names all of them and the way out: on a machine with no access yet, `psamvault configure` then `psamvault restore`; on a machine that still holds a session, `psamvault restore --force` — or `psamvault logout` first, then `psamvault login` — see [Backup and recovery](../guides/backup-and-recovery.md).

The first login with psamvault 0.9 moves an older account to the new encryption, where nothing you send can open your vault. It says so when it does. Your other machines are signed out and need 0.9 or later, `psamvault-mcp` needs 0.8 or later, and your old recovery codes are deleted, so `login` offers to make new ones. Entries are not touched. If the move fails, you are still logged in and the next login tries again. See [What the server receives](../../SECURITY.md#what-the-server-receives).

If a session is already saved on this machine, `login` checks it before it asks anything. A session that can still refresh gets one confirmation that signing in again replaces it; answering no keeps it and prints `psamvault logout` as the way to drop it. A session that can no longer refresh — expired, or revoked by a restore — goes straight to the username and password prompts instead of claiming you are already logged in.

**When to run it:** on a machine that has already been configured and whose session has expired or been logged out. Every vault command needs a session.

### psamvault whoami

Show the currently logged in user.

Displays your username and email without hitting the vault. Useful for confirming which account is active in this session.

```bash
psamvault whoami
```

**When to run it:** before a destructive or account-level command, or when you are not sure which account this terminal is holding.

### psamvault migrate

One-time account migration to the new authentication scheme.

Run this once after updating psamvault. It re-hashes your password using the new master-password scheme (HMAC + Argon2) and logs you in. Your vault data is preserved — nothing is deleted from the server.

After migration, regenerate your recovery codes with:

```bash
psamvault generate-codes
```

```bash
psamvault migrate
```

**When to run it:** once, and only if you created your account before the master-password scheme was introduced.

## Vault entry commands

### psamvault add

Add a new credential entry to your vault. The credentials are encrypted locally before being sent to the server. The server never sees your plaintext password.

```bash
psamvault add github.com --user me@example.com --pass mysecret
psamvault add github.com --user me@example.com --pass mysecret --notes "2FA enabled"
psamvault add github.com --user me@example.com --login-url https://github.com/login
psamvault add github.com --user me@example.com   # prompts for password
```

The optional `--login-url` flag stores the login page URL for use with `psamvault open`.

| Argument / option | What it does |
|---|---|
| `site` *(required)* | Site name, e.g. `github.com` |
| `--user`, `-u` *(required)* | Username or email for the site |
| `--pass`, `-p` | Password (omit to be prompted securely) |
| `--notes`, `-n` | Optional notes |
| `--login-url` | Login page URL for use with `psamvault open` (e.g. `https://github.com/login`) |

**When to run it:** when you create an account somewhere and want the credential stored now. Omit `--pass` to be prompted instead of putting the password in your shell history. If that site is already in the vault, the command stops and prints `psamvault update` plus the site name you gave. That is the command that changes an existing entry. `add` does not overwrite it.

### psamvault get

Retrieve and decrypt credentials for a site.

```bash
psamvault get github.com
psamvault get github.com --copy   # copies password to clipboard, clears after 30s
```

Output includes site, username, password, and notes. If a login URL is stored for the entry, it is also shown as a clickable terminal hyperlink (Ctrl+Click to open in the browser).

| Option | What it does |
|---|---|
| `--copy`, `-c` | Copy the password to clipboard instead of displaying it |

**When to run it:** when you need to type the password somewhere. This is one of the [gated commands](#agent-guardrail-commands) — it refuses when the caller is a program.

### psamvault list

List all entries.

```bash
psamvault list
```

Shows every stored entry in three labelled sections — **Site Credentials**, **API Keys** and **Secure Notes** — with the last-updated date. Passwords, key values and secure notes are not shown. Usernames and the notes on API keys are decrypted on this machine to show them.

The **API Keys** section renders exactly what `psamvault ak-list` renders: keys grouped under their project (`(unscoped)` when stored with no project), the leaf name instead of the stored `project/.env/KEY` string, and backup copies of a key folded onto the live `.env` row as `(+N stale)`. Standalone keys come last, with service and notes.

**When to run it:** to see everything that exists before a `get`, or to check that an `add`/`import` landed. For one entry type on its own use `psamvault site-list`, `psamvault ak-list` or `psamvault note-list`.

### psamvault site-list

List site credentials only.

```bash
psamvault site-list
```

Shows only site credential entries (same columns as above). The usernames are decrypted on this machine to show them. No password or note is shown. Use `psamvault get <site>` to retrieve the full credentials for a site.

**When to run it:** when you want sites without API keys and notes in the way.

### psamvault search

Search your vault entries — decrypts and filters locally.

```bash
psamvault search github
psamvault search "work email"
psamvault vault search 2FA
```

Searches **site credentials**, **API keys** and **secure notes**. Matching entries are decrypted and filtered locally — a password or key value is never part of the match. Matches are case-insensitive and checked against:

- **Site name**, **API key name** or **note title**
- **Username**, **service** or **note category**
- **Notes** and **note content**

| Argument | What it does |
|---|---|
| `query` *(required)* | Search term — matches site name, username, and notes |

**Results never print a value, for any caller.** A discovery command shows *what* matched; the value needs the reveal path — `get`, `ak-get` or `note-get` — which is decided and audited per entry. Each hidden line names that command (`hidden — run  psamvault get github.com`; a name containing a space is quoted). An agent is told to hand it to the human instead, because the reveal path is refused for an agent. Free-text fields obey the same rule, so a break-glass code kept in an entry's notes is not printed either. Each invocation writes one audited `discovery` row naming the caller, and never spends an approval. Use `psamvault list` to see *what* exists without searching for it. An API key stored as `project/.env/KEY` is named by its leaf with its project and source, the same way `ak-list` names it — and the reveal hint names the full stored name, which `ak-get` always accepts.

**When to run it:** when you remember what an entry is *about* but not its exact name — then reveal the match with the `get` / `ak-get` / `note-get` command it prints.

### psamvault update

Update the credentials for an existing vault entry. Fetches the current entry, decrypts it, merges your changes, then re-encrypts and sends the updated blob with a fresh IV.

```bash
psamvault update github.com --pass mynewpassword
psamvault update github.com --user newuser@example.com --pass newpass
psamvault update github.com --notes "2FA disabled"
psamvault update github.com --login-url https://github.com/login
```

All flags are optional — only the provided fields are changed. Omitting `--login-url` leaves any existing URL unchanged.

| Option | What it does |
|---|---|
| `--user`, `-u` | New username or email |
| `--pass`, `-p` | New password |
| `--notes`, `-n` | New notes |
| `--login-url` | New login page URL for use with `psamvault open` |

**When to run it:** when a password is rotated, a username changes, or you need to add the login URL that `psamvault open` uses.

### psamvault delete

Permanently delete a vault entry.

```bash
psamvault delete github.com
```

Permanent — prompts for confirmation first. Its rules in `policy.json` go too (tools, hosts, `ask_each_time`, its own mode, and its place in `allow_entries`), so an entry saved later under that name starts with none. They stay when an API key or another site has the same name. Rules set for only the last part of a project key's name stay, because they cover every key that ends in it. If `policy.json` can't be read, the entry is still deleted and the command says that the rules were not removed.

**When to run it:** when the account is gone. There is no undo; the entry is removed on the server.

### psamvault generate

Generate a cryptographically secure password. Uses Python's `secrets` module. Each enabled character class appears at least once. You can store the password in the same command.

```bash
psamvault generate                          # 20 characters, printed
psamvault generate --length 32
psamvault generate --length 16 --no-symbols
psamvault generate --length 20 --no-digits
psamvault generate --no-upper --no-lower    # digits and symbols only
psamvault generate --all-symbols            # full punctuation, not the safe subset
psamvault generate --save github.com --user me@example.com
psamvault generate --save github.com --user me@example.com --show
```

`--save` stores the password and does not print it. The confirmation names the site, the length, and the character classes. `--show` prints the value as well. Without `--save`, a person at the terminal still sees the password. If that site is already stored, the command stops and prints `psamvault update` plus the site you passed to `--save`. It does not overwrite.

Printing is one of the [gated commands](#agent-guardrail-commands). An agent running `generate` with no `--save`, or with `--save --show`, is refused before a password is drawn and before anything is stored. The refusal is an audit row. `generate --save` without `--show` is allowed, because the value never reaches the output. A bare `generate` has no vault entry, so `psamvault approve` cannot cover it. `--save --show` names the site, so one approval for that site covers the print once, the same way `get` does.

Length is 8 to 128. The floor is the higher of 8 and the number of enabled classes, so each class can appear once. `--no-upper`, `--no-lower`, `--no-digits`, and `--no-symbols` together are refused. The site name on `--save` is checked the same way as `psamvault add`.

Symbols default to `!@^*()-_=+[]{}:,.`. That set leaves out the characters that break a shell word, a URL, or an HTML attribute: quotes (`'` `"`), backtick, backslash, `$`, `%`, `&`, `|`, `;`, `<`, `>`, `#`, `?`, `/`, `~`, and space. A few characters that some shells still treat specially (`!`, `*`, and brackets) stay in, because sites commonly require them. Quote the password when you paste it into a shell. `--all-symbols` opts into the full punctuation set for a site that rejects the safe subset. It cannot be combined with `--no-symbols`.

| Option | What it does |
|---|---|
| `--length`, `-l` | Password length. Default 20. Minimum 8, or one character per enabled class when that is higher. Maximum 128 `[default: 20]` |
| `--no-upper` | Exclude uppercase letters |
| `--no-lower` | Exclude lowercase letters |
| `--no-digits` | Exclude digits |
| `--no-symbols` | Exclude symbols |
| `--all-symbols` | Draw symbols from the full punctuation set. The default is the safe subset above |
| `--save`, `-s` | Site name to save the password to (requires `--user`). Does not print the password unless `--show` is passed |
| `--user`, `-u` | Username to pair with the generated password (used with `--save`) |
| `--show` | Print the password when `--save` is used. An agent is refused whenever the password would be printed |

**When to run it:** when you are setting a new password. Store it in the same command with `--save` and `--user` so it never has to pass through your memory, and leave `--show` off unless you need to see it.

### psamvault open

Open a browser, navigate to the site's login page, and type your saved credentials.

```bash
psamvault open github.com
psamvault open github.com --no-submit     # fill fields but don't click submit
psamvault open github.com --headless      # run browser without a visible window
```

Opens Chrome, Edge, or Playwright's Chromium — the first one that starts — and goes to the entry's login URL, types your saved username and password, sends the form and says how it went. The window stays open until you close it. It is a separate browser from your own, with its own sign-ins.

If the entry has no login URL, psamvault opens the site itself and looks for the sign-in form or a link to it. It handles sign-ins in two steps, forms that open on the same page, in a new tab or in a frame, and pages that take a few seconds to appear. If it finds no form, save the address of the sign-in page with `psamvault update <site> --login-url <url>`.

- **Where it types.** Only on the entry's own site, its subdomains, and the site of the login URL you saved with it. If a link leads to a sign-in page on another site, nothing is typed there, and psamvault tells you which address to save if that page is right. A few companies whose sign-in page is on another of their own domains are known, such as YouTube and Google. Nothing is typed on a page without encryption, unless you saved an `http://` address for it.
- **A code or a CAPTCHA.** psamvault says so and leaves it to you. It never tries to solve a CAPTCHA. Finish in the window, and the session is kept for next time.
- **A refused password.** psamvault says that the site did not accept it, with the site's own words if there are any. The exit code is 1.
- **Next time.** After a sign-in, the site's cookies are kept in `~/.psamvault/browser_sessions/`, readable only by you, and the next `open` starts signed in. Delete the file of a site to forget it.

Some sites, Google among them, can refuse a sign-in from a browser that a program controls. Sign in to those in your own browser.

With `--headless` there is no window, so the command ends after the sign-in.

> **Browser setup:** Chrome or Edge works as it is. If neither is installed, run `psamvault browser install` to download Playwright's Chromium. `PSAMVAULT_BROWSER` or `--browser` picks `auto`, `chrome`, `msedge` or `chromium`. A bare Linux server may also need `playwright install-deps chromium`, with sudo. See [Browser autofill setup](../installation.md#browser-autofill-setup-one-time).
>
> An update of psamvault can bring a newer Playwright, which needs its own browser. `psamvault upgrade` checks and downloads it when you have used browser sign-in before (`--no-browser` skips it). `psamvault open` and the dashboard show `psamvault browser install` when a browser is missing.

| Argument / option | What it does |
|---|---|
| `site` | Site name as stored in your vault, e.g. `github.com` |
| `--browser` | Which browser to start: `auto`, `chrome`, `msedge`, `chromium` (default: `PSAMVAULT_BROWSER` or `auto`) |
| `--headless` | Run browser in headless mode |
| `--no-submit` | Fill credentials but do not click submit |
| `--json` | Output result as JSON (for programmatic use) |
| `--login-url` | Explicit login page URL |
| `--username-selector` | CSS selector for the username/email field |
| `--password-selector` | CSS selector for the password field |
| `--submit-selector` | CSS selector for the submit button |
| `--timeout` | Per-step detection timeout in milliseconds `[default: 8000]` |

**When to run it:** when you want to log in somewhere without typing the password. Use the selector flags when the site's form defeats autodetection.

### psamvault browser install

Download Playwright's Chromium for `psamvault open` when Chrome and Edge are not installed.

```bash
psamvault browser install
```

Runs `python -m playwright install chromium` in psamvault's own environment with `PLAYWRIGHT_SKIP_BROWSER_GC=1`, so old browsers other programs use are not removed. Chrome and Edge are used first when they start, so most desktops do not need this. On a bare Linux server, `playwright install-deps chromium` may also be needed for system libraries.

**When to run it:** when `psamvault open` or the dashboard says no browser is installed and Chrome or Edge is not available. `psamvault upgrade` runs this check for you when you have used browser sign-in before.

## API key commands

### psamvault ak-add

Store an API key securely in your vault. The key is encrypted locally before being sent to the server. The server never sees your plaintext key.

```bash
psamvault ak-add xai-prod --service XAI --key sk-...
psamvault ak-add stripe-test --service Stripe --key sk_test_... --notes "test mode only"
psamvault ak-add gh-token --service GitHub   # prompts for key
```

| Argument / option | What it does |
|---|---|
| `name` *(required)* | A unique label for this key, e.g. `xai-prod` |
| `--service`, `-s` *(required)* | Service this key belongs to, e.g. `XAI` |
| `--key`, `-k` | The API key value (omit to be prompted securely) |
| `--notes`, `-n` | Optional notes e.g. 'read-only key'. Encrypted together with the key |

**When to run it:** when you mint a token for a tool or a project and want it stored encrypted rather than in a `.env`.

### psamvault ak-get

Retrieve and decrypt a stored API key.

```bash
psamvault ak-get openai-prod
psamvault ak-get openai-prod --copy   # copies key to clipboard, clears after 30s
```

| Option | What it does |
|---|---|
| `--copy`, `-c` | Copy the key to clipboard instead of displaying it |

A project key can be passed in full (`atlas/.env/MY_CUSTOM_KEY`) or by its leaf when that leaf matches one live row. Two live rows with the same leaf ask for the full name. A slash that is not the `project/.env/KEY` form is still rejected.

**When to run it:** when a tool needs the key pasted once. Gated in an agent context — use the capability alternative instead.

### psamvault ak-list

List all stored API key entries.

```bash
psamvault ak-list
```

Shows the key, its source file, and the last-updated date. Key values are never shown. Notes are decrypted on this machine: they are stored only inside the encrypted entry, and the server does not have a readable copy to list.

Keys stored via `scan_and_protect(project_name=...)` are grouped under their project, and the key column is the leaf name (`MY_CUSTOM_KEY`), not the full `project/.env/MY_CUSTOM_KEY` string. Keys stored with no project are grouped under `(unscoped)`. Backup copies of the same key (`.env.bak-*`, `.env.old`, `.env.save`, a dated `.env.<digits>`) fold onto the live `.env` row as `(+N stale)`. A key that exists only as a backup stays visible and is marked `stale`. Standalone keys still show service and notes (notes truncated to 30 chars).

Use `--project <name>` to filter. `--project (unscoped)` shows keys stored with no project.

| Option | What it does |
|---|---|
| `--project` | Filter by project name. Shows only keys stored under `project/.env/KEY_NAME` |

```bash
psamvault ak-list
psamvault ak-list --project twitter-bot
```

**When to run it:** to see which keys exist, or to check one project's keys before rotating them.

### psamvault ak-update

Update a stored API key entry. Fetches the current entry, decrypts it, merges your changes, then re-encrypts with a fresh IV and saves it.

```bash
psamvault ak-update xai-prod --key sk-newkey...
psamvault ak-update stripe-test --notes "deprecated, use stripe-live"
```

| Option | What it does |
|---|---|
| `--service`, `-s` | New service name |
| `--key`, `-k` | New API key value |
| `--notes`, `-n` | New notes |

**When to run it:** when a key is rotated or its notes change. Only the provided fields are changed.

### psamvault ak-delete

Permanently delete a stored API key entry.

```bash
psamvault ak-delete openai-prod
psamvault ak-delete "atlas/.env/MY_CUSTOM_KEY"
```

Permanent — prompts for confirmation first, using the stored name. A leaf name deletes the one live row when backup copies share that leaf. This action cannot be undone. Its rules in `policy.json` go too (tools, hosts, `ask_each_time`, its own mode, and its place in `allow_entries`), so an entry saved later under that name starts with none. They stay when a site or another key has the same name. Rules set for only the last part of a project key's name stay, because they cover every key that ends in it. If `policy.json` can't be read, the entry is still deleted and the command says that the rules were not removed.

**When to run it:** when a key is retired. There is no undo.

## Secure note commands

Secure notes store encrypted free text under a title, with an optional category — the things that are not a username/password pair. The content is encrypted locally before being sent to the server. The server never sees the plaintext content.

### psamvault note-add

Store a new secure note.

```bash
psamvault note-add my-ssh-key --content "ssh-rsa AAAAB3NzaC1yc2E..." --category ssh
psamvault note-add wifi-password --content "Home WiFi: MyNetwork / password123" --category wifi
psamvault note-add recovery-codes --content "Code 1: ABC... Code 2: DEF..." --category recovery
```

| Argument / option | What it does |
|---|---|
| `title` *(required)* | Unique title for this note, e.g. `my-ssh-key` |
| `--content`, `-c` *(required)* | The note content (text to encrypt and store) |
| `--category` | Optional category, e.g. `ssh`, `wifi`, `recovery` |

**When to run it:** when a secret has no site attached to it — a private key, a Wi-Fi password, a set of codes for something else.

### psamvault note-get

Retrieve and decrypt a stored secure note.

```bash
psamvault note-get my-ssh-key
```

**When to run it:** when you need the note's content. Gated in an agent context, like `get` and `ak-get`.

### psamvault note-list

List all secure notes in your vault.

```bash
psamvault note-list
```

Shows titles and categories only — does not decrypt any content. Use `psamvault note-get <title>` to retrieve the full note.

**When to run it:** to see what notes exist without revealing any of them.

### psamvault note-update

Update an existing secure note. Fetches the current note, decrypts it, merges your changes, then re-encrypts and sends the updated blob with a fresh IV.

```bash
psamvault note-update my-ssh-key --content "ssh-ed25519 AAAAC3N..."
psamvault note-update my-ssh-key --category ssh
psamvault note-update my-ssh-key --new-title my-new-key
```

| Option | What it does |
|---|---|
| `--content`, `-c` | New content for the note |
| `--category` | New category for the note |
| `--new-title` | Rename the note to a new title |

**When to run it:** when the content changes — a rotated SSH key, a new Wi-Fi password — or to re-file a note under a different title or category.

### psamvault note-delete

Permanently delete a secure note.

```bash
psamvault note-delete my-ssh-key
```

This action cannot be undone.

**When to run it:** to remove a note you no longer need, before handing the machine on.

## Recovery code commands

There are two independent ways back into an account: **recovery codes** (below) — eight one-time codes you generate while logged in — and a **vault backup** (`psamvault backup`), a passphrase-protected copy of the vault key that also works on a machine with no key material at all. See [Backup and recovery](../guides/backup-and-recovery.md). Set up both so no single sheet of paper, file or machine is your only way in.

### psamvault generate-codes

Run this while logged in to protect your account against a forgotten password.

```bash
psamvault generate-codes
```

Generates **8 one-time recovery codes** of 26 letters and digits. Each code encrypts your VEK — store them somewhere safe. Running this replaces all existing codes. When you type one back, upper or lower case, dashes and spaces do not matter.

This is one of the [gated commands](#agent-guardrail-commands). The check runs before the confirm prompt, the password prompt, and the call that stores the new set, so a refusal leaves the codes you already have. `psamvault recovery generate-codes` is the same command. An approval token for a vault entry does not cover these codes: the audit row names `generate-codes` and the entry is null.

**When to run it:** right after signup or a restore, and any time you have used codes or lost the sheet they were on. It asks you to confirm your current login password before replacing the old set. That check derives the login keys from this machine's pepper. After `psamvault configure` the pepper is in the OS keychain, not in the shell. This command loads it after the reveal check and before the confirm and the password prompt — the same load `psamvault recover` does. You do not set `PSAMVAULT_PEPPER` yourself. An unconfigured machine is told to run `psamvault configure` and is not asked for the password. The allow audit row is still written.

### psamvault remaining-codes

Check how many recovery codes you have left.

```bash
psamvault remaining-codes
```

Each code is consumed when used to reset your password. Once all 8 are used, run `psamvault generate-codes` (while logged in) to get a fresh set.

**When to run it:** as a checkpoint — `psamvault backup status` shows the same number next to your backup slots.

### psamvault recover

Recover your account (forgotten password).

```bash
psamvault recover
```

Use one of your saved recovery codes to reset your login password without losing your vault data. The VEK is recovered and re-wrapped with your new login key — no vault re-encryption needed.

What it walks you through:

1. Verify your recovery code
2. Recover the Vault Encryption Key (VEK)
3. Set a new login password
4. Re-encrypt the VEK with the new login key
5. Reset the password on the server

Only that code is consumed — the remaining codes stay valid permanently. Your vault entries are NOT re-encrypted — the VEK is static and is simply re-wrapped with your new login key. It needs the machine to be configured, because recovery derives your new login keys from this device's pepper. A code from before 0.9 (12 characters) also moves the account to the new encryption, and the other old codes stop working then.

**When to run it:** when you have forgotten your **login password** and hold a recovery code.

> #### `recover` vs `restore` — two different locked doors
>
> | You have lost | You hold | Run |
> |---|---|---|
> | Your login password | one of your 8 recovery codes | `psamvault recover` |
> | The machine (wiped laptop, new device) | your backup passphrase | `psamvault restore` |
> | The machine | a backup kit file | `psamvault restore --from-kit <file>` |
> | The account itself (deleted by `uninstall`) | a `psamvault-backup-<date>.json` export | `psamvault import` |

## Backup and recovery commands

See [Backup and recovery](../guides/backup-and-recovery.md) for the full runbook. What follows is the command surface.

### psamvault backup create

Create a backup slot for your vault key.

```bash
psamvault backup create
psamvault backup create --out ./psamvault-key.json   # write the kit somewhere specific
psamvault backup create --no-upload                  # kit only, keep no server-side copy
```

Prompts for a backup passphrase (minimum 12 characters, confirmed) and writes the kit to your Desktop, or to your home directory on a machine that has no `Desktop` folder:

| OS | Default kit path |
|---|---|
| Windows | `%USERPROFILE%\Desktop\psamvault-key-<date>.json` |
| macOS / Linux | `~/Desktop/psamvault-key-<date>.json`, or `~/psamvault-key-<date>.json` when there is no Desktop folder |

The file is written owner-only (`0600`, best effort on Windows). It contains key material only — no entry plaintext, no ciphertext, and never the pepper or the passphrase.

| Option | What it does |
|---|---|
| `--no-upload` | Write the kit file only — keep no server-side copy of the wrapped key |
| `--out` | Where to write the kit file (default: Desktop) |

> The passphrase protects the wrapped vault key with Argon2id and AES-256-GCM. Anyone who finds both the kit file and the passphrase has your vault, so make the passphrase long and keep the two apart.

It asks for your login password first, and the server checks it. `--no-upload` does not ask.

**When to run it:** as soon as you have a working vault — signup offers it — and again when you want a kit on a second machine. It adds a slot and revokes nothing.

### psamvault backup verify

Check that your backup passphrase actually restores this vault.

```bash
psamvault backup verify
psamvault backup verify --kit ~/Desktop/psamvault-key-2026-09-18.json
```

Unwraps the backup and compares the recovered key with the one this machine is using right now,
byte for byte. An unverified backup is not a backup — run this while you still have the machine.

| Option | What it does |
|---|---|
| `--kit` | Verify a kit file instead of the server-side slot |

**When to run it:** after every `backup create` or `backup rotate`, and periodically thereafter. It changes nothing — this is the safe alternative to rehearsing a real restore.

### psamvault backup status

Check how recoverable you are.

```bash
psamvault backup status
```

Lists your slots (id, kind, created, last verified, active/revoked) next to your remaining
recovery codes, and warns when there is only one path back in.

**When to run it:** before you travel, before you wipe a machine, or any time you want the honest answer to "how many ways back in do I have?".

### psamvault backup rotate

Rotate or revoke — replace your backup passphrase with a new one and revoke the old slots.

```bash
psamvault backup rotate                 # new passphrase; every other slot is revoked
psamvault backup revoke <slot-id>       # retire a single slot
```

Which one you want depends on what you stopped trusting:

| What happened | What to run |
|---|---|
| You want another backup, or a kit on a second machine | `psamvault backup create` — adds a slot and revokes nothing |
| The **passphrase** was exposed or is weak, or someone you shared it with no longer needs access | `psamvault backup rotate` — new passphrase, every other slot revoked, new kit |
| **One** kit file leaked and you know which one | `psamvault backup revoke <slot-id>`, using the id from `psamvault backup status` |
| The **kit file** itself leaked, or a recovery code, or a machine with your session on it | `psamvault rotate-key` — a new vault key, so that copy opens nothing |

`rotate` never asks for the old passphrase (your session already holds the vault key), so it is
also how you replace a passphrase you have forgotten. It asks for your login password.

| Option | What it does |
|---|---|
| `--out` | Where to write the new kit file (default: Desktop) |

> `backup rotate` revokes the *server-side* copy and leaves the vault key as it is, so a kit file
> someone already copied still holds a key that works. `psamvault rotate-key` replaces the key itself.

**When to run it:** when the passphrase is weak or exposed, when someone you shared it with no longer needs access, or when you have forgotten it and still have a working machine.

### psamvault backup revoke

Revoke a single backup slot (e.g. a kit file that leaked).

```bash
psamvault backup revoke <slot-id>
```

| Argument | What it does |
|---|---|
| `slot_id` *(required)* | Slot id from `psamvault backup status` |

It asks for your login password first.

**When to run it:** when one kit file leaked and you know which slot it came from.

### psamvault rotate-key

Replace the vault key and re-encrypt every entry with the new one, so that every old copy of the key
stops working.

```bash
psamvault rotate-key --dry-run    # check that every entry can be re-encrypted, change nothing
psamvault rotate-key
```

It asks for your login password and a **new** backup passphrase. Then, in one step on the server that
happens completely or not at all:

- every site, API key and note is stored under the new key
- every old backup slot is revoked and one new slot is stored, with a new kit file for you
- the old recovery codes are deleted and 8 new ones are printed once
- every other machine is signed out. Run `psamvault login` there, with the same password

If an entry cannot be decrypted, it stops before it asks anything and names the entry. If another machine
changes the vault in the meantime, the server refuses and nothing changes. If the connection drops, the
command asks the server which key it has and tells you.

| Option | What it does |
|---|---|
| `--dry-run` | Read and decrypt everything, and change nothing |
| `--out` | Where to write the new kit file (default: Desktop) |

It prints recovery codes, so it is gated the same way `psamvault generate-codes` is. `--dry-run` is not.
Your account has to be on the new encryption, which one `psamvault login` with 0.9 or later does.

**When to run it:** when something that holds your key may be in the wrong hands: a kit file, a recovery
code, or a machine you no longer control. Also once after moving to 0.9, if you think the server or
its traffic was exposed before. What an old key could already read stays read, so change the passwords
that matter too.

### psamvault restore

Restore vault access on a new or wiped machine.

```bash
psamvault configure      # once per machine — generates this device's pepper
psamvault restore
```

It asks for your username, your backup passphrase and a new login password. Or restore straight
from the kit file:

```bash
psamvault restore --from-kit ~/Desktop/psamvault-key-2026-09-18.json
psamvault restore --from-kit ./psamvault-key.json --no-codes   # skip the recovery-code offer
psamvault restore --force                                      # overwrite an existing session
```

You need: your username, your backup passphrase (or a kit file), and a new login password. Your entries are not touched — only the key wrap is replaced.

That replacement is **account-wide**, and the command says so before it changes anything: the server holds one credential per account, so the new login password applies everywhere and every other machine is signed out. Those machines need `psamvault login` with the new password, or `psamvault restore` again from a backup. The same warning prints again in the success text.

| Option | What it does |
|---|---|
| `--from-kit` | Restore from a kit file instead of the server-side slot |
| `--force` | Run even though this machine already has a session |
| `--old-backup` | Restore from a server slot made before psamvault 0.9. This sends the passphrase to the server, so run `psamvault backup rotate` afterwards |
| `--no-codes` | Do not offer a fresh set of recovery codes at the end. This run is not gated, because no codes are shown |

Offering those codes is gated, the same way `psamvault generate-codes` is. The check runs before the restore starts whenever codes will be offered (the default; the later confirm still defaults to yes), so a program is refused and the account is left as it was. A person at the terminal still sees today's prompts, including `Generate a fresh set of 8 recovery codes now?` after the restore. An approval token does not cover the codes. The audit row names `restore-codes` and the entry is null.

`psamvault backup restore` is the same command under the grouped form. The full runbook — what the command does in order, what changes the moment you restore, and the failure modes — is in [Backup and recovery](../guides/backup-and-recovery.md).

**When to run it:** on a machine that has nothing, after `psamvault configure`. Not for a deleted account, and not for a forgotten password on a working machine.

> #### Backup vs. data dump — two different disasters
>
> | | `psamvault backup` (key escrow) | `psamvault export` (data dump) |
> |---|---|---|
> | What it is | a copy of the **key** to data that still exists on the server | a copy of **the data** itself |
> | Restores | *access* — new machine, wiped laptop, forgotten login password | the entries themselves |
> | Covers | lost/wiped machine, a second machine, a server you can still reach | server-side data loss, deleted account, provider exit, migration, handoff |
> | File | `psamvault-key-<date>.json` — key material only | `psamvault-backup-<date>.json` — encrypted entries |
>
> They cover non-overlapping failures, so keep both. Neither one replaces the other.

## Export and import

### psamvault export

Export (a data dump — not a key backup). Export all your vault entries and API keys to an encrypted file on the Desktop.

```bash
psamvault export
```

This is a **data dump** — the file contains your entries. Use it if the server's data were ever lost, if you deleted your account, or if you are moving to another password manager. It is *not* the same as `psamvault backup`, which escrows the **key** to data that stays on the server. Different disasters, different artifacts: keep both.

You will be prompted for a passphrase to encrypt the export (e.g. `MyDogBarksAtMidnight!23`). The same passphrase is required to import the file later. It is saved as `psamvault-backup-<date>.json` on your Desktop (`%USERPROFILE%\Desktop` on Windows).

> Your vault is left **unchanged** — nothing is deleted.

| Option | What it does |
|---|---|
| `--plaintext`, `-p` | Save credentials in plaintext instead of encrypted (less secure) |

**When to run it:** when the *data* is what is at risk — a provider you no longer trust, a migration, a handoff, or a deleted account you may want to rebuild later.

#### Plaintext export (testing only)

```bash
psamvault export --plaintext
```

Saves credentials as readable JSON without encryption. A warning is shown before proceeding because anyone with Desktop access can read the file. Only use this for testing or temporary backups. Plaintext files are saved as `psamvault-backup-plaintext-<date>.json`.

Before writing, it names exactly what it is about to expose (how many site passwords, API keys and notes) and asks you to confirm. Plaintext export is one of the [gated commands](#agent-guardrail-commands): in an agent context it is refused, and no approval token can cover it.

### psamvault import

Import credentials from an export file created with `psamvault export` or `psamvault uninstall` — the `psamvault-backup-<date>.json` data dump. This is not the `psamvault-key-<date>.json` kit file; that one belongs to `psamvault restore`.

```bash
psamvault import
# scans Desktop for backup files and lets you pick one

psamvault import ./psamvault-backup-2026-06-05_120000.json
# specify a path directly
```

Supports both encrypted backups (prompts for passphrase) and plaintext backups (reads directly). If both types exist on the Desktop, encrypted backups are preferred.

You must be logged in before importing — each credential is re-encrypted with your current VEK before being stored on the server. That is also why `import` is not a recovery path for a lost machine: use `psamvault restore` for that.

| Argument | What it does |
|---|---|
| `path` | Path to a backup file (auto-detects on Desktop if omitted) |

**When to run it:** to bring an export dump into the account you are logged into now — a reinstall, a migration, or a rebuild after a deleted account.

#### Auto-detect after login

After `psamvault login`, if a backup file is found on the Desktop, you will be prompted:

> 📂 Found a psamvault backup file: psamvault-backup-2026-06-05_120000.json
> Would you like to import your saved credentials now?

## Log out

### psamvault logout

```bash
psamvault logout
```

Revokes the refresh token on the server and deletes the local session file. Your encrypted vault data remains safely on the server.

**When to run it:** on a shared machine, before walking away from a session you no longer need, or to drop a pending agent approval — `psamvault logout` drops every pending approval.

## Web dashboard command

### psamvault dashboard

```bash
pv dashboard
pv dashboard --port 8500
```

Launch the web dashboard for psamvault. Clears the dashboard's cached bytecode, then opens a local web server on Waitress (production-grade WSGI).

| Flag | What it does |
|---|---|
| `--port` | Listen port. Defaults to 8500. If 8500 is busy and you omit this flag, a free port is used and the command prints that URL. If you pass `--port` and that port is busy, the command stops and does not pick another port. |

The browser is opened with a one-time token in the URL fragment. The page exchanges that token once for an HttpOnly, SameSite=Strict cookie, and every API request needs that cookie. The terminal prints the real URL (`http://localhost:8500`, or `http://localhost:<port>` when it moved) without the token. If the browser does not open, the full one-time address is printed so you can open it yourself.

The Origin allow-list is `http://127.0.0.1:<port>`, `http://localhost:<port>` and `http://[::1]:<port>` for the port that was bound. Notes are not in list or detail responses (`has_notes` is). The list derives that flag on this machine from one vault export and one API-key export, which include the ciphertext the lightweight list omits. The browser response does not include the notes text or the ciphertext. Reveal loads the text through the same gate as `get` and `ak-get`, and a save does not replace notes that were never revealed.

The page does what most commands do: passwords, API keys, secure notes, agent permissions, one-time approvals, activity, recovery codes, backups, `rotate-key`, encrypted export and import, and signing in, out or up. It also changes the login password and lists the connected agents (psamvault-mcp 0.9.0 or later), which have no command. The work runs in the local server and shares the OS keychain session with the terminal. `pv configure`, `pv upgrade`, `pv uninstall` and a plain-text export stay in the terminal.

The dashboard is not part of a command group — it is available at the root only. See [Web dashboard](../guides/web-dashboard.md) for the features, the login flow and the keychain interaction.

**When to run it:** when you want to browse and edit the whole vault at once, or when `get` one entry at a time is the wrong shape.

## Maintenance and upgrade commands

### psamvault changelog

View what's changed between versions.

```bash
psamvault changelog              # latest version only
psamvault changelog latest       # same as above
psamvault changelog all          # full version history
psamvault changelog show 0.3.0   # specific version
```

| Subcommand | What it does |
|---|---|
| `latest` | Show only the latest version's changelog |
| `all` | Show the full changelog for all versions |
| `show <version>` | Show the changelog for a specific version |

**When to run it:** after an upgrade (though the notice is automatic — see below), or before one, to see what you would be getting.

After every upgrade — `psamvault upgrade`, `pipx upgrade psamvault` or `uv tool upgrade psamvault` — the changelog for any new versions is shown automatically on the next command you run — you never need to remember to check.

### psamvault upgrade

Check for and install the latest version from PyPI.

```bash
psamvault upgrade
psamvault upgrade --no-browser    # do not check or download the browser afterwards
```

Upgrades in place through the tool that owns the install — pipx, or `uv tool`. If the owning tool is not on your PATH, instructions are printed instead. When `~/.psamvault/browser_sessions/` exists and no browser starts, it downloads Playwright's Chromium after the upgrade; a failed browser download never fails the upgrade. `--no-browser` skips that step.

Right after a release, PyPI can name the new version before pipx and uv can find it. The command then tries again for up to a minute. If that is not enough, nothing has changed: run it again in about 10 minutes.

The command detects whether you are on a pipx install, a `uv tool` install or a source checkout and takes the matching path — including a pre-update snapshot of your psamvault state, stashing of local changes, and rollback hints. See [Upgrading](../guides/upgrading.md).

**When to run it:** when a new version is out, or when the update notice tells you one is.

### psamvault uninstall

Cleanly remove psamvault from your machine with an encrypted backup of all credentials.

```bash
psamvault uninstall
```

**What it does:**

1. Fetches all vault entries, API keys and secure notes from the server. If any of them cannot be fetched, it stops and removes nothing
2. Decrypts them locally with your VEK
3. Prompts for a passphrase and saves an encrypted export to `~/Desktop/psamvault-backup-<date>.json`
4. Optionally deletes your account and all data from the server
5. Clears your local session, keychain entries, and config files

> If you have **no** backup slot, uninstall warns you before deleting the account: the export file would then be the only surviving copy of your data, and the vault key that decrypts it would be gone with the account.

#### Reinstall + import your data

If uninstall deleted your account, the entries are gone from the server, so you rebuild from the export file:

```bash
pipx install psamvault
psamvault configure
psamvault signup       # creates a fresh account with a new VEK
psamvault login        # auto-detects the export on the Desktop
# → then import your credentials
```

Or manually: `psamvault import ./psamvault-backup-2026-06-05_120000.json`

That path is for a **deleted account**. If instead your *machine* was lost while the account still exists, do not sign up again: install, `configure`, then `psamvault restore` with your backup passphrase — see [Backup and recovery](../guides/backup-and-recovery.md).

**When to run it:** when you are leaving psamvault, or moving the vault to another machine deliberately. Run it while logged in, and keep the export it writes.

## Agent guardrail commands

The commands that print a secret (`get`, `ak-get`, `note-get`, `export --plaintext`, `generate` when it prints, `generate-codes`, and `restore` when it offers recovery codes, plus `--copy` on a per-entry reveal) ask *who is calling* first and refuse when the caller is a program. `generate` with no `--save`, `generate-codes`, and the recovery-code part of `restore` pass no entry name, so an approval token cannot cover them. `generate --save --show` names the site, so one approval for that site covers that print. `generate --save` without `--show` does not print and is not gated. `restore --no-codes` does not print codes and is not gated. The guide is [The agent reveal guardrail](../guides/agent-reveal-guardrail.md); this is the command surface.

### psamvault approve

Approve ONE reveal of ONE entry for an agent.

```bash
# you, in your own terminal — names the entry, the window, and asks once
psamvault approve github.com --for-agent
psamvault approve openai-prod --for-agent --ttl 60

# the agent's next reveal of that ONE entry
psamvault get github.com
```

The next reveal of that entry succeeds **once**; a second attempt is refused. The approval covers nothing else — not another entry, never a whole-vault dump, and never a set of recovery codes. `approve` requires a real terminal (both stdin and stdout), so an agent cannot approve itself out of a refusal, and `--for-agent` is required so the intent to hand a secret to a *program* is typed rather than assumed. `psamvault logout` drops every pending approval.

| Argument / option | What it does |
|---|---|
| `entry` *(required)* | Entry to approve: a site, an API key name, or a note title |
| `--for-agent` | Confirm this reveal is for an agent rather than for you |
| `--ttl` | Seconds the approval stays live (15–3600, default from policy) |

`approve` checks that the entry exists (sites, then API keys, then notes) before minting, so a typo cannot produce a token that looks live but unlocks nothing. The window defaults to `approval_ttl_seconds` in [policy.json](configuration.md#policyjson); a `--ttl` outside 15–3600 is clamped and the command tells you which value it used.

**When to run it:** when an agent has been refused and genuinely needs one secret printed once. Never automatically, and never from inside the agent.

### Global `--agent` flag

```bash
psamvault --agent get github.com
```

Declares the process an agent caller: the reveal guardrail refuses secrets (`get`/`ak-get`/`note-get`/`export --plaintext`/`generate` when it would print the password/`generate-codes`, and `restore` unless `--no-codes` is set). `generate --save` without `--show` is not refused. It sets `PSAMVAULT_AGENT=1` before any command body runs. From the next psamvault-mcp release, `run_with_credential` exports that same variable into the subprocess it spawns. psamvault-mcp 0.5.5 and earlier do not set it, so those child commands are classified `uncertain`.

**When to run it:** when you are writing an integration and want to be honest about what you are, rather than relying on the guardrail's marker detection. A human at a terminal never needs it. The same declaration refuses `psamvault policy allow-host`, `psamvault policy remove-host`, `psamvault policy allow-tool`, `psamvault policy remove-tool`, `psamvault policy ask-each-time` and `psamvault policy mcp-use` when a mode is given. It does not refuse `psamvault policy hosts`, `psamvault policy tools`, or `psamvault policy mcp-use` with no mode.

## Destination allow list

`psamvault-mcp` sends a stored secret only to hosts that entry already owns, plus hosts a human has listed for it. The list is `entries["<entry>"].allow_hosts` in `~/.psamvault/policy.json`. There is no MCP tool that adds a host. These commands are that human action. The dashboard's [Agent permissions](../guides/web-dashboard.md#agent-permissions) page does the same.

This is not the reveal list. `allow_entries`, and `psamvault approve`, decide who may *print* a secret. `allow-host` decides where a secret may be *sent*. It does not print the secret, and listing a host here does not let an agent run `psamvault get`.

Loopback, private, and link-local addresses stay blocked. Putting one in the file does not override that.

### psamvault policy allow-host

Allow one destination for one entry. A human runs this in their own terminal.

```bash
psamvault policy allow-host ledger-key api.ledger.example
psamvault policy allow-host github.com '*.ghcr.io'
pv policy allow-host ledger-key api.ledger.example
```

| Argument | What it does |
|---|---|
| `entry` *(required)* | The vault name the MCP looks up: the name you pass, the stored name, or its leaf (`project/.env/KEY` matches `KEY`) |
| `host` *(required)* | A hostname, or `*.example.com` for that domain and its subdomains |

The host is normalised: case, a trailing dot, and IDNA (`bücher.example` is stored as `xn--bcher-kva.example`). The command then asks you to confirm. Both stdin and stdout must be a terminal, so a pipe cannot answer. The caller is classified the same way a reveal is (explicit `PSAMVAULT_AGENT` or `--agent`, host markers, process ancestry). An agent is refused, and the refusal is an audit row. A successful grant is an audit row too. The row names the entry and the host. It never contains a secret.

Refused, with no write: a URL or a port (`https://api.example.com/v1`, `api.example.com:443`) — pass the hostname; a wildcard that is not a leading `*.`; an IP address; `localhost`, `.local`, `.internal`; loopback, private, and link-local addresses (`127.0.0.1`, `10.1.2.3`, `169.254.169.254`); a bare public suffix (`com`, `co.uk`, `*.co.uk`, `github.io`). A public IP already sitting in the file is left alone. The MCP matches that exact address. This command will not add one.

If the entry does not exist, the command says so and still saves the host when you confirm. The grant applies when an entry with that name exists. Not being logged in is the same kind of warning: the file is local, and the edit does not need a session.

Other keys in the file are kept, including `reveal`, `allow_entries`, and `allow_commands` / `allow_inject` on the entry. Those last two are not enforced. The write is atomic and owner-only (`0600`).

**When to run it:** the MCP refused to send a secret to a host, and you want that entry to be allowed to go there.

**What it is not for:** revealing a secret, approving an agent to print one, or pointing a secret at your own machine. An agent must not run it. Editing the JSON by hand still works; this command is the checked way.

### psamvault policy remove-host

Remove one destination from one entry. Same human-terminal rule, same audit row (`revoked`).

```bash
psamvault policy remove-host ledger-key api.ledger.example
pv policy remove-host ledger-key api.ledger.example
```

A value this command would have refused to grant can still be removed. That is how `127.0.0.1` or `co.uk` leaves a file that was edited by hand.

**When to run it:** you no longer want that entry's secret sent to that host.

**What it is not for:** deleting the vault entry, or changing `allow_entries`. An agent must not run it.

### psamvault policy hosts

List destination hosts. One entry, or every entry. An agent may run this. It prints hostnames and warnings, never a secret.

```bash
psamvault policy hosts
psamvault policy hosts ledger-key
pv policy hosts
```

A bad value already in the file is printed as a warning and is not treated as allowed. The file is not rewritten by listing it. `psamvault policy` with no subcommand lists every command, grouped by what it controls.

**When to run it:** you want to see what an entry may be sent to, or why a value in the file is being ignored.

**What it is not for:** granting a host. Listing does not change the file.

## MCP tool allow list

`allow_hosts` is where a secret may be sent. `entries["<entry>"].allow_tools` is which MCP tool may use it. The two lists are independent. There is no MCP tool that adds either one. The dashboard's [Agent permissions](../guides/web-dashboard.md#agent-permissions) page changes the same lists.

`mcp_use` in [policy.json](configuration.md#policyjson) says what happens to a tool that is not listed. `audit` records each use and does not refuse it. `enforce` refuses anything not listed. `off` does not consult the list. When the key is absent, the installed psamvault-mcp decides: before 0.7.0 it acts like `audit`, and from 0.7.0 it allows only `use_credential`, `browser_login` and `verify_api_key` for an entry that lists nothing.

`ask_each_time` is the flag for a later in-chat yes or no. The CLI stores it. psamvault-mcp asks only when `mcp_use` is `enforce` and the tool is listed. `audit` and `off` do not ask, even when the flag is true. This command does not prompt you when a tool runs.

When `mcp_use` is missing, `psamvault policy tools` and `psamvault policy mcp-use` with no mode say so, and what each psamvault-mcp version does about it. With an explicit mode they print that mode. `psamvault policy hosts` does not mention it.

This is not the reveal list. `allow_entries`, and `psamvault approve`, decide who may *print* a secret. Allowing `use_credential` does not let an agent run `psamvault get`.

### psamvault policy allow-tool

Allow one MCP tool to use one entry. A human runs this in their own terminal.

```bash
psamvault policy allow-tool ledger-key use_credential
psamvault policy allow-tool github.com browser_login
pv policy allow-tool ledger-key run_with_credential
```

| Argument | What it does |
|---|---|
| `entry` *(required)* | The vault name the MCP looks up: a site, an API key name, or a note title |
| `tool` *(required)* | One tool that decrypts a secret: `use_credential`, `run_with_credential`, `browser_login`, `export_key_to_mcp_config`, `export_key_to_env_file`, or `verify_api_key` |

The name is stored in lower case. The command then asks you to confirm. Both stdin and stdout must be a terminal, so a pipe cannot answer. The caller is classified the same way a reveal is. An agent is refused, and the refusal is an audit row. A successful grant is an audit row too (`granted`, with `tool`). The row names the entry and the tool. It never contains a secret.

Refused, with no write: a discovery tool (`list_api_keys`, `list_vault_sites`, `get_username_for_site`, `get_version`, and the others that do not decrypt a secret), a typo, an empty name. Those tools are not gated by this list.

If the entry does not exist, the command says so and still saves the tool when you confirm. Granting a tool does not set `mcp_use`. While the mode is `audit`, the new line is recorded and an unlisted tool is still allowed. The command says that, and names `psamvault policy mcp-use enforce` as the switch.

Other keys in the file are kept, including `allow_hosts`, `reveal`, and `allow_commands` / `allow_inject`. Those last two are not enforced. The write is atomic and owner-only (`0600`).

**When to run it:** you want one MCP tool to be allowed to use one entry once you turn enforcement on, or you want the audit trail to show that tool as `listed` during grace.

**What it is not for:** revealing a secret, approving `psamvault get`, allowing a destination host, or turning enforcement on. An agent must not run it. `allow-host` is the sibling for hosts. This command is the sibling for tools.

### psamvault policy remove-tool

Remove one MCP tool from one entry. Same human-terminal rule, same audit row (`revoked`, with `tool`).

```bash
psamvault policy remove-tool ledger-key use_credential
pv policy remove-tool ledger-key use_credential
```

A value this command would have refused to grant can still be removed. That is how a typo leaves a file that was edited by hand.

**When to run it:** that tool should no longer use that entry. Under `enforce`, the next use is refused. Under `audit`, the next use is still allowed and the reason becomes `not-listed`.

**What it is not for:** deleting the vault entry, changing `allow_hosts`, or changing `allow_entries`. An agent must not run it.

### psamvault policy tools

List the MCP tools and the ask-each-time flag. One entry, or every entry that has either. The current `mcp_use` mode is printed first. An agent may run this. It prints tool names and warnings, never a secret, and never a destination host.

```bash
psamvault policy tools
psamvault policy tools ledger-key
pv policy tools
```

A bad token already in the file is printed as a warning. A tool-shaped name that is not one of the six tools above is kept and warned about. The file is not rewritten by listing it.

**When to run it:** you want to see which tools may use an entry, whether each use will ask, or which mode is in effect.

**What it is not for:** granting a tool. Listing does not change the file. `psamvault policy hosts` is the sibling that lists destinations.

### psamvault policy ask-each-time

Store the per-entry flag that tells psamvault-mcp to ask in chat before each use.

```bash
psamvault policy ask-each-time ledger-key on
psamvault policy ask-each-time ledger-key off
pv policy ask-each-time ledger-key on
```

| Argument | What it does |
|---|---|
| `entry` *(required)* | The vault name the flag applies to |
| `on` or `off` *(required)* | `on` writes `true`. `off` writes `false` |

A human runs this in a terminal. An agent is refused. A pipe cannot answer. The audit decision is `set`, with `ask` true or false. The flag does nothing by itself until psamvault-mcp reads it, and only while `mcp_use` is `enforce`. A tool that `enforce` already refuses is not asked. `audit` and `off` do not consult the flag.

**When to run it:** you want a yes or no in the chat before a particular entry is used, once enforcement is on. That question is the later option. This command is how you arm it. It is not a way to make `audit` start asking.

**What it is not for:** approving one reveal (`psamvault approve` does that, once, for a printed secret). Not for choosing which tool may run (`allow-tool`). Not for a prompt the CLI shows at use time. The CLI does not ask. An agent must not run it.

### psamvault policy mcp-use

Show or set the rollout mode.

```bash
psamvault policy mcp-use
psamvault policy mcp-use enforce
psamvault policy mcp-use audit
psamvault policy mcp-use off
pv policy mcp-use
```

With no mode, this prints the effective mode and what it does. An agent may run that. With `audit`, `enforce` or `off`, a human confirms in a terminal. An agent is refused. A pipe cannot answer. The audit decision is `set`, with `mcp_use` set to the new mode and `entry` null.

`enforce` says so before it writes when no entry lists a tool: every MCP use of a stored secret will then be refused until you grant one. That is the point of the warning. The command still does what you confirmed.

**When to run it:** `psamvault policy mcp-use` when you want to see the mode. `enforce` when the audit trail has shown you which tools are in use and you want anything else refused. `audit` to record without refusing. If the key is missing, `audit` writes `"audit"` after you confirm, which is what keeps every tool allowed with psamvault-mcp 0.7.0 and later, and what stops the notice. If the key is already `audit`, the command says so and does not rewrite the file. `off` when the list should be ignored and uses should still be recorded. An agent is refused for every set, including writing `audit` onto a file that did not have the key. Listing the mode stays allowed.

**What it is not for:** granting a tool, revealing a secret, or a silent migration. Nothing rewrites an old file to `enforce` on upgrade. An agent must not set it.

### psamvault policy mode

Give 1 to 3 entries their own mode. The rest of the vault keeps following `psamvault policy mcp-use`.

```bash
psamvault policy mode enforce ledger-key
psamvault policy mode enforce ledger-key github.com pypi
psamvault policy mode inherit ledger-key
pv policy mode enforce ledger-key
```

| Argument | What it does |
|---|---|
| `mode` *(required)* | `audit`, `enforce` or `off`, or `inherit` to remove the entry's own mode |
| `entries` *(required)* | 1 to 3 vault entry names. `inherit` takes any number |

No entry, or more than three, is an error and nothing changes. A human confirms once for all of them in a terminal, and an agent is refused. Each entry that changed gets an audit row (`set`, with the entry and the mode). Setting `enforce` names the entries that list no tool, because every MCP use of those is refused until you allow one.

psamvault-mcp 0.7.0 or later reads this. Earlier versions ignore it, so there `enforce` on one entry refuses nothing. [A mode for one entry](configuration.md#a-mode-for-one-entry) says exactly what it covers.

**When to run it:** a few keys matter more than the rest, and you want unlisted uses of those refused while the vault stays on `audit`. Or the vault is on `enforce` and one entry should not be.

**What it is not for:** the whole vault (`mcp-use`), or listing a tool (`allow-tool`). An agent must not run it.

## MCP export files and the shell

Two settings cover the whole vault, not one entry. psamvault-mcp 0.6.0 warns about them and 0.7.0 enforces them.

### psamvault policy allow-path

Allow the MCP export tools to write a key into one file. `export_key_to_env_file` and `export_key_to_mcp_config` write to the agent host's own file, such as `~/.hermes/.env`. From psamvault-mcp 0.7.0, any other file an agent names is refused unless it is listed here.

```bash
psamvault policy allow-path ~/project/.env
pv policy allow-path ~/project/.env
```

The absolute path is added to `export_paths` in `policy.json`. A human confirms in a terminal, an agent is refused, and the grant is an audit row (`granted`, with the path as `entry`). A folder is refused, because it would cover files you have not seen. So is a file under `~/.psamvault`.

**When to run it:** an export was refused, or carried a warning, for a file you do want the key in.

**What it is not for:** writing the key. It stays with the export tool, and it is stored in that file in plaintext.

### psamvault policy remove-path

Take one file off the list. Same human-terminal rule, same audit row (`revoked`). The file, and any key already in it, stay as they are.

```bash
psamvault policy remove-path ~/project/.env
```

**When to run it:** agents should no longer write keys into that file.

**What it is not for:** deleting the file or the key in it.

### psamvault policy paths

List the files. An agent may run this. It prints paths and warnings, never a secret.

```bash
psamvault policy paths
```

**When to run it:** you want to see which files an export may write.

**What it is not for:** allowing a file. Listing does not change anything.

### psamvault policy allow-shell

Show or set whether `run_with_credential` may use a shell. psamvault-mcp 0.7.0 and later start the program directly, so a pipe, `&&`, a redirect or `$(...)` is refused while this is off, which is the default.

```bash
psamvault policy allow-shell
psamvault policy allow-shell on
psamvault policy allow-shell off
```

With no argument it prints the setting, and an agent may run that. With `on` or `off`, a human confirms in a terminal, an agent is refused, and the audit decision is `set`. A glob such as `dist/*`, a leading `~`, and `NAME=value` in front of a program work either way.

**When to run it:** an agent has a command that cannot be split into separate calls.

**What it is not for:** one entry. The setting covers every secret in the vault, and with it on an agent can chain commands around one.

## Command groups

All commands are available at the root level and also under grouped sub-commands:

| Root shorthand | Grouped form |
|---|---|
| `psamvault login` | `psamvault auth login` |
| `psamvault add` | `psamvault vault add` |
| `psamvault site-list` | `psamvault vault site-list` |
| `psamvault generate-codes` | `psamvault recovery generate-codes` |
| `psamvault ak-add` | `psamvault ak add` |
| `psamvault open` | `psamvault browser open` |
| `psamvault changelog` | `psamvault changelog latest` |
| `psamvault upgrade` | `psamvault upgrade` |
| `psamvault export` | `psamvault export` |
| `psamvault import` | `psamvault import` |
| `psamvault uninstall` | `psamvault uninstall` |
| `psamvault backup create` | `psamvault backup create` |
| `psamvault restore` | `psamvault backup restore` |
| `psamvault approve` | `psamvault approve` |
| `psamvault policy allow-host` | `psamvault policy allow-host` |
| `psamvault policy allow-tool` | `psamvault policy allow-tool` |
| `psamvault policy mcp-use` | `psamvault policy mcp-use` |
| `psamvault dashboard` | — |

Run any group without a subcommand to see its full command table:

```bash
psamvault auth
psamvault vault
psamvault recovery
psamvault ak
psamvault browser
psamvault changelog
psamvault upgrade
psamvault export
psamvault import
psamvault backup
psamvault uninstall
psamvault approve --help
psamvault policy
```

### Grouped forms available in each group

Every command in this reference is also reachable through its group:

| Group | Subcommands |
|---|---|
| `psamvault auth` | `signup`, `login`, `logout`, `whoami`, `configure`, `config-show` |
| `psamvault vault` | `add`, `get`, `list`, `site-list`, `update`, `delete`, `generate`, `search` |
| `psamvault recovery` | `generate-codes`, `remaining-codes`, `recover` |
| `psamvault ak` | `add`, `get`, `list`, `update`, `delete` |
| `psamvault browser` | `open`, `install` |
| `psamvault note` | `add`, `get`, `list`, `update`, `delete` |
| `psamvault changelog` | `latest`, `all`, `show` |
| `psamvault backup` | `create`, `verify`, `status`, `rotate`, `revoke`, `restore` |
| `psamvault policy` | `allow-host`, `remove-host`, `hosts`, `allow-tool`, `remove-tool`, `tools`, `ask-each-time`, `mcp-use`, `mode`, `allow-path`, `remove-path`, `paths`, `allow-shell` |

`export`, `import`, `uninstall`, `upgrade`, `restore`, `approve` and `dashboard` are root-level commands with no group of their own; `psamvault backup restore` is the one grouped alias for `psamvault restore`. The policy commands exist only under `psamvault policy`.

## Related pages

- [Configuration](configuration.md) — every file, path and environment variable.
- [Backup and recovery](../guides/backup-and-recovery.md) — the runbook behind `backup` and `restore`.
- [Upgrading](../guides/upgrading.md) — the two upgrade tracks in full.
- [Web dashboard](../guides/web-dashboard.md) — the dashboard in full.
