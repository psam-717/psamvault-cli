# Security Policy

## Reporting a Vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

If you discover a security issue in psamvault, please report it privately via
[GitHub Security Advisories](https://github.com/psam-717/psamvault-cli/security/advisories/new).

You should receive a response within 48 hours. If you don't, please follow up
by mentioning @psam-717 in the advisory thread.

## What to include

- A clear description of the vulnerability
- Steps to reproduce (proof of concept is ideal)
- Affected versions
- Any potential mitigations you've identified

## What to expect

- I will acknowledge receipt within 48 hours
- I will aim to release a fix within 7 days for critical issues
- I will credit you in the release notes (unless you prefer to remain anonymous)

## Scope

This security policy covers the **psamvault CLI** repository. The backend API
(psam-vault-backend) is a separate service with its own security boundaries.

## Key material and recovery

The sensitive half of psamvault lives on your device, not on the server:

| Material | Where it lives | What the server stores |
|---|---|---|
| Login password | nowhere — typed each time | an Argon2id hash of the `auth` half derived from it |
| Pepper | OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) | never |
| Vault Encryption Key (VEK) | unwrapped into the keychain/memory during a session | only as an AES-256-GCM ciphertext |
| Passwords, API key values, notes, usernames | never persisted | ciphertext only |
| Entry labels: site names, login URLs, API key names and services, note titles and categories | shown in listings | **plaintext**, so entries can be listed and looked up |
| Recovery codes | wherever you wrote them down | an Argon2id hash of the `auth` half of each code |
| Backup passphrase | nowhere | an Argon2id hash of its `auth` half, used to verify a restore attempt |
| Recovery kit file | the path you chose (Desktop by default), mode `0600` | never |

The key chain, for an account made with or moved to psamvault 0.9 (encryption version 2), is:

```
pepper --HKDF("psamvault/v2/pepper")--> pepper2
login password --HMAC-SHA256(pepper2)--> PBKDF2-HMAC-SHA256(600k, kdf_salt) --> stretched
stretched --HKDF("psamvault/v2/auth")--> auth   sent to the server
stretched --HKDF("psamvault/v2/wrap")--> wrap   never leaves the machine
wrap --AES-256-GCM--> unwrap the encrypted VEK --> VEK --AES-256-GCM--> every entry
```

A backup passphrase and a recovery code go through Argon2id (3 passes, 64 MiB, 4 lanes) with the
account's `kdf_salt`, and are then split into `auth` and `wrap` the same way under labels of their own.

### What the server receives

| When you | The server receives | Which can open |
|---|---|---|
| sign up, log in, or set a new password | the `auth` half | nothing |
| use a recovery code | the `auth` half of the code | nothing |
| restore from a backup passphrase | the `auth` half of the passphrase | nothing |

HKDF is one-way, so neither the server nor someone who reads its requests can get from `auth` to
`wrap`. They can still **guess**: whoever holds `auth`, or the hash of it, can test guesses of a backup
passphrase, at the cost of one Argon2id run each. Use a long one. A recovery code has 130 random bits,
so guessing it is hopeless, and guessing a login password also needs the pepper.

**Accounts made before 0.9.** psamvault before 0.9 sent values that could open the vault: the
login key's input at every login, the recovery code itself, and the backup passphrase itself. An
account moves to the new scheme the next time you log in with 0.9 or later. What is left of the
old one after that:

- That login sends the old value one last time. The new keys are not derived from it, so a server that
  kept it, then or years ago, cannot compute `wrap`. It could have opened the vault key **before** the
  move, and the move keeps the vault key. If you think the server was compromised back then, run
  `psamvault rotate-key`. What it could read before that stays read.
- Your old recovery codes are deleted. Make new ones with `psamvault generate-codes`.
- A backup made before 0.9 still works, and restoring from it sends its passphrase. psamvault does that
  only when you run `psamvault restore --old-backup` or use the old kit file, never because the server
  asks. `psamvault backup rotate` replaces it.
- This machine remembers which accounts have moved, in `~/.psamvault/v2_accounts.json` as hashes, and
  refuses a server that asks for the old login again.

Changing the backups or the recovery codes, and deleting the account, need the login password again,
which the server checks. A stolen session token is not enough.

### What an entry is bound to

An entry written by 0.9 or later is encrypted together with your account id, its kind and its id, and
its name and login URL are sealed inside. If the server answers a request for `github.com` with the
entry of another site, or moves one entry's contents into another, the entry does not decrypt and nothing is
shown. An entry stored by an older version is not bound until you update it, and a server that kept a
copy of one can still answer with it in place of another. `psamvault rotate-key` binds every entry, and
the kept copies no longer decrypt. The server can also hide an entry or return an
older version of the same one, and the client cannot tell.

psamvault 0.5.5 to 0.8.0 also sent the notes on API keys in plaintext, beside the encrypted copy.
Later versions do not. Versions before 0.9 sent a readable copy of each site's username. This one
does not, and it shows the encrypted one.

**Why the pepper makes a backup necessary.** The pepper is generated per device and never sent
to the server, so the same login password derives a different key on a different machine. That is
what makes a lost machine unloginable — and it is exactly why `psamvault backup create` +
`psamvault restore` exist. A restore re-derives a **fresh** pepper on the new machine, re-wraps
the same VEK under it, and stores that wrap; entries are never re-encrypted.

### What a backup contains

`psamvault backup create` wraps the VEK under a passphrase you choose, using Argon2id
+ AES-256-GCM (a kit written before 0.9 used PBKDF2-HMAC-SHA256), and places the wrap in two
independent places: a server-side slot, and a portable kit file (`0600`). The kit holds key
material only — no entry plaintext, no ciphertext, no pepper, no passphrase. The server stores
the wrapped VEK alongside an Argon2id hash of the passphrase's `auth` half, which exists solely to verify a
restore attempt.

### Why the restore endpoints are not an unauthenticated password reset

The server stores nothing that unwraps the VEK, so it cannot verify possession of the key itself.
A restore is therefore authenticated on the one thing the server *can* verify: an Argon2id
hash of the backup passphrase's `auth` half. Without that, a public endpoint that rewrites an account's login
wrap would be a lockout/DoS vector by construction. The passphrase-verifying endpoints are also
rate-limited (5 attempts per hour), and a successful restore revokes every live refresh token so
an old session cannot outlive the rotation.

### Threat model, stated honestly

- Whoever holds the kit file **and** the passphrase holds your vault. The passphrase is the only
  thing between a found kit and your entries — use a long one (12 characters is the floor, not a
  target) and store it apart from the kit.
- A backup protects against *losing* a machine, not against a *compromised* one. Code running as
  you can read the OS keychain, the session state, and anything the CLI prints.
- `psamvault export --plaintext`, `psamvault get`, `ak-get`, `note-get`,
  `psamvault generate` (when it prints the password), and `psamvault generate-codes`
  print secrets in cleartext. `psamvault restore` does too when it offers a fresh
  set of recovery codes (`--no-codes` does not). `generate --save` without `--show`
  stores the password and does not print it. Treat shell history, process listings
  and terminal scrollback as untrusted. These are the commands the reveal guardrail
  below refuses in an agent context.

### The reveal guardrail — who may print a secret

The commands that emit secrets are `get`, `ak-get`, `note-get`, `export --plaintext`
(plus `--copy` on any of them), `generate` when it prints, `generate-codes`, and
`restore` when it will show recovery codes. Each one classifies its caller first and
refuses when the caller is a program. `generate` (a bare run, or `--save --show`) is
gated before the password is drawn or stored, so a refusal leaves nothing behind.
`--save` without `--show` is not a reveal. A bare `generate` passes no entry name, so
an approval cannot cover it. `--save --show` names the site, so one approval for that
site covers the print once. Recovery codes are gated before any prompt and before
anything is generated, stored, or restored, so a refusal cannot replace a set the
caller is not allowed to see, and it cannot leave a half-finished restore. No
per-entry approval covers them. `restore --no-codes` does not show codes and is not
gated. The design is deliberately layered, because each layer was measured to fail
on its own:

- **Explicit** — `PSAMVAULT_AGENT=1` (also what `psamvault --agent` sets). From the next
  psamvault-mcp release, `run_with_credential` exports it into the subprocess it spawns.
  psamvault-mcp 0.5.5 and earlier do not set it, so those child commands are classified
  `uncertain`. When the variable is set, this layer is deterministic, and it is the only
  layer an integration controls.
- **Host markers** — the identity a known runtime leaves in the environment: Hermes
  (`AI_AGENT`, `HERMES_AGENT`, and its terminal's `TERMINAL_CWD`/`TERMINAL_ENV`) and Claude Code
  (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`). Measured on a real agent shell, not assumed.
- **CI** — `CI=true` means no human is watching.
- **Ancestry** — the parent-process chain (Toolhelp32 on Windows, `/proc` on POSIX). Consulted
  only when the first three are silent and a reveal is pending, so ordinary commands pay nothing.
  It matches the ancestor's executable *path* (`...\hermes-agent\venv\...`) or a distinctly-named
  agent binary (`claude.exe`), never a bare `python.exe`/`node.exe` — and it deliberately does not
  match the desktop app's own install prefix, which would block the user's own terminal pane.

The local dashboard reveals through the same gate. `pv dashboard` classifies the process that started it and uses that verdict for password, API-key and notes reveals, and for issuing recovery codes or restoring with a new set. An agent that started the dashboard is refused before those codes are generated or the restore begins, and the row is written on the denial and on an allow. The browser session is a one-time fragment token exchanged for an HttpOnly, SameSite=Strict cookie. The cookie is not the vault key. A request with no cookie is rejected before a reveal. A request that sends an Origin must use the dashboard's own origin for the port that was bound. A same-origin GET from the browser does not send Origin; that is accepted because the Host was already checked and the cookie is not sent cross-site. A POST with no Origin is rejected. In the dashboard, a change that gives agents more access also needs the login password, checked on this computer and good for five minutes, and a dashboard that an agent started cannot change permissions or approve anything.

List and detail GETs do not return notes text. They return a `has_notes` flag. The notes text is a separate request that calls `require_reveal`. A save that arrives before that reveal does not replace the stored notes, including a body that sends an empty notes field.

Opening the browser puts that one-time address on the browser process command line, fragment included, until the page exchanges the token and the process drops the argument. That copy is accepted. The token is single-use and short-lived: the page posts it once, a wrong token does not spend the real one, and the success path does not print it in the terminal (scrollback would keep it longer than the command line does). Someone who can read another process's arguments on this machine can already read the OS keychain. The command line is not a second secret.

**What it stops.** A well-behaved agent — Hermes, Claude Code, Codex, Goose, OpenCode, a CI job —
running `psamvault get` or `psamvault generate` (when that command would print the
password) gets exit code 1 and a message naming the capability alternatives
(`use_credential`, `run_with_credential`, `browser_login`) and the one-shot human approval
(`psamvault approve <entry> --for-agent`). Every decision — `allow`, `deny`, or `discovery` for a search that revealed nothing — appends a
row to `~/.psamvault/audit.jsonl` naming the caller, the matched signal and the outcome. An agent cannot
approve itself: `approve` requires a real terminal (both stdin and stdout on a TTY), and an
approval covers exactly one entry for exactly one reveal.

**What it does not stop, and why that is acceptable.** This is a guardrail, not a security
boundary. Concretely, measured on Windows 2026-09-23:

- An agent that strips its markers *and* routes the invocation through a re-parenting stub
  (`env -i … psamvault get x` over MSYS `env.exe`) defeats both the marker list and the ancestry
  walk: Cygwin's fork points the child's Windows parent at a stub that exits immediately, so the
  chain ends there. The same scrub performed in-shell (`unset AI_AGENT …`) is still refused via
  ancestry, and a scrub that leaves `TERMINAL_*` in place is refused by the markers.
- An agent with the user's credentials can read the OS keychain and decrypt the vault directly,
  install a pristine copy of the CLI, edit or delete `policy.json` (a permissive `"reveal": "open"`
  disables the guardrail; a hand-written `entries.<name>.allow_hosts` grants a destination), or
  truncate the audit trail. The trail is evidence about well-behaved callers, not tamper-proof logging.
- Writing a policy file it owns makes the *policy* layer cooperative, not enforced. `psamvault policy allow-host`, `remove-host`, `allow-tool`, `remove-tool`, `ask-each-time`, `allow-path`, `remove-path`, `allow-shell`, `mode` and `mcp-use` (the last two when a value is given) refuse an agent and require a real terminal, and every grant, removal or mode change is an audit row. That stops a well-behaved agent from granting itself a host or a tool. It does not stop an agent that writes `policy.json` itself. `allow_hosts` does not override the block on loopback, private, and link-local addresses. `allow_entries` remains the reveal list. `allow_tools` is which MCP tool may use an entry, and `mcp_use` says whether an unlisted one is refused. When `mcp_use` is missing, psamvault-mcp before 0.7.0 records uses and refuses none, and from 0.7.0 it allows only `use_credential`, `browser_login` and `verify_api_key`. `psamvault policy tools` and `psamvault policy mcp-use` say so when the key is missing. `ask_each_time` is a stored flag for an in-chat question, and the MCP consults it only under `enforce`. `audit` and `off` do not ask. The CLI does not ask. An MCP-use audit row names the entry, the tool, the decision and a closed reason, and it does not contain the secret.

The actual boundary is running the agent as a **different OS user** with no access to the user's
keychain and no read on `~/.psamvault`. That is the recommended hardening for anyone who needs a
real boundary; it costs the ability to share a session between the human and the agent.

## Known limitations

- **Rotating a backup passphrase does not invalidate a kit file that was already copied.** It leaves
  the VEK as it is, so a copy taken before still carries a key that works. It revokes the *server* slot,
  and the CLI refuses a revoked slot while online. `psamvault backup rotate` is the right command when
  only the passphrase leaked. When a kit, a recovery code or a machine is in the wrong hands, use
  `psamvault rotate-key`.
- **`psamvault rotate-key` stops old copies of the key, not old copies of the data.** It makes a new VEK,
  re-encrypts every entry, and replaces the login's wrap, the backups and the recovery codes in one
  transaction. Someone who has the old VEK and an old copy of the database (a server backup, for example)
  can still decrypt that copy. Change the passwords that matter.
- A kit file is not a data backup. If the server's data were lost, the kit would restore access to
  nothing — keep a `psamvault export` dump as well.

## Safe Harbor

Any security research conducted in good faith on the latest stable release of
psamvault is authorised. I will not take legal action against researchers who
report issues through the advisory process.
