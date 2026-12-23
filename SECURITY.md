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
| Login password | nowhere — typed each time | an Argon2id hash of the pepper-derived value |
| Pepper | OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) | never |
| Vault Encryption Key (VEK) | unwrapped into the keychain/memory during a session | only as an AES-256-GCM ciphertext |
| Passwords, API key values, notes | never persisted | ciphertext only |
| Entry labels: site names, usernames, login URLs, API key names and services, note titles and categories | shown in listings | **plaintext**, so entries can be listed and looked up |
| Recovery codes | wherever you wrote them down | an Argon2id hash of each code |
| Backup passphrase | nowhere | an Argon2id hash, used to verify a restore attempt |
| Recovery kit file | the path you chose (Desktop by default), mode `0600` | never |

The key chain is:

```
login password --HMAC-SHA256(pepper)--> master --PBKDF2-HMAC-SHA256(600k, kdf_salt)--> login key
login key --AES-256-GCM--> unwrap the encrypted VEK --> VEK --AES-256-GCM--> every entry
```

### What the server receives

What the server *stores* cannot open your vault. What it *receives* in some requests can, for as
long as it is handling them:

| When you | The server receives | Which can open |
|---|---|---|
| sign up, log in, or set a new password | the pepper-derived `master` value, not the password you typed | the login key, and with it the VEK |
| use a recovery code | the code itself, twice: once to check it and once to reset the password | the VEK copy wrapped under that code |
| restore from a backup passphrase | the passphrase itself, twice | the VEK copy in that backup slot |

The server checks each value against its Argon2id hash and does not store it. That protects you
from someone who steals the database. It does **not** protect you from someone who controls the
running server, or a server that logs request bodies: they could decrypt the vault of anyone who
logs in, recovers or restores while they have access.

This is a known weakness, not a design goal. The planned fix is a second key scheme that sends a
separate value for signing in, from which the vault key cannot be derived.

psamvault 0.5.5 to 0.8.0 also sent the notes on API keys in plaintext, beside the encrypted copy.
Later versions do not.

**Why the pepper makes a backup necessary.** The pepper is generated per device and never sent
to the server, so the same login password derives a different key on a different machine. That is
what makes a lost machine unloginable — and it is exactly why `psamvault backup create` +
`psamvault restore` exist. A restore re-derives a **fresh** pepper on the new machine, re-wraps
the same VEK under it, and stores that wrap; entries are never re-encrypted.

### What a backup contains

`psamvault backup create` wraps the VEK under a passphrase you choose, using
PBKDF2-HMAC-SHA256 (600,000 iterations, random salt) + AES-256-GCM, and places the wrap in two
independent places: a server-side slot, and a portable kit file (`0600`). The kit holds key
material only — no entry plaintext, no ciphertext, no pepper, no passphrase. The server stores
the wrapped VEK alongside an Argon2id hash of the passphrase, which exists solely to verify a
restore attempt.

### Why the restore endpoints are not an unauthenticated password reset

The server stores nothing that unwraps the VEK, so it cannot verify possession of the key itself.
A restore is therefore authenticated on the one thing the server *can* verify: an Argon2id
hash of the backup passphrase. Without that, a public endpoint that rewrites an account's login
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

The local dashboard reveals through the same gate. `pv dashboard` classifies the process that started it and uses that verdict for password, API-key and notes reveals, and for issuing recovery codes or restoring with a new set. An agent that started the dashboard is refused before those codes are generated or the restore begins, and the row is written on the denial and on an allow. The browser session is a one-time fragment token exchanged for an HttpOnly, SameSite=Strict cookie. The cookie is not the vault key. A request with no cookie is rejected before a reveal. A request that sends an Origin must use the dashboard's own origin for the port that was bound. A same-origin GET from the browser does not send Origin; that is accepted because the Host was already checked and the cookie is not sent cross-site. A POST with no Origin is rejected.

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
- Writing a policy file it owns makes the *policy* layer cooperative, not enforced. `psamvault policy allow-host`, `remove-host`, `allow-tool`, `remove-tool`, `ask-each-time` and `mcp-use` (when a mode is given) refuse an agent and require a real terminal, and every grant, removal or mode change is an audit row. That stops a well-behaved agent from granting itself a host or a tool. It does not stop an agent that writes `policy.json` itself. `allow_hosts` does not override the block on loopback, private, and link-local addresses. `allow_entries` remains the reveal list. `allow_tools` is which MCP tool may use an entry, and it refuses only after a human sets `mcp_use` to `enforce`. A missing `mcp_use` is still `audit` in this release: uses are recorded and an unlisted tool is not refused, so an upgrade does not lock an existing MCP user out. A later release will treat that absence as `enforce`. `psamvault policy tools` and `psamvault policy mcp-use` name that plan when the key is missing. An explicit `"audit"` does not. `ask_each_time` is a stored flag for an in-chat question, and the MCP consults it only under `enforce`. `audit` and `off` do not ask. The CLI does not ask. An MCP-use audit row names the entry, the tool, the decision and a closed reason, and it does not contain the secret.

The actual boundary is running the agent as a **different OS user** with no access to the user's
keychain and no read on `~/.psamvault`. That is the recommended hardening for anyone who needs a
real boundary; it costs the ability to share a session between the human and the agent.

## Known limitations

- **Rotating a backup passphrase does not invalidate a kit file that was already copied.** The VEK
  never changes, so a copy taken before a rotation still carries usable key material. Rotation
  revokes the *server* slot, and the CLI refuses a revoked slot while online; destroying the copies
  you no longer trust is on you. (`psamvault backup rotate` is the right command when it is the
  passphrase that leaked; nothing today disarms a kit file that was copied before it.) Real
  revocation requires rotating the VEK and re-encrypting every entry, which is not implemented.
- A kit file is not a data backup. If the server's data were lost, the kit would restore access to
  nothing — keep a `psamvault export` dump as well.

## Safe Harbor

Any security research conducted in good faith on the latest stable release of
psamvault is authorised. I will not take legal action against researchers who
report issues through the advisory process.
