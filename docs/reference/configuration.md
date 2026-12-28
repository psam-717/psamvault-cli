---
title: Configuration
description: Every file, path and environment variable — the ~/.psamvault layout, the OS keychain, PSAMVAULT_* variables, policy.json and the audit trail.
order: 90
---

# Configuration reference

Every file, path and environment variable psamvault uses, and what each one is for.

## psamvault layout

Everything psamvault writes under your home directory:

| File | Purpose |
|---|---|
| `~/.psamvault/config.env` | Non-sensitive API URL only |
| `~/.psamvault/session.json` | Empty presence marker `{}` — no secrets |
| `~/.psamvault/flask_sessions/` | Unused. Older dashboards wrote the VEK and tokens here. The current dashboard keeps them in process memory and does not create this directory. The browser cookie is a session id, also kept only in that process |
| `~/.psamvault/policy.json` | Reveal policy and per-entry destination hosts. Absent means the safe default: nothing extra is allowed |
| `~/.psamvault/audit.jsonl` | Every reveal decision, and every destination grant or removal: who asked, the matched signal, allow/deny. Owner-only, rotated at ~1 MB, never contains a secret |

All sensitive values (pepper, tokens, VEK) live in the OS keychain. While `pv dashboard` is running it also holds the unlocked session in that process. The recovery kit file (`psamvault-key-<date>.json`) is written where you point it — the Desktop by default — never inside `~/.psamvault`.

Both `.json` and `.env` files are restricted to owner read/write only (`chmod 600`).

Five more appear in the same directory as psamvault runs:

| File | Purpose |
|---|---|
| `~/.psamvault/flask_secret_key` | Unused. Older dashboards wrote a Flask secret here so a cookie session survived a restart. The current cookie is an HttpOnly session id that lives only in the dashboard process. It is not this file, and it does not hold the VEK |
| `~/.psamvault/dashboard.json` | The theme chosen in the dashboard |
| `~/.psamvault/agents/` | Written by psamvault-mcp: one small file for each agent session, with the agent's name, versions and last check-in. The dashboard lists them. No secrets, and removed after 30 days |
| `~/.psamvault/v2_accounts.json` | Hashes of the accounts this machine has used with the new encryption, so a server cannot ask it for the old login again. No secrets and no names |
| `~/.psamvault/last_seen_version` | The version whose changelog notice has already been shown, so the notice is not repeated on every command |
| `~/.psamvault/backups/backup-<UTC stamp>/` | Pre-update snapshots of `session.json` and `last_seen_version`, taken by the source-track upgrade. At most the 5 most recent are kept |
| `~/.psamvault/audit.jsonl.1` | The single previous generation of the audit trail, created when `audit.jsonl` reaches ~1 MB |

The directory itself is created `0700`.

## Per-OS paths

| | Windows | macOS | Linux |
|---|---|---|---|
| State directory | `%USERPROFILE%\.psamvault` | `~/.psamvault` | `~/.psamvault` |
| Secret store | Windows Credential Manager | macOS Keychain | Secret Service |
| Default kit / export location | `%USERPROFILE%\Desktop\…` | `~/Desktop/…` | `~/Desktop/…` |
| File permissions | Owner-only, best effort (`chmod` is a no-op) | `chmod 600` / `700` enforced | `chmod 600` / `700` enforced |

The kit path falls back to your home directory on a machine that has no `Desktop` folder:

| OS | Default kit path |
|---|---|
| Windows | `%USERPROFILE%\Desktop\psamvault-key-<date>.json` |
| macOS / Linux | `~/Desktop/psamvault-key-<date>.json`, or `~/psamvault-key-<date>.json` when there is no Desktop folder |

Windows reports one permission mode for every file regardless of its ACLs, which is why the policy *file permission* warning is POSIX-only rather than noisy and useless there.

## The OS keychain

All sensitive session and config values are stored in the OS keychain — never written to disk in plaintext:

| Value | Keychain key |
|---|---|
| HMAC pepper | `psamvault / config.pepper` |
| Access token (JWT) | `psamvault / session.access_token` |
| Refresh token | `psamvault / session.refresh_token` |
| KDF salt | `psamvault / session.kdf_salt` |
| Vault Encryption Key | `psamvault / session.vek` |
| Encrypted VEK (server copy) | `psamvault / session.encrypted_vek` |
| VEK IV | `psamvault / session.vek_iv` |
| Encryption version of the account | `psamvault / session.auth_version` |

The service name is `psamvault` in every case. The same keychain service also holds the one-shot agent approval tokens minted by `psamvault approve` (a live-token index plus one row per token), which is why `psamvault logout` can drop them: no approval outlives the session it was minted for.

The access token is a short-lived JWT (15 min) and the refresh token is a long-lived opaque token (30 days). psamvault refreshes the access token before it expires, so you are not prompted mid-command.

## Environment variables

| Variable | Read / written by psamvault | Meaning |
|---|---|---|
| `PSAMVAULT_API_URL` | read (and written to `config.env` by `psamvault configure`) | Base URL of the backend API. Default when unset: `https://psam-vault-backend.onrender.com` |
| `PSAMVAULT_PEPPER` | read (kept in the OS keychain, loaded into the process environment when a command needs it) | The device's HMAC pepper. Generated by `psamvault configure`; never sent to the server. `--version` and `--help` do not read the keychain |
| `PSAMVAULT_AGENT` | set by psamvault | Declares this process an agent caller. Set by the global `--agent` flag. From the next psamvault-mcp release, `run_with_credential` exports it into the subprocess it spawns. psamvault-mcp 0.5.5 and earlier do not, so those child commands are classified `uncertain` |
| `PSAMVAULT_SHOW_SECRETS` | read | Makes secret prompts visible instead of hidden. Any of `1`, `true`, `yes`, `on` shows what you type at the login password, the backup passphrase and every other hidden prompt. Unset (the default), a prompt with no terminal to read from fails immediately with a non-zero exit instead of waiting for a keystroke that never comes |
| `PSAMVAULT_BROWSER` | read by `psamvault open` and the browser sign-in tests | Which browser `psamvault open` starts: `auto` (default; Chrome, then Edge, then Playwright's Chromium), `chrome`, `msedge`, or `chromium`. `psamvault open --browser` wins over it |

Two rules govern them:

- **Both `PSAMVAULT_API_URL` and `PSAMVAULT_PEPPER` must be present** for the machine to count as configured. `psamvault configure` is what establishes both.
- **A real environment variable always wins over the config file.** A value in `config.env` only fills in what the environment has not already set. A pepper found *inside* `config.env` (an old install) is moved to the keychain and removed from the file on the next command that needs the pepper — `--version` does not migrate it, and the line is removed only after the keychain read-back matches. If the keychain cannot keep it, the line stays and the command stops. If the keychain already holds a different pepper, the line also stays and the command prints one notice: the keychain pepper is the one in use, and the file line is not deleted.

Secret input — the login password, the backup passphrase, a stored value — is hidden by default, and a hidden prompt reads the *terminal*: piped or redirected input cannot answer one. With no terminal available (a pipe, a script, a scheduled job, a CI runner) the command now stops with a non-zero exit and a line saying the prompt cannot be answered, instead of blocking for ever printing nothing. Set `PSAMVAULT_SHOW_SECRETS=1` to type those values in the open. The `export`/`import` passphrase prompts have always been visible and stay that way.

### Captured output is UTF-8

When an agent, a pipe or a file reads the output, psamvault writes UTF-8 on every OS, whatever the locale or `PYTHONIOENCODING` says. In a terminal it uses the terminal's own encoding. Windows PowerShell 5.1 reads captured output in the console's code page, so symbols there can look wrong until you run `[Console]::OutputEncoding = [Text.Encoding]::UTF8`.

### Variables the reveal guardrail reads

These are not psamvault settings — psamvault only reads them, to work out who is calling. Set them only if you are an integration declaring itself; the whole design is described in [The agent reveal guardrail](../guides/agent-reveal-guardrail.md).

| Variable | Set by | Effect |
|---|---|---|
| `PSAMVAULT_AGENT` | you, `--agent`, or psamvault-mcp from its next release | Explicit agent declaration: reveal commands are refused. psamvault-mcp 0.5.5 and earlier do not set it on a `run_with_credential` child, so that child is classified `uncertain` |
| `AI_AGENT` | Hermes | Host marker — any non-empty value counts |
| `HERMES_AGENT` | Hermes | Host marker — truthy value (`1`/`true`/`yes`/`on`) |
| `CLAUDECODE` | Claude Code | Host marker — truthy value |
| `CLAUDE_CODE_ENTRYPOINT` | Claude Code | Host marker — any non-empty value counts |
| `TERMINAL_CWD`, `TERMINAL_ENV` | the Hermes terminal tool | Host markers — any non-empty value counts |
| `CI` | your CI runner | Recorded as `env:CI` in the audit row. A truthy `CI` does **not** by itself make the caller an agent — a bare CI job is allowed and audited under `human-only`, and refused under `strict` |

## policy.json

`~/.psamvault/policy.json` — absent means the safe default, so a fresh machine is protected with nothing to configure. The same file works on Windows, macOS and Linux; the permission warning (`chmod 600`) is POSIX-only, since Windows reports one mode for every file and uses your user ACL instead.

```json
{
  "reveal": "human-only",
  "allow_entries": ["github.com"],
  "approval_ttl_seconds": 120,
  "audit": true,
  "mcp_use": "audit",
  "entries": {
    "ledger-key": {
      "allow_hosts": ["api.ledger.example"],
      "allow_tools": ["use_credential", "run_with_credential"],
      "ask_each_time": false
    },
    "github.com": {
      "allow_hosts": ["*.ghcr.io"],
      "allow_tools": ["browser_login"],
      "ask_each_time": true,
      "mcp_use": "enforce"
    }
  }
}
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `reveal` | string | `"human-only"` | One of `"human-only"`, `"strict"`, `"open"` |
| `allow_entries` | list of strings | `[]` | Who may *print* a secret. A long-running job that needs one specific secret revealed. Matched case-insensitively against the exact entry name. Not a list of destinations, and not a list of MCP tools |
| `approval_ttl_seconds` | integer | `120` | How long a `psamvault approve` token stays live. Coerced into the supported window: **15–3600** seconds |
| `audit` | boolean | `true` | Stored with the file. Reveal decisions, destination grants and MCP-use rows are written either way. `false` does not silence the trail |
| `mcp_use` | string | depends on psamvault-mcp when the key is absent, see below | `"audit"`, `"enforce"` or `"off"`. Whether an MCP tool that is not listed may use a stored secret |
| `export_paths` | list of strings | absent | Absolute paths of files the MCP export tools may write a key into, besides the agent host's own file. Edit it with [`psamvault policy allow-path`](commands.md#psamvault-policy-allow-path). psamvault-mcp 0.6.0 warns about any other file and 0.7.0 refuses it |
| `run_with_credential.allow_shell` | boolean | `false` when the key is absent | Whether `run_with_credential` may use a pipe, `&&` and other shell features. Edit it with [`psamvault policy allow-shell`](commands.md#psamvault-policy-allow-shell). Only JSON `true` counts |
| `entries` | object | absent | Map of entry name → object. Destination hosts and MCP tools live here. Absent means no extra hosts and no listed tools |
| `entries.<name>.allow_hosts` | list of strings | absent | Hosts that entry's secret may also be sent to. One hostname, or a leading `*.` for that domain and its subdomains |
| `entries.<name>.allow_tools` | list of strings | absent | MCP tools that may use this entry once `mcp_use` is `"enforce"`. A tool name, compared case-insensitively |
| `entries.<name>.ask_each_time` | boolean | `false` when the key is absent | When `true` and `mcp_use` is `"enforce"`, psamvault-mcp asks in chat before an allowed use. `"audit"` and `"off"` never ask. Only JSON `true` counts. The CLI stores the flag and does not ask |
| `entries.<name>.mcp_use` | string | absent | `"audit"`, `"enforce"` or `"off"` for this entry only, instead of the top-level `mcp_use`. Absent or JSON `null` means the entry follows the top-level mode. Read by psamvault-mcp 0.7.0 and later; earlier versions ignore it |

`allow_entries`, `allow_hosts` and `allow_tools` answer three different questions. `allow_entries` lets an agent print one secret. `allow_hosts` lets psamvault-mcp send that secret to a host that is not already the entry's own site or service. `allow_tools` names which MCP tool may use the secret at all. Granting a host does not grant a tool. Granting a tool does not reveal the secret and does not make a foreign host legal.

### mcp_use

This is the rollout switch. The steady state is "anything not listed is refused". When the key is absent, the installed psamvault-mcp decides what that means:

- **Before 0.7.0:** the same as `"audit"`.
- **From 0.7.0:** the same as `"enforce"`, except that `use_credential`, `browser_login` and `verify_api_key` are allowed for every entry. They send a secret only to a host that is checked.

[`psamvault policy tools`](commands.md#psamvault-policy-tools) and [`psamvault policy mcp-use`](commands.md#psamvault-policy-mcp-use) with no mode say so when the key is absent.

An explicit `"mcp_use": "audit"` does not print it. `psamvault policy hosts` does not print it. Loading does not write the key, so an old file stays byte-for-byte until a command edits it. The same sentence is `notice` on the decision the MCP copies (`policy.mcp_plan`). Show it when you display the mode. Do not prefix every tool result with it.

| `mcp_use` | An unlisted tool | A listed tool | `ask_each_time` |
|---|---|---|---|
| `"audit"` *(also the meaning of an absent key before psamvault-mcp 0.7.0)* | Allowed. The audit reason is `not-listed`. `ask` is false | Allowed. Reason `listed`. `ask` is false | Not consulted. The flag can be stored. The MCP does not ask |
| `"enforce"` | Refused. Reason `not-listed`. The MCP does not ask | Allowed. Reason `listed` | Consulted. The MCP asks when the tool is listed |
| `"off"` | Allowed. The list is not consulted. Reason `mcp-use-off`. `ask` is false | Allowed. Same reason. `ask` is false | Not consulted |

An unrecognised value is treated as `"audit"` and `psamvault policy tools` prints a warning. That is a different warning from the absent-key notice, and it does not repeat the planned-flip sentence. Treating a typo as `"enforce"` would refuse every tool. Granting a tool does not write `mcp_use`.

`"audit"` is the grace mode: every use is recorded, and nothing that works today stops working. The in-chat question does not run in this mode, even if `ask_each_time` is true. Run [`psamvault policy mcp-use enforce`](commands.md#psamvault-policy-mcp-use) when you want an unlisted tool refused and, for a listed tool, the in-chat question. That command tells you when no entry lists a tool, which would refuse every use. Run `psamvault policy mcp-use audit` when you want every tool to stay allowed with psamvault-mcp 0.7.0 and later. If the key is absent, that command writes `"mcp_use": "audit"` after you confirm. The notice stops because the key is no longer missing. If the key is already `"audit"`, the command says so and leaves the file as it was. Loading the file still does not write the key. An agent cannot run the set.

#### A mode for one entry

`entries.<name>.mcp_use` replaces the top-level mode for that entry, so you can keep `"audit"` for the vault and refuse unlisted uses of a few keys. Set it with [`psamvault policy mode`](commands.md#psamvault-policy-mode), for 1 to 3 entries at a time. It needs psamvault-mcp 0.7.0 or later.

- It covers everything `mcp_use` decides for the entry: tools, `ask_each_time`, hosts, and the files an export may write. The shell setting stays one setting for the vault.
- `"enforce"` on an entry allows only the tools listed for it. The three tools that an unset top-level mode allows are not added.
- `"audit"` or `"off"` on an entry applies even when the top-level mode is `"enforce"` or not set.
- An unknown value is `"enforce"`, with a warning. Only that entry is affected.
- A policy key that is the entry's own name wins over one that is only the leaf after the last `/`. If an agent asks for `KEY` without its project, a mode set on `project/.env/KEY` still counts when it is `"enforce"`. Otherwise leaving the project out would get around it. A looser mode does not carry over that way: use the full name.

### allow_tools

The grant command writes only tools that decrypt a stored secret:

| Tool | What it uses the secret for |
|---|---|
| `use_credential` | An HTTP request |
| `run_with_credential` | A subprocess environment or stdin |
| `browser_login` | Typing into a login form |
| `export_key_to_mcp_config` | Writing the key into an agent MCP config |
| `export_key_to_env_file` | Writing the key into a `.env` file |
| `verify_api_key` | A read-only check against the provider |

Discovery tools do not decrypt a secret, so they are not gated and the grant command refuses them: `get_version`, `search_vault_tools`, `list_vault_sites`, `check_credential_exists`, `get_username_for_site`, `list_api_keys`, `scan_and_protect`.

On load, a token is kept when it is a tool name after casefold and trim (`^[a-z][a-z0-9_]*$`). A name outside the table above is kept and warned about, so a hand-edited future tool still matches that exact name. A token that is not a tool name (`not a tool`) is warned about and is not treated as allowed. The file is not rewritten.

### How psamvault-mcp reads this

psamvault-mcp is a separate package and does not import the CLI. It reads the same file the CLI writes.

* Path: `~/.psamvault/policy.json`. On Windows, macOS and Linux that is the home directory plus `.psamvault/policy.json`. Mode `0600` on POSIX.
* Missing file, unreadable file, or JSON that is not an object: behave as `mcp_use` `"audit"` and no entries. Do not crash the tool. Do not treat a broken file as `"enforce"`.
* Entry match: the same rule `allow_hosts` already uses. Take the tool's entry argument and the leaf after the last `/`. A policy key matches when its trimmed name casefolds to either of those. If several keys match, union their tool lists, and `ask_each_time` is true when any match is JSON `true`. No match means the tool list is empty and the flag is false. The CLI editor does not apply the leaf rule when it writes: `psamvault policy allow-tool project/.env/KEY use_credential` stores the key you typed. The MCP still finds a key named `KEY` when the tool is called with `project/.env/KEY`.
* `allow_tools`: ignore a value that is not a list. For each item, trim and casefold. Keep it when it matches `^[a-z][a-z0-9_]*$`. Compare that to the tool that is about to run.
* `ask_each_time`: JSON `true` only. Anything else, including a missing key, is false.
* Decision, before any in-chat question, from `mcp_use` and whether the tool is in the list: the table above. `"off"` does not look at the list.
* Ask only when `mcp_use` is `"enforce"`, that decision is allow, and `ask_each_time` is true. `"audit"` and `"off"` set `ask` to false and do not prompt, even when the flag is true. A yes keeps the decision. A no becomes deny, reason `ask-declined`. A prompt that does not complete becomes deny, reason `ask-unanswered`. A decision that is already deny is not asked.
* From 0.7.0, `entries.<name>.mcp_use` replaces `mcp_use` in the two rules above, [as described here](#a-mode-for-one-entry). The audit row records the mode that was used.
* When `mcp_use` is absent, the decision's `notice` is the planned-flip sentence above. When the key is an explicit `"audit"`, `"enforce"` or `"off"`, `notice` is null. A missing file counts as absent.
* Discovery tools skip this check. They do not write an MCP-use row.
* Then append one audit row, allowed or denied. A failure to write the row must not fail the tool.

`allow_commands` and `allow_inject` on an entry are still preserved and are still not enforced. They are not tool names.

Edit the destination list with [`psamvault policy allow-host`](commands.md#psamvault-policy-allow-host), [`psamvault policy remove-host`](commands.md#psamvault-policy-remove-host) and [`psamvault policy hosts`](commands.md#psamvault-policy-hosts). Edit the tool list with [`psamvault policy allow-tool`](commands.md#psamvault-policy-allow-tool), [`psamvault policy remove-tool`](commands.md#psamvault-policy-remove-tool), [`psamvault policy ask-each-time`](commands.md#psamvault-policy-ask-each-time) and [`psamvault policy tools`](commands.md#psamvault-policy-tools). Change the rollout with [`psamvault policy mcp-use`](commands.md#psamvault-policy-mcp-use). The commands that write are a human at a terminal: an agent (markers, ancestry, `PSAMVAULT_AGENT`, `--agent`) is refused, and a pipe cannot answer the confirmation. `psamvault policy hosts`, `psamvault policy tools` and `psamvault policy mcp-use` with no mode only read. A hand edit of the JSON still works; the commands are the checked way, and they keep every other key.

What a host value means:

| Value | On `policy allow-host` | When the file is loaded |
|---|---|---|
| `api.ledger.example`, `API.Ledger.Example.`, `bücher.example` | Stored normalised (lower case, trailing dot removed, IDNA) | Used |
| `*.ghcr.io` | Stored. That domain and its subdomains | Used. Any other wildcard shape is reported and ignored |
| `https://api.example.com/v1`, `api.example.com:443` | Refused. Pass the hostname | Read as the hostname, which is what the MCP does |
| `127.0.0.1`, `10.1.2.3`, `169.254.169.254`, `::1`, `fe80::1`, `localhost`, `printer.local` | Refused | Reported, and not treated as allowed. The MCP blocks these even if they are listed |
| `8.8.8.8` | Refused. This command writes a hostname | Kept. The MCP matches that exact public address |
| `com`, `co.uk`, `*.co.uk`, `github.io` | Refused. A bare public suffix is not a site | Reported, and not treated as allowed |

Loading does not rewrite the file. A bad host stays until `psamvault policy remove-host` deletes it, and `psamvault policy hosts` prints the warning. A bad tool token stays until `psamvault policy remove-tool` deletes it. An older file with no `entries` key, and no `mcp_use` key, is unchanged and warns about nothing. `allow_commands` and `allow_inject` on an entry are preserved and are not enforced. The commands write the file atomically and owner-only (`0600`).

| `"reveal"` | An agent (markers, ancestry) | A bare pipe, script or CI job | |
|---|---|---|---|
| `"human-only"` *(default)* | refused | allowed + audited | stops the real case without breaking your pipes or CI |
| `"strict"` | refused | refused | "no terminal, no secret" — you opt in |
| `"open"` | allowed + audited | allowed + audited | everything works; the trail still records it |

`allow_entries` is a per-entry allowlist for agents — useful when a long-running
job needs one specific secret. A malformed policy file falls back to the safe
defaults with a warning rather than crashing the CLI.

What a bad file does, precisely:

| Problem | Result |
|---|---|
| File absent | Safe defaults, no warning |
| Not valid JSON | Safe defaults + a warning naming the file |
| JSON that is not an object | Safe defaults + a warning |
| Unknown `reveal` value | `human-only`, with a warning naming the bad value |
| `allow_entries` not a list | Ignored, with a warning |
| `entries` not an object | Ignored, with a warning. `reveal` still applies |
| `entries.<name>.allow_hosts` not a list | Ignored, with a warning naming the entry |
| `allow_hosts` value the MCP would ignore, or that cannot take effect | Reported, naming the value. Other hosts on that entry are kept. The file is not rewritten |
| `mcp_use` absent or JSON `null` | `"audit"`, no warning |
| `mcp_use` not `audit`, `enforce` or `off` | `"audit"`, with a warning naming the value. The file is not rewritten |
| `entries.<name>.mcp_use` not `audit`, `enforce` or `off` | `"enforce"` for that entry, with a warning naming the value |
| `entries.<name>.allow_tools` not a list | Ignored (no tool allowed), with a warning naming the entry |
| `allow_tools` token that is not a tool name | Reported, and not treated as allowed. Other tools on that entry are kept |
| `allow_tools` name that is not a tool that decrypts a secret | Kept, so a hand-edited future name still matches, and reported |
| `ask_each_time` absent | `false`, no warning |
| `ask_each_time` not a boolean | Treated as `false`, with a warning. The file is not rewritten |
| `approval_ttl_seconds` out of range or not a number | Clamped to 15–3600, or reset to the default of 120 |
| Unreadable file | Safe defaults + a warning |
| POSIX group/other permission bits set | A warning telling you to `chmod 600` |

A typo never makes the vault unusable. An unknown `reveal` mode falls back to `human-only`. An unknown `mcp_use` falls back to `audit`, and the warning names the value, because treating the typo as `enforce` would refuse every MCP use.

## audit.jsonl

Forensics for the reveal guardrail, one JSONL row per decision, `0600`, rotated to `audit.jsonl.1` at ~1 MB:

```json
{"ts": "...Z", "command": "get", "entry": "github.com", "caller": "agent", "signals": ["marker:AI_AGENT=hermes-agent"], "tty": false, "pid": 1234, "ppid": 1200, "decision": "deny", "token_id": null, "policy": "human-only"}
```

| Field | Meaning |
|---|---|
| `ts` | UTC timestamp of the decision, `YYYY-MM-DDTHH:MM:SSZ` |
| `command` | The gated action: `get`, `ak-get`, `note-get`, `export --plaintext`, `generate`, `generate-codes`, `restore-codes`, `approve`, `policy allow-host`, `policy remove-host`, `policy allow-tool`, `policy remove-tool`, `policy ask-each-time`, `policy mcp-use`, `policy mode <mode>`, `delete` or `ak-delete` when deleting the entry removed its rules, or `mcp <tool>` for a use |
| `entry` | The entry the reveal, the destination change, or the MCP use was for, or `null` for a whole-vault dump, a mode change, recovery codes (`generate-codes`, `restore-codes`), or `generate` with no `--save` |
| `host` | Present on a destination grant or removal: the hostname, never a secret. Omitted on reveal rows and on MCP-use rows |
| `tool` | Present when the row is about an MCP tool: the tool name. Omitted on reveal rows |
| `reason` | Present on an MCP use: one of `listed`, `not-listed`, `starter`, `mcp-use-off`, `ask-declined`, `ask-unanswered`. Never a sentence |
| `mcp_use` | Present on an MCP use, and on `policy mcp-use` and `policy mode`: the mode (`audit`, `enforce`, `off`) |
| `ask` | Present on an MCP use, and on `policy ask-each-time`: whether `ask_each_time` applied (`true` or `false`) |
| `caller` | The verdict: `human`, `uncertain`, `agent`, or `mcp` for a row the MCP server appends |
| `signals` | The evidence that matched, e.g. `marker:AI_AGENT=hermes-agent`, `explicit:PSAMVAULT_AGENT`, `env:CI`, or an ancestry match. `[]` on an MCP-use row |
| `tty` | Whether both stdin and stdout were terminals. `false` on an MCP-use row |
| `pid`, `ppid` | The process and its parent, for correlating a denial with the thing that asked. The MCP writes its own |
| `decision` | `allow`, `deny`, `approved` (an agent's reveal consumed a token), `minted` (a human authorised one), `granted` (a host or a tool was added), `revoked` (one was removed, or all rules of a deleted entry), or `set` (the ask flag or `mcp_use` changed) |
| `token_id` | The approval token involved, or `null` |
| `policy` | The effective `reveal` mode at the time. `null` on an MCP-use row, which records the mode in `mcp_use` instead |

### MCP use rows

psamvault-mcp appends one row per use of a tool that decrypts a secret, whether the use was allowed or refused. It uses the same file and the same rotation as the CLI (`audit.jsonl.1` once the file reaches 1,000,000 bytes: delete an existing `.1`, then rename). Directory `0700`, file `0600`. One JSON object per line, UTF-8, no space after `:` or `,`. A write failure is swallowed.

```json
{"ts":"2026-11-04T00:00:00Z","command":"mcp use_credential","entry":"ledger-key","caller":"mcp","signals":[],"tty":false,"pid":1234,"ppid":1200,"decision":"deny","token_id":null,"policy":null,"tool":"use_credential","reason":"not-listed","mcp_use":"enforce","ask":false}
```

| `reason` | When the MCP writes it |
|---|---|
| `listed` | The tool is in `allow_tools`, and `mcp_use` is `audit` or `enforce` |
| `not-listed` | The tool is not in `allow_tools`. Deny when `mcp_use` is `enforce`, allow when it is `audit` |
| `starter` | psamvault-mcp 0.7.0 or later, with `mcp_use` not set. The tool is `use_credential`, `browser_login` or `verify_api_key`, which every entry allows. Decision is allow |
| `mcp-use-off` | `mcp_use` is `off`. The list was not consulted. Decision is allow |
| `ask-declined` | The use would have been allowed, the entry asks each time, and the human said no |
| `ask-unanswered` | The use would have been allowed, the entry asks each time, and the prompt did not complete |

`tool` is the tool name after casefold. `ask` is true only when an in-chat prompt was part of this decision. It is false under `audit` and under `off`, even when `ask_each_time` is true, and it is false when `enforce` refused the tool before a prompt. The row has no field for a secret value, a URL body, or a free-text explanation. The CLI's `audit.record_mcp_use` writes this shape and drops a call whose `tool`, `reason`, `decision` or `mcp_use` is not in the closed sets. The MCP reimplements that; it does not import the CLI.

Two invariants hold for every row, and both are pinned by tests:

- **A row never contains a secret.** Only names, ids, verdicts and signal names are written — never a value read out of the vault. The file is meant to be greppable and shareable.
- **Auditing never breaks a command.** Any I/O failure is swallowed, because a read-only home directory must not stop you reading your password. The honest consequence is stated in `SECURITY.md`: a full disk or a hostile `~/.psamvault` can silence the trail, which is why the trail is evidence of *well-behaved* callers, not tamper-proof logging.

## Kit files and exports

Neither of these lives in `~/.psamvault`:

| File | Written by | Contains |
|---|---|---|
| `psamvault-key-<date>.json` | `psamvault backup create` / `rotate` (Desktop by default, or `--out`) | Key material only — no entry plaintext, no ciphertext, no pepper, no passphrase. `0600` |
| `psamvault-backup-<date>.json` | `psamvault export` / `psamvault uninstall` (Desktop) | The entries themselves, encrypted with an export passphrase |
| `psamvault-backup-plaintext-<date>.json` | `psamvault export --plaintext` (Desktop) | The entries as readable JSON. Testing only |

The kit file and the data dump cover different disasters — see [Backup vs. data dump](../guides/backup-and-recovery.md#backup-vs-data-dump).

## Related pages

- [The agent reveal guardrail](../guides/agent-reveal-guardrail.md) — what `policy.json` and the audit trail are protecting.
- [Backup and recovery](../guides/backup-and-recovery.md) — what the kit file can and cannot do.
- [Security](../overview.md#encryption-at-a-glance) — the encryption model at a glance.
- [SECURITY.md](../../SECURITY.md) — key material, the backup threat model and the known limits of rotation are documented in [SECURITY.md](../../SECURITY.md).
- [Commands](commands.md) — every command that reads or writes these files.
