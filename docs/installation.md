---
title: Installation
description: Install psamvault on Windows, macOS or Linux and get to a working vault.
order: 20
---

# Installation

## Requirements

- **Python 3.11 or higher**
- [pipx](https://pipx.pypa.io) — the recommended installer for CLI tools

## Install with pipx (recommended)

[pipx](https://pipx.pypa.io) installs psamvault in an isolated environment and exposes it as a global command — the recommended way to install CLI tools.

```bash
pipx install psamvault
```

After installation, you can use either `psamvault` or the shorter `pv` alias:

```bash
psamvault --version
pv --version              # same thing, shorter to type
```

If you don't have pipx yet, Debian, Ubuntu and other [PEP 668](https://peps.python.org/pep-0668/) distributions refuse `pip install pipx` (`externally-managed-environment`). Install the distro package instead. A fresh box has an empty package index, so update it first — `sudo apt install pipx` otherwise stops with `Unable to locate package pipx`:

```bash
sudo apt update
sudo apt install pipx
pipx ensurepath
```

On a distribution that still allows user-site installs:

```bash
pip install pipx
pipx ensurepath
```

If there is no distro package and pip refuses, bootstrap pipx in its own virtual environment:

```bash
python3 -m venv ~/.pipx-bootstrap
~/.pipx-bootstrap/bin/pip install pipx
~/.pipx-bootstrap/bin/pipx ensurepath
```

Then restart your terminal and run `pipx install psamvault`. Do not pass `--break-system-packages`.

### Not using pipx?

psamvault is published on PyPI, so any PyPI-aware installer works — `pip install psamvault`, or `uv tool install psamvault`. `psamvault upgrade` drives whichever of pipx or `uv tool` owns the install, and pipx remains the documented default (see [Upgrading](guides/upgrading.md)).

## Install from source

```bash
git clone https://github.com/psam-717/psamvault-cli
cd psamvault-cli
pipx install -e .
```

A source checkout gets its own upgrade track — `psamvault upgrade` detects the install type automatically. See [Upgrading](guides/upgrading.md).

## Linux Secret Service

The pepper and the session tokens live in the OS keychain. `--version` and `--help` do not need it, and neither do `psamvault changelog` or `psamvault generate` (without `--save`). Printing that password is refused when the caller is an agent. `--save` stores it and, unless `--show` is passed, does not print it. Any command that reads or writes a secret does.

Linux uses the Secret Service (gnome-keyring over D-Bus). A desktop session usually starts one and unlocks it at login. A headless machine, a container, or an SSH login does not. Without a service, or with the collection still locked, the command stops on one line instead of a traceback or a prompt that never returns:

```text
✗ No OS keychain is available — on Linux install gnome-keyring, dbus-user-session and libsecret-tools, start a D-Bus session and unlock the keyring; on macOS or Windows unlock the login keychain (see the installation guide)
```

```text
✗ The OS keychain is locked — unlock it and run this command again (on Linux: echo -n '<password>' | gnome-keyring-daemon --replace --unlock --components=secrets; see the installation guide)
```

```text
✗ The OS keychain has no default collection — create and unlock a login keyring, then run this command again (on Linux: echo -n '<password>' | gnome-keyring-daemon --replace --unlock --components=secrets; see the installation guide)
```

psamvault does not write the pepper or the tokens to a file when the keychain cannot take them. The locked line and the no-default-collection line both mean a gnome-keyring daemon is already running. The command in both lines is:

```bash
echo -n '<unlock-password>' | gnome-keyring-daemon --replace --unlock --components=secrets
```

`--replace` tells every gnome-keyring daemon already running in this session to quit. This process then becomes the session daemon. `--unlock` reads the password on stdin and unlocks the login keyring, or creates that keyring when the data directory is empty. A locked login keyring is the second line. A daemon that has never had a login keyring — an empty data directory, and no unlock yet — is the third: keyring would otherwise call `create_collection`, and that call blocks on a GUI prompt. The same command creates the keyring in the process clients will talk to.

Plain `--unlock`, without `--replace`, does not unlock a daemon that is already running. That invocation reads the password, forks a second daemon, and exits 0. The original daemon keeps the Secret Service name, so a locked keychain stays locked and an empty store stays empty. `--replace` is what makes this process the one that unlocks or creates the login keyring.

When no daemon is running, `--replace` finds nothing to quit and starts normally, so the same command is also the first-time headless setup.

A headless setup that works on Debian and Ubuntu:

```bash
sudo apt install gnome-keyring dbus-user-session libsecret-tools
export DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
echo -n '<unlock-password>' | gnome-keyring-daemon --replace --unlock --components=secrets
"$(pipx environment --value PIPX_LOCAL_VENVS)/psamvault/bin/python" -c 'import keyring; print(keyring.get_keyring())'
```

The check uses the pipx environment's Python. `python3 -c 'import keyring; ...'` on the system interpreter fails with `ModuleNotFoundError: No module named 'keyring'` — the distro Python does not have that package. The line above should print:

```text
keyring.backends.SecretService.Keyring (priority: 5)
```

Export `DBUS_SESSION_BUS_ADDRESS` in every shell that runs psamvault; without it the keyring is not found and the "no OS keychain" line comes back. If `XDG_RUNTIME_DIR` is unset (a non-login shell), the daemon falls back to `~/.cache/keyring-*`. After `psamvault configure`, `secret-tool search --all service psamvault` shows the pepper entry.

## Browser autofill setup (one-time)

**Browser autofill needs Chrome or Edge, or Playwright's Chromium.** `psamvault open` starts Chrome first, then Edge, then Playwright's Chromium — whichever starts on your computer. Chrome and Edge are installed on most desktops, so usually there is nothing to set up. It does not use your own browser profile or your signed-in sessions; the session it keeps stays in `~/.psamvault/browser_sessions/`.

If neither Chrome nor Edge is installed, or you want Playwright's Chromium, run:

```bash
psamvault browser install
```

That downloads Playwright's Chromium and leaves browsers other programs use alone. `PSAMVAULT_BROWSER` (or `psamvault open --browser`) chooses one: `auto` (the default), `chrome`, `msedge`, or `chromium`.

An update of psamvault can bring a newer Playwright, which needs its own browser. When you have used browser sign-in before, `psamvault upgrade` checks for a working browser and downloads Playwright's Chromium if none starts; pass `--no-browser` to skip that. If a download fails, the upgrade still succeeds and prints `psamvault browser install`. `psamvault open` and **Open and sign in** on the dashboard print the same command when needed.

On a bare Linux server Playwright's Chromium also needs system libraries. That is a separate, sudo step:

```bash
sudo "$(pipx environment --value PIPX_LOCAL_VENVS)/psamvault/bin/playwright" install-deps chromium
```

## Version check

```bash
psamvault --version     # or -V — show the installed version
```

## First-run setup

### 1. Configure

Run this **once** after installing. It generates your pepper and saves the API URL.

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

> ⚠️ **Your pepper is stored in the OS keychain** (macOS Keychain, Windows Credential Manager, or Linux Secret Service). It is tied to this device — configuring psamvault on a new machine generates a different pepper, so your login password alone will not get you in there. Keep your recovery codes up to date, and set up a vault backup (`psamvault backup create`) — either one gets you back in on a new machine. See [Backup and recovery](guides/backup-and-recovery.md).

To review your current config:

```bash
psamvault config-show
```

### 2. Sign up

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

### 3. Log in

```bash
psamvault login
```

Decrypts your VEK locally using your login password. All sensitive session data — tokens, VEK, and kdf_salt — are stored in the **OS keychain**, not on disk. A lightweight presence marker (`~/.psamvault/session.json`) lets psamvault detect that you are logged in without reading any secrets from disk. All vault commands use this session — you won't be prompted for your password again until the session expires.

On a **new machine** your password alone is not enough: this device has its own pepper, so the login cannot derive the key that opens your vault. That is one of three reasons a login fails — the other two are a typo (a leading or trailing space is a different password) and an account password replaced by a restore on another machine — and `login` names all three instead of blaming the network. On a machine with no access yet, run `psamvault configure` and then `psamvault restore`; on a machine that still holds a session, `psamvault restore --force` — see [Backup and recovery](guides/backup-and-recovery.md).

### 4. Check who's logged in

```bash
psamvault whoami
```

### Migrate (one-time upgrade)

If you created your account before the master-password scheme was introduced, run this once to upgrade your authentication:

```bash
psamvault migrate
```

Your vault data is preserved. After migrating, regenerate your recovery codes with `psamvault generate-codes`.

## Where state lives

Everything psamvault writes on this machine lives under your home directory. Nothing sensitive is written to disk in plaintext — the pepper, the tokens and the VEK live in the OS keychain.

| Path | What it is |
|---|---|
| `~/.psamvault/config.env` | Non-sensitive API URL only |
| `~/.psamvault/session.json` | Empty presence marker `{}` — no secrets |
| `~/.psamvault/policy.json` | Reveal policy, destination hosts, and which MCP tools may use each entry. Absent means the safe reveal default, and MCP tool checks stay in audit (recorded, not refused) |
| `~/.psamvault/audit.jsonl` | Every reveal decision and every MCP use: who asked, the matched signal or the tool, allow/deny |
| OS keychain | The pepper and all session material |
| `psamvault-key-<date>.json` | A backup kit, written where you point it — the Desktop by default, never inside `~/.psamvault` |

The full layout, the keychain keys, the environment variables and the per-OS paths are in the [Configuration reference](reference/configuration.md).

## Upgrading a stale install

```bash
psamvault upgrade
```

Upgrades in place through the tool that owns the install — pipx, or `uv tool`. If the owning tool is not on your PATH, instructions are printed instead.

After every upgrade — `psamvault upgrade`, `pipx upgrade psamvault` or `uv tool upgrade psamvault` — the changelog for any new versions is shown automatically on the next command you run — you never need to remember to check. The upgrade tracks, pre-update snapshots and rollback hints are documented in [Upgrading](guides/upgrading.md).

## Uninstall

```bash
psamvault uninstall
```

Cleanly remove psamvault from your machine with an encrypted backup of all credentials. It fetches your entries, decrypts them locally, prompts for a passphrase and saves an encrypted export to `~/Desktop/psamvault-backup-<date>.json`, optionally deletes your account, then clears your local session, keychain entries and config files.

> If you have **no** backup slot, uninstall warns you before deleting the account: the export file would then be the only surviving copy of your data, and the vault key that decrypts it would be gone with the account.

The step-by-step list, the reinstall-and-import path, and the difference between a deleted account and a lost machine are in the [command reference](reference/commands.md#psamvault-uninstall).

## Next

- [Features](features.md) — what you can do once you are logged in.
- [Backup and recovery](guides/backup-and-recovery.md) — set up your way back in *before* you need it.
- [Commands](reference/commands.md) — every command, flag and example.
