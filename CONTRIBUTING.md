# Contributing to psamvault

Thank you for your interest in contributing! This guide will get you set up locally and explain how to submit changes.

AI agents working on this repository (releases, issues, pull requests) follow
[AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).

---

## Prerequisites

- Python 3.11 or higher
- [pipx](https://pipx.pypa.io) for running the CLI
- [git](https://git-scm.com)

---

## Local Setup

```bash
# 1. Clone the repository
git clone https://github.com/psam-717/psamvault-cli
cd psamvault-cli

# 2. Create and activate a virtual environment
python -m venv cli_venv
# Windows
.\cli_venv\Scripts\activate
# macOS/Linux
source cli_venv/bin/activate

# 3. Install dependencies in editable mode
pip install -e .
```

You can now run the CLI directly:

```bash
python main.py --help
python main.py --version
```

Or install it as a global command via pipx (editable):

```bash
pipx install -e .
psamvault --help
```

---

## Configure for local development

Run once after setup to generate your local pepper and point to the API:

```bash
psamvault configure
```

> ⚠️ `~/.psamvault/config.env` holds the API URL only. The pepper is in the OS keychain, not in that file. Never commit `config.env`. It is already listed in `.gitignore`.

---

## Running the tests

The suite needs pytest and three environment variables. `tests/conftest.py` sets them when they are unset, so a local `pytest` does not touch your OS keychain and does not need a Secret Service. CI (`.github/workflows/ci.yml`) sets the same three:

| Variable | Value |
|---|---|
| `PYTHON_KEYRING_BACKEND` | `keyring.backends.null.Keyring` |
| `PSAMVAULT_PEPPER` | 64 `a` characters |
| `PSAMVAULT_API_URL` | `https://test.example.com` |

The null backend discards secrets. It is for the test run only. Do not point a real install at it: `psamvault configure` refuses to pretend the pepper was saved.

Install the test tools. They are listed in the `dev` dependency group in `pyproject.toml`, next to `build` and `twine`:

```bash
pip install -e .
pip install pytest pytest-mock pytest-httpx pytest-timeout
```

pip 25.1 and later can install that group directly: `pip install -e . --group dev`.

```bash
python -m pytest tests/ -q --timeout=120 --timeout-method=thread
```

That is the command CI runs (CI adds `-v` and a `timeout` wrapper). `--timeout-method=thread` is what reports a stack when a test blocks in a syscall.

---

## Project Structure

```
cli/
├── main.py                  # CLI entrypoint, registers all commands
├── api_client.py            # HTTP client (wraps httpx)
├── config.py                # Loads config from file + OS keychain
├── crypto.py                # Encryption / key derivation logic
├── session.py               # Local session management (keychain + presence marker)
├── spinner.py               # Terminal spinner utility
├── changelog.py             # Changelog data, formatting helpers, upgrade notice
├── update_check.py          # Background PyPI version checker
├── command/
│   ├── auth_commands.py     # login, logout, signup, whoami, configure, migrate
│   ├── vault_commands.py    # add, get, list, site-list, update, delete, generate
│   ├── recovery_commands.py # generate-codes, remaining-codes, recover
│   ├── api_key_commands.py  # ak-add, ak-get, ak-list, ak-update, ak-delete
│   ├── browser_commands.py  # open (browser autofill with Playwright)
│   ├── changelog_command.py # changelog latest, all, show <version>
│   └── upgrade_command.py   # upgrade (pipx upgrade)
├── scripts/
│   └── release.py           # One-command GitHub release automation
├── pyproject.toml           # Package metadata and dependencies
├── README.md
├── CONTRIBUTING.md
└── LICENSE
```

---

## Making Changes

1. **Create a branch** from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```

2. **Make your changes** and test them locally.

3. **Commit** with a clear, conventional commit message:
   ```
   feat(vault): add --clipboard flag to get command
   fix(crypto): handle missing kdf_salt gracefully
   docs(README): add troubleshooting section
   ```

4. **Push** and open a Pull Request against `main`.

### Documentation changes

User documentation lives in `docs/` — the README is a landing page that links into it. Every page
carries front matter (`title`, `description`, `order`) because a website builds its navigation from
this repository: `order` values must be unique integers, and every page must be linked from
`docs/README.md`.

Before pushing a docs change, run the surface gate. It fails when the docs name a command, subcommand
or flag that the CLI does not register, and it checks the front matter and the orphan rule:

```bash
# macOS / Linux
./.venv/bin/python scripts/check-docs-surface.py
```

```powershell
# Windows (PowerShell)
.venv\Scripts\python.exe scripts\check-docs-surface.py
```

CI runs the same script as the `docs` job in `.github/workflows/ci.yml`, so a failure here is a failure
there. Why it exists: the docs showed `psamvault setup` for first-run setup — a command that has never
existed in this CLI — and it stayed there because nothing checked the prose against the registry.

That gate is *absolute*: it asks whether the documentation describes software that exists. The second
gate is *relative*: did **this** change bring the page that describes it? Run it before opening the PR —
it compares your branch against the branch it merges into, including your uncommitted work:

```bash
# macOS / Linux
./.venv/bin/python scripts/docs-touch-check.py
```

```powershell
# Windows (PowerShell)
.venv\Scripts\python.exe scripts\docs-touch-check.py
```

It fails when the change **adds** a command, flag or `PSAMVAULT_*` variable that no page names, or
**removes** one the docs still name — the failure the surface gate cannot see, because every existing
page stays true while the new surface goes unmentioned.

A behaviour change that touches no page is a warning, not a failure. If it genuinely needs no
documentation (test-only, pure refactor), record that decision rather than leaving it unsaid:

```bash
./.venv/bin/python scripts/docs-touch-check.py --allow-no-docs "pure refactor, no user-visible change"
```

CI runs it as the `docs-with-the-change` job (`Docs change with the code`). A PR that legitimately
needs no docs carries the **`docs-not-needed`** label — a maintainer's decision, printed in the job log.

---

## Commit Message Convention

We use [Conventional Commits](https://www.conventionalcommits.org):

| Type | When to use |
|------|-------------|
| `feat` | New feature |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `refactor` | Code change with no feature/fix |
| `chore` | Maintenance (deps, config) |
| `test` | Adding or updating tests |

---

## Security

If you find a security vulnerability, **do not open a public issue**. Please report it privately via [GitHub Security Advisories](https://github.com/psam-717/psamvault-cli/security/advisories/new).

---

## Code Style

- Follow [PEP 8](https://peps.python.org/pep-0008/)
- Use Python type hints where practical
- Keep functions focused and small
