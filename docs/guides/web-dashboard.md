---
title: Web dashboard
description: The local dashboard — how to start it, the login flow, and how it interacts with the OS keychain.
order: 70
---

# Web Dashboard

psamvault includes a **web dashboard**. Almost everything the terminal does can be done there: your passwords, API keys and notes, what agents may do, and your login, backup and recovery codes.

```bash
pv dashboard
pv dashboard --port 8500
```

Opens a local web server on [Waitress](https://docs.pylonsproject.org/projects/waitress/) (production-grade WSGI). The default listen port is **8500**, so the page is `http://localhost:8500`. If 8500 is already taken and you did not pass `--port`, the dashboard binds a free port and prints that URL — open the URL it prints, not 8500. `pv dashboard --port 8500` (or any other port) uses exactly that port. If it is busy, the command stops and names the port. It does not move to another one.

## The pages

The menu on the left leads to each page. The button at its top folds it down to icons.

| Page | What it is for | In the terminal |
|---|---|---|
| Passwords, API keys, Secure notes | View, copy, add, update and delete. **Open and sign in** opens a browser window with the login filled in. **Let an agent see it once** gives one agent one look in plain text | `add`, `get`, `update`, `delete`, `ak-*`, `note-*`, `open`, `approve` |
| Connected agents | Which agents run psamvault-mcp on this computer, whether they work, and what to do if one does not | |
| Agent permissions | What agents may do, for everything or for one password or key: tools, sites, shell commands, files, and whether to ask you each time | `policy` |
| Activity | Who used or changed what, and what was refused | the audit log |
| Login and recovery | Change the login password, make recovery codes, add or check a backup, replace the vault key, export and import | `generate-codes`, `backup`, `rotate-key`, `export`, `import` |
| Settings | Theme, account, versions | `whoami`, `changelog` |

Three things stay in the terminal: `pv configure`, `pv upgrade` and `pv uninstall`. So does a plain-text export.

### Passwords, API keys and notes

Each row has buttons to view, update and delete the item, and each opens a dialog. A list of passwords or API keys starts with 5 rows, and **See more** shows the rest. Search looks at every row, also the ones not shown yet. The button above the API keys chooses between all keys, standalone keys, keys of a project, one project, and keys found without a project name. Old copies are marked.

### Connected agents

Each agent session starts its own psamvault-mcp, and that server writes down which agent it serves and that it is still running, in `~/.psamvault/agents/`. The page reads those files. This needs psamvault-mcp 0.9.0 or later; older ones do not appear.

After an upgrade of psamvault-mcp, start a new session of each agent. An open one keeps running the old version.

| Status | Meaning |
|---|---|
| Healthy | Running, and it can open the vault |
| Needs attention | Running, but it is an old version, the keychain is locked, or the login has ended |
| Not responding | The process is there but has stopped checking in |
| Off | The agent closed |

The name is what the agent says it is called. It helps you recognise the agent. It proves nothing, and permissions never depend on it.

### Agent permissions

The rules are the ones in `~/.psamvault/policy.json`, so a change in the page counts for the terminal and for every agent, and the other way round.

- **Giving agents more** asks for your login password, and then not again for five minutes. The password is checked on this computer.
- **Taking access away** happens at once, and can be undone for a few seconds.
- A dashboard that an agent started shows the rules and cannot change them.

Below **Everywhere**, each password and key has one row with its type and its access: **Full access**, **Limited** with the number of allowed actions, or **Blocked**. **By a rule** means that a rule allows it, and not a permission you gave this item. Select a row to open its details under it:

| Part | What it does | In the terminal |
|---|---|---|
| What agents can do | Six actions: web request, sign in, check, run a command, write to a `.env` file, write to agent settings | `policy allow-tool`, `policy remove-tool` |
| Allow all | Allows each action that is still blocked. The sites, the rule and "Ask me in the chat each time" stay as they are | `policy allow-tool` for each action |
| Block all | Removes the actions you allowed and sets the rule to "Only what I allow". One Undo brings all of it back | `policy remove-tool`, then `policy mode enforce` |
| Rule for this one | A rule for this item instead of the one under Everywhere | `policy mode` |
| Ask me in the chat each time | The agent waits for your yes before each use | `policy ask-each-time` |
| Sites it may be sent to | More addresses besides the item's own | `policy allow-host`, `policy remove-host` |

"Allow and record" allows more than **Allow all**: an agent may then send the secret to any site, with a warning, and does not ask you first.

An action allowed by a rule for a bare key name covers that key in every project. Change it in the row of that rule. **Block all** on one project's key does not end it.

The four choices under **Everywhere** are `mcp_use` not set (Standard), `enforce` (Only what I allow), `audit` (Allow and record) and `off` (Don't check). See [policy](../reference/commands.md#mcp-tool-allow-list).

### Activity

The newest rows come first, 5 at a time. **See more** adds 5 more. The tabs narrow the list to what agents did, what you did, or what was refused.

### Login and recovery

The page shows what it last knew and checks it again each time you open it. Every task on it that makes, ends or copies a way into your vault asks for the login password.

### Themes

Settings has four sets of colours, each in dark and light, and "Same as computer". Dark is the default. The choice is kept in `~/.psamvault/dashboard.json`.

## How it works

- **Sign-in on this computer** — the signed-out page is one form for signing in, with **Forgot your password?**, **Restore from a backup** and **Create an account** on it. What you type is posted only to `127.0.0.1`. The vault key and the tokens stay in the dashboard process and the OS keychain. They are not in the page. If you sign in or out in a terminal, the page follows.
- **One read of the keychain** — tokens and the VEK are loaded from the OS keychain once, into the dashboard process. A tab change or a search does not read the keychain again and does not call the API. The browser cookie is a random session id, not the vault key or the tokens.
- **On-demand reveal** — passwords, API keys and notes are fetched when you press Show or Copy. They are not in the list, and they are not in the page source. A list row and a detail GET say `has_notes` and do not include the notes text. The list is one export of the vault and one export of the API keys, not one detail call per entry. Those responses carry ciphertext. This process decrypts only far enough to set `has_notes`, then drops the blob. The browser JSON has neither the notes text nor the ciphertext. The lightweight `GET /vault` and `GET /apikeys` lists do not carry the blob, so they cannot answer the flag. The form for updating shows notes as hidden, with a button to show them. Saving before that reveal does not replace the stored notes, even if the request body carries an empty notes field. After that, clearing the field and saving removes them. The reveal response is marked `Cache-Control: no-store`. A reveal uses the same gate as `psamvault get` and `psamvault ak-get`. Replacing recovery codes, and a restore that asks for a new set, use that same gate before anything is generated or stored. The caller is the process that started `pv dashboard`. An agent context is refused, and the old codes stay. Allow and deny each write an audit row.
- **Fresh code** — `pv dashboard` clears the dashboard's cached bytecode before it binds, so you are not served a previous install's routes. It does not kill whatever is already listening. A busy default port moves; an explicit `--port` that is busy stops.

## Login flow

1. Run `pv dashboard`. It opens `http://localhost:8500` (or the free port it printed) with a one-time token in the address fragment. The page posts that token once and then removes it from the address bar. Opening the bare address in another window has no session. The token is also an argument of the browser process until that exchange. That is covered under Security below.
2. If you're logged in via CLI, the dashboard loads your entries and API keys
3. If not, sign in on the page, or create an account. **Forgot your password?** asks for one recovery code and a new login password. **Restore from a backup**, for a new or wiped computer, asks for your backup passphrase, with a kit file if you have one, and a new login password, and then shows 8 new recovery codes once. An agent that started the dashboard is refused before that starts, and the account is not changed. The computer needs `pv configure` once before any of this.
4. If the login ends while the page is open, the sign-in page comes back and says so. When another psamvault has renewed the login or replaced the vault key in the meantime, the page picks that up by itself.
5. **Sign out** revokes the refresh token on the server and clears the local session, for the terminal and for agents too.
6. **Login and recovery** changes the login password while you are signed in, without a recovery code. It asks for the current one. Your other computers are signed out.

> **Security:** The dashboard binds `127.0.0.1` only, on the port it actually chose. It is not exposed to your network.

Requests are also checked against an allowed-host list for that port (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`); anything else is rejected with `403` before a route runs, so a site that DNS-rebinds its hostname to localhost cannot impersonate the dashboard.

Every `/api` route requires the cookie set by the one-time exchange. A request that sends an Origin must use `http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`, where `<port>` is the port this process bound — not a hardcoded 8500 when the dashboard moved. Chrome does not send Origin on a same-origin GET, so a GET with no Origin is accepted: the Host was already checked, and the cookie is `SameSite=Strict`, so another site does not attach it. A POST with no Origin, or with any other Origin, is rejected. The exchange is `POST /session`, which is not under `/api`, and the token is invalid after that one success. The cookie is `HttpOnly` and `SameSite=Strict`. It is not marked `Secure`, because this server is plain HTTP on localhost. The cookie value is not written to disk.

The launch token briefly appears on the browser's command line. `pv dashboard` has to hand the browser a URL, and the token lives in the fragment of that URL, so it is an argument of the browser process until the page posts it to `/session` and the process drops the argument. That is accepted. The token is single-use and short-lived: one successful exchange spends it, a wrong token does not spend the real one, and the terminal does not print the token when the browser opens (a line in scrollback would outlive the command-line copy). Anyone who can read another process's arguments on this machine can already read the OS keychain. The command line is how the browser is started, not a second place the secret is stored.

## How it interacts with the keychain

The dashboard never invents its own authentication — it borrows the session the CLI already established.

- **The page can sign you in, and it still does not hold the vault key.** Sign in, password reset, and restore run inside the local server, the same way `pv login`, `pv recover`, and `pv restore` do. The browser receives a username and, when you just generated them, the new recovery codes. It does not receive the vault key or the tokens. `pv configure` stays in the terminal, because it creates the device key.
- **The pepper still comes from the keychain.** On start-up the dashboard loads the configuration the CLI wrote, which pulls `PSAMVAULT_PEPPER` out of the OS keychain into the process environment so decryption works exactly as it does in the terminal.
- **A keychain that cannot be opened is an error on the page.** If a request finds the OS keychain missing, locked, or without a default collection, the response is that reason and what to do next — the same sentence the CLI prints — not an internal server error. The pepper and the tokens are not written to a file.
- **Session state stays in the dashboard process.** The VEK and tokens are not put in the cookie and are not written to `~/.psamvault/flask_sessions/`. They live in memory until you stop `pv dashboard` or sign out. The cookie is only the id that proves this browser exchanged the launch token. A list is reused for about 30 seconds; **Try again** fetches it again. Mutations update the list already on screen. Signing out clears the vault login and leaves the browser cookie in place, so the page can sign in again without a new launch token.
- **Bytecode is cleared; the port is not stolen.** `pv dashboard` deletes the dashboard's cached bytecode so a previous install's routes are not what you get. It does not kill a process that is already listening. If 8500 is busy and you omitted `--port`, the printed URL is the port it bound. An explicit `--port` that is busy is an error. Older installs may still have `flask_sessions/` and `flask_secret_key` on disk. This version does not read them.

The paths, permissions and environment variables above are catalogued in the [Configuration reference](../reference/configuration.md#psamvault-layout).

## Related pages

- [Configuration](../reference/configuration.md) — every file, path and environment variable.
- [Commands](../reference/commands.md#web-dashboard-command) — `psamvault dashboard`.
- [The agent reveal guardrail](agent-reveal-guardrail.md) — why a browser surface and a terminal surface are treated the same way.
