# Unreleased Changes

<!--
  This file tracks changes that are not on PyPI yet. They collect on the branch of the next release
  (release/v0.10.1-prep), so main stays the same as the newest version on PyPI.
  When preparing a release:
    1. Copy entries into the CHANGELOG dict in changelog.py (scripts/release.py checks that dict; there is no CHANGELOG.md)
    2. Clear this file's content (keep the header)
    3. Bump version and publish
-->

## Added

- The dashboard is new. It has a side menu that folds, a dark theme by default, and four sets of colours to choose from in Settings, each in dark and light.
- The dashboard now does almost everything the terminal does: secure notes, one-time approvals, opening a site and signing in, backups, replacing the vault key, encrypted export and import, and creating an account.
- Agent permissions can be set in the dashboard, for everything or for one password or key. Giving agents more access asks for the login password. Taking it away does not, and can be undone.
- The dashboard lists the agents connected to psamvault-mcp and says whether each one works. This needs psamvault-mcp 0.9.0 or later.
- The login password can be changed while signed in, on the dashboard's "Login and recovery" page.
- An activity page shows who used or changed what, and what was refused. It shows 5 rows at first, and "See more" adds 5 more each time until all are shown.
- Password and API key lists show 5 rows at first, and "See more" shows all the rest.

## Changed

- Confirmation fields on the dashboard now say what to repeat: “Type the file passphrase again”, “Type the backup passphrase again” and “Type the new password again” instead of the vague “Type it again”.
- The dashboard's pages are built with Next.js and shadcn/ui components. Nothing changes for installing: the built pages come with the package.
- Agent permissions now show a short access summary for each password and key, with a Type column tagging each row Password or API key. Select one to open its actions just under that row in a labelled list and change them, with Allow all and Block all shortcuts. Allow all allows the six actions, and does not change where a secret may be sent or whether you are asked. Selecting the same row again closes the details panel.
- The theme selector on Settings uses the animated tabs from coss.com/ui.

## Fixed

- The dashboard's "Login and recovery" page loaded slowly because it fetched the profile, recovery codes and backup slots from the server one after another. They are now fetched together, and the page opens at once with the last answer while it is checked again.
- The dashboard's first action failed once with "session has expired" after another psamvault had renewed the login or replaced the vault key. It now reads the login again by itself.
- Opening the dashboard an hour or more after psamvault was last used could say "Your login has ended" while the login was fine. The page asked for passwords and keys at the same time, and both tried to renew the login with a token that works once.
- After `psamvault logout` in a terminal, an open dashboard kept working for up to an hour. It now asks for a sign-in.
- `psamvault upgrade` right after a release could change nothing and ask for a manual reinstall, because PyPI did not list the new version for pipx or uv yet. It now tries again for a minute, and then says to run it again later. (#140)
