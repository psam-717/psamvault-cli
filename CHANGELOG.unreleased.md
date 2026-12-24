# Unreleased Changes

<!--
  This file tracks changes merged to main but not yet published to PyPI.
  When preparing a release:
    1. Copy entries into the CHANGELOG dict in changelog.py (scripts/release.py checks that dict; there is no CHANGELOG.md)
    2. Clear this file's content (keep the header)
    3. Bump version and publish
-->

## Fixed

- fix(api-keys): `psamvault ak-add` and `psamvault ak-update` no longer send the note in plaintext. It was already inside the encrypted entry, and 0.5.5 to 0.8.0 also sent a readable copy that the server stored. `psamvault ak-list` and `psamvault list` now read notes from the encrypted entry, decrypted on this machine, so they no longer show an old note after it was edited in the dashboard. A row that cannot be decrypted shows `(could not decrypt)` instead of its note

## Tests

- test(api-keys): the add and update request bodies have no `notes` field and do not contain the note text; the blob does. `ak-list` and `list` show the note from the blob, ignore a readable copy the server still has, and never print a key value

## Docs

- docs(security): SECURITY.md says what the server receives, not only what it stores. Logging in, using a recovery code and restoring from a backup passphrase each send a value that could open that vault, and entry labels such as site names and usernames are stored in plaintext. The README, the documentation landing page, the overview and the backup guide no longer say otherwise
- docs(commands): `ak-list` and `list` say that they decrypt API key notes on this machine
