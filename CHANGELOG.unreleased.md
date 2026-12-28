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

- feat(browser): `psamvault open` uses Chrome, then Edge, then Playwright's Chromium — the first one that starts. `--browser` and `PSAMVAULT_BROWSER` choose `auto`, `chrome`, `msedge` or `chromium`
- feat(browser): add `psamvault browser install`, which downloads Playwright's Chromium with Playwright's browser cleanup disabled so other programs' browsers are not removed
- feat(upgrade): `psamvault upgrade` checks for a working browser after an upgrade when browser sign-in has been used and downloads Playwright's Chromium if none starts; `--no-browser` skips the check and download

## Fixed

- fix(browser): a browser that is installed but fails to start is reported with its own error, instead of being reported as not installed

## Tests

- test(browser): cover Chrome, Edge, Playwright's Chromium, a blocked browser, explicit choices and an unknown choice
