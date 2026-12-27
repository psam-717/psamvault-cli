# Unreleased Changes

<!--
  This file tracks changes that are not on PyPI yet. They collect on the branch of the next release
  (release/v0.10.1-prep), so main stays the same as the newest version on PyPI.
  When preparing a release:
    1. Copy entries into the CHANGELOG dict in changelog.py (scripts/release.py checks that dict; there is no CHANGELOG.md)
    2. Clear this file's content (keep the header)
    3. Bump version and publish
-->

## Fixed

- `psamvault upgrade` right after a release could change nothing and ask for a manual reinstall, because PyPI did not list the new version for pipx or uv yet. It now tries again for a minute, and then says to run it again later. (#140)
