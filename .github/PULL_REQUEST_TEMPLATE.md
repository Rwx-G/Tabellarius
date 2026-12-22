<!--
Copied from: github.com/Rwx-G/Lorica
Path: .github/PULL_REQUEST_TEMPLATE.md
Commit: 79da8e635ba2158754f5a50fcee103d7f0818bc3
Copyright 2026 Romain G.
License: Apache-2.0
Changed for Tabellarius: DCO sign-off, fuzz targets and the single scripts/check.sh gate in the checklist.
-->

## Summary

Brief description of what this PR does.

## Changes

- ...

## Type

- [ ] `feat` - New feature
- [ ] `fix` - Bug fix
- [ ] `refactor` - Code change that neither fixes a bug nor adds a feature
- [ ] `docs` - Documentation only
- [ ] `test` - Adding or updating tests
- [ ] `ci` - CI/CD changes
- [ ] `chore` - Maintenance

## Checklist

- [ ] Every commit, merges included, carries `Signed-off-by:` naming its author (`git commit -s`)
- [ ] Tests added/updated for the changes; a new parser of untrusted or on-disk bytes has a fuzz target with seeds
- [ ] `sh scripts/check.sh` passes
- [ ] CHANGELOG.md updated (if user-facing change)
- [ ] Doc comments on new public functions

## Testing

How was this tested? Include relevant commands or test output.
