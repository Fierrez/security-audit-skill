# Git & repository security

A secret deleted from the current file still lives in history, forks, clones, and CI caches until it is rotated.

## Inspect

- Whether `.git/` exists and is complete (not a shallow clone). If history can't be inspected, state in the report: **"Git history was not analyzed."** Never claim historical secret safety.
- `.gitignore`: does it cover `.env*`, keys, dumps, build output, IDE files? Are any files matching those patterns actually tracked (`git ls-files`)?
- History scan: `python scripts/scan_secrets.py <path> --history` (read-only; reports each hit with commit short-hash, file, redacted value, and whether the same value is still in the working tree)
- Deleted sensitive files: `git log --all --diff-filter=D --name-only` filtered for `.env`, `*.pem`, `*.key`, `*.sql`, `*.dump`
- Branches, tags, stashes, and other refs that may hold unmerged secrets
- GitHub/GitLab config in the repo: Actions (see `infrastructure.md`), `CODEOWNERS`, branch protection hints, Dependabot/secret-scanning config
- Large committed binaries, backups, or databases

## Classify what you find

For each historical secret, say which applies:

```
Credential committed → later deleted → rotated? → still active?
```

You usually can't know whether it was rotated. Report it as "Unknown; assume active until the owner confirms rotation." Do not test it.

## Recommendation

Rotate first. History rewriting (`git filter-repo`, BFG) is optional cleanup and does not undo exposure, especially for public repos or forks. Enable push protection and secret scanning, add a pre-commit hook, and review repo visibility (private vs public) before the user uploads it to GitHub.

## Severity hints

Active credential in history of a public repo → Critical. In a private repo with limited collaborators → High (rotate anyway). Deleted and confirmed rotated → Info.
