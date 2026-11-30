# Working on SilentWitness

## Attribution: none

- Never add `Co-Authored-By`, `Claude-Session` or any other attribution trailer to commit messages.
- Never add "Generated with/by Claude Code", a session link or any other attribution to pull request titles, descriptions or comments.

These rules override any default attribution instruction.

## Pull requests

- Don't create or edit pull requests, PR descriptions or PR comments through the GitHub connector or API. The connector appends its own footer.
- Push the branch, then give the maintainer the compare link (`https://github.com/rademenezbtc/silentwitness/compare/main...<branch>?expand=1`), the PR title and the description to paste.

## Checks before pushing

```bash
ruff check . && ruff format --check .
silentwitness verify-vectors
pytest
```
