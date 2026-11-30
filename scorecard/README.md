# scorecard/

`silentwitness report` builds `site/index.html` from the latest run of each
adapter in `evidence/`: one row of cells per signer, the notable results, and
every case with the PSBT sent and returned.

CI (`.github/workflows/scorecard.yml`) runs the suites on every push to `main`
and publishes the page to GitHub Pages.

`annotations.json` holds short plain-language explanations of results, keyed by
adapter and case id. Write one for every failure and skip, and only state what
the evidence shows.

Findings in released firmware never go here until the disclosure policy allows
(see `docs/disclosure-policy.md`).

## Triage

`triage.json` says what each wrong result (fail or unearned) turned out to be, once
someone has checked. The scorecard shows the label on the case and counts what is
still untriaged per signer.

| Label | Meaning |
|---|---|
| `bug` | The signer is wrong. |
| `vector-issue` | The vector or its expected result is wrong; report it upstream. |
| `spec-question` | The BIP does not settle what the signer should do. |
| `new-vector` | The test is newer than the signer's code; recheck once the signer is updated. |
| `harness` | Our adapter or judge misread the signer. |

Keys are `<case id>@<vector version>` for BIP 375 vectors (`BIP375-I16@1.2.0`), because
the same id is a different test in another version, and the plain id for attack
cases (`S3b`). Each entry has a `label`, a `note` saying what the evidence shows,
and usually the signer `commit` it was checked at; a run of a newer commit shows the
label as needing a recheck. An optional `link` points to an issue or PR.

```bash
silentwitness triage --evidence evidence   # what still needs triage, with its key
```

`pytest` checks the file: known labels, versioned keys, a note on every entry.
