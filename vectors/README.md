# vectors/

Upstream BIP test vectors, pinned. `MANIFEST.json` records where every file came
from (repository and commit) and its sha256; the suite refuses to load a file that
does not match.

| File | Upstream |
|---|---|
| `bip352/send_and_receive_test_vectors.json` | `bip-0352/` |
| `bip341/wallet-test-vectors.json` | `bip-0341/` (sighash and tweak checks for the judge) |
| `bip374/test_vectors_*_proof.csv` | `bip-0374/` (DLEQ) |
| `bip375/v<version>/bip375_test_vectors.json` | `bip-0375/`, one folder per version (see below) |
| `ext375/rust-psbt-pr425-bip375.json` | **not a BIP**: [rust-psbt PR #425](https://gitea.bitcoin.ninja/rust-bitcoin/rust-psbt/pulls/425) test data (commit `eb4ccb2`, `tests/data/bip375.json`), synced with an extended BIP-375 generator. rust-psbt's own test format. Used by the `ext375` suite only. |

BIP 376 vectors are not merged yet ([bips #2139](https://github.com/bitcoin/bips/pull/2139)).

## BIP 375 versions

BIP 375 vectors change between versions, so each version is pinned in its own
folder and named `bip375@<version>` in the manifest:

| Set | Status | Source |
|---|---|---|
| `bip375@1.1.1` | official, **default** | bitcoin/bips `b34d9f7` |

- `status` is `official` (merged in bitcoin/bips) or `draft` (from a pull request or
  shared ahead of merge). The default (`defaults.bip375` in the manifest) is always
  an official version; adding a draft does not change it.
- Pick a set with `silentwitness run --vectors bip375@<version>`; `silentwitness vectors`
  lists them. Every run records the set it used (name, status, upstream, commit,
  sha256) in `run.json`, and the scorecard shows it under Run details.
- Case ids (`BIP375-I01`, `BIP375-V01`) are positions in one version's file, so the same
  id can be a different PSBT in another version. `silentwitness diff-vectors <old> <new>`
  lists what was renumbered, rewritten, added or removed. Scorecard notes in
  `scorecard/annotations.json` keyed by a plain id refer to v1.1.1; key a note for
  another version as `<id>@<version>` (for example `BIP375-I10@1.2.0`).
- The judge's reference validator (`third_party/bip375_reference/`) is vendored at the
  official version's commit. When running a draft set, the CLI warns: check any
  disagreement against the new vectors before calling it a signer bug.

## Updating

Official files, all from one bitcoin/bips commit:

```bash
python tools/fetch_vectors.py <bitcoin/bips commit>
```

The BIP 375 file lands in `bip375/v<version>/` and becomes the default; older versions
stay pinned. Entries marked `external` are kept as they are. Then re-copy
`third_party/bip375_reference/` at the same commit.

A draft BIP 375 version next to the others, from a GitHub fork or pull-request branch:

```bash
python tools/fetch_vectors.py add-bip375 --upstream https://github.com/<owner>/bips --commit <sha>
```

or from a file shared by hand (any host), recording where it came from:

```bash
python tools/fetch_vectors.py add-bip375 --upstream <repo url> --commit <sha> --from-file bip375_test_vectors.json
```

A version number already pinned with different bytes is refused (pass `--force` only
after checking why upstream changed the vectors without a new version).
