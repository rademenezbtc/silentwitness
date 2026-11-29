# Vendored: BIP 375 reference validator for vector set bip375@1.2.0 (draft)

Copied unchanged from [macgyver13/bips](https://github.com/macgyver13/bips), branch
`bip375-validator-hardening`, directory `bip-0375/validator/`, at commit
`5529b7793bbb7f915f3463be4f073d03aaa368f2` (24 Nov 2026), the same commit as the
pinned `vectors/bip375/v1.2.0/` file. Not merged in bitcoin/bips yet.

Only `validator/` is copied: at that commit `bip-0375/deps/` (secp256k1lab, dleq,
bitcoin_test) is identical to the official copy in `third_party/bip375_reference/deps/`,
which this package uses.

The judge uses this validator for cases built from the bip375@1.2.0 vectors, and the
official one (`third_party/bip375_reference/`) for everything else. Each validator
agrees with every vector of its own version and not with the other's: vectors and
validator were changed together (input keys are now bound to their scriptPubKeys,
points are validated, and more), so a set must be judged by its own validator.

Licence: BSD-2-Clause, as BIP 375 and its reference code.

To update: re-copy `bip-0375/validator/` at the new commit, re-pin the vectors at the
same commit (`tools/fetch_vectors.py add-bip375 ...`), and keep the manifest entry's
`validator` path pointing here.
