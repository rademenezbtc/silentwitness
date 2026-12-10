# Vendored: BIP 375 reference validator for vector set bip375@1.2.0 (draft)

Copied unchanged from [macgyver13/bips](https://github.com/macgyver13/bips), branch
`bip375-vector-regen`, directory `bip-0375/validator/`, at commit
`bd0bdedee98e54f78b091c39c8f626ee8fe4c912` (9 Dec 2026), the head of
[bitcoin/bips#2389](https://github.com/bitcoin/bips/pull/2389) and the same commit as the
pinned `vectors/bip375/v1.2.0/` file. Not merged in bitcoin/bips yet. It replaces the copy
from `5529b7793bbb7f915f3463be4f073d03aaa368f2` (24 Nov 2026, branch
`bip375-validator-hardening`).

Only `validator/` is copied. At this commit `bip-0375/deps/` differs from the official copy in
`third_party/bip375_reference/deps/` in one way: `bitcoin_test/messages.py` computes `hash160`
with a vendored pure-Python RIPEMD-160 (`bitcoin_test/crypto/ripemd160.py`) instead of
`hashlib.new("ripemd160")`. The result is the same wherever hashlib provides RIPEMD-160, so
this package keeps using the official deps.

The judge uses this validator for cases built from the bip375@1.2.0 vectors, and the
official one (`third_party/bip375_reference/`) for everything else. Each validator
agrees with every vector of its own version and not with the other's: vectors and
validator were changed together (input keys are now bound to their scriptPubKeys,
points are validated, and more), so a set must be judged by its own validator.

Licence: BSD-2-Clause, as BIP 375 and its reference code.

To update: re-copy `bip-0375/validator/` at the new commit, re-pin the vectors at the
same commit (`tools/fetch_vectors.py add-bip375 ... --force` for the same version number),
put the manifest entry's `validator` path back (the re-pin drops it), and renumber notes
keyed `<id>@1.2.0` in `scorecard/annotations.json` with `silentwitness diff-vectors`.
