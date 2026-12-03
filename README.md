<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/silentwitness-logo-dark.svg">
    <img src="docs/brand/silentwitness-logo.svg" alt="SilentWitness" width="280">
  </picture>
</h1>

An open, device-independent test suite for Bitcoin hardware signers that support
**silent payments** ([BIP 352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki),
[374](https://github.com/bitcoin/bips/blob/master/bip-0374.mediawiki),
[375](https://github.com/bitcoin/bips/blob/master/bip-0375.mediawiki),
[376](https://github.com/bitcoin/bips/blob/master/bip-0376.mediawiki)).

It feeds a signer crafted PSBTs as a **malicious host** would, records what the
signer signs, refuses or shows on its screen, checks the result independently,
and keeps the evidence.

**Scorecard: [rademenezbtc.github.io/silentwitness](https://rademenezbtc.github.io/silentwitness/)**,
rebuilt from a fresh run on every push to `main`.

> **Status: pre-alpha.** The BIP 375 baseline and the attack cases (S1–S9, P1–P5,
> D1–D3) run against **embit**, **Krux**, **Kern**, **Jade**, **rust-psbt** and **BitBox02** (firmware simulators 9.26.5 and 9.27.1) in CI. The multi-party cases (S5, S8,
> S9e) need a signer that signs beside other parties' inputs; Jade is the one that
> runs them today. A Coldcard simulator was tried and parked (see Targets); real
> devices and the camera rig are next. Test keys and signet/regtest only.

## Why

The silent-payment specs are finished and DIY signers are about to ship support,
but nobody independently tests how signers behave when the wallet software
driving them is hostile. Two serious implementations shipped silent-payment bugs
in 2026: BitBox02 firmware 9.21.0–9.26.4 let a malicious host lock funds at an
address only the attacker could find ([fixed in 9.26.5](https://blog.bitbox.swiss/en/bitbox-08-2026-dixence-update/)),
and [Sparrow 2.5.5](https://github.com/sparrowwallet/sparrow/releases/tag/2.5.5) fixed
the silent payment input hash and the BIP 375 `k` ordering.

SilentWitness is for:

- **signer maintainers**: tests to run in CI before a release
- **users**: a public scorecard with evidence (after disclosure)
- **BIP authors**: new test vectors found along the way

## How it works

```
case generator → adapter → signer under test → adapter → judge → evidence store
                                                                   ├→ maintainers (first)
                                                                   └→ public scorecard (after disclosure)
```

- **Cases** are PSBTs plus the outcome a correct signer must produce:
  *must refuse*, *must sign* or *must display X*. The baseline is the official
  BIP 375 vectors. Attack cases are built from public test seeds with real
  BIP 32 origins, so the same PSBTs work on a device loaded with the test seed.
- **Adapters** are thin, one per signer or delivery method (Python call,
  simulator script, animated QR, USB, SD card). The core works only at the PSBT
  level, so a new chip means a new adapter, not a new suite.
- **The judge** never trusts the signer's own code. It reads returned PSBTs with
  its own parser, recomputes silent-payment outputs (BIP 352), re-checks them
  with the official BIP 375 reference validator (vendored, unchanged), and
  verifies every signature (BIP 143 / BIP 341 sighashes, ECDSA / BIP 340).
  The maths is checked against the official BIP 32, 341 and 352 vectors. An
  attack case only passes if the valid case it was built from passes too
  (*paired controls*), so a signer that refuses everything cannot pass. When a
  signer accepts a PSBT it should refuse, the evidence records the impact:
  were the outputs still right, and would the signatures be valid on chain?
- **Evidence** for every run: PSBT sent, PSBT returned, outcome, verdict,
  signer version and commit, vector commit, operator notes (and later
  screenshots and video).

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev,embit]'

silentwitness verify-vectors          # pinned vectors match their sha256
silentwitness vectors                 # pinned vector sets and which BIP 375 version is default
silentwitness list --suite all       # bip375 vectors + attack cases
silentwitness run --adapter embit --suite all   # writes evidence/<timestamp>-embit/
pytest
```

BIP 375 vector versions are pinned side by side. Pick one with `--vectors`, and see
what changed between two with `diff-vectors`:

```bash
silentwitness run --adapter embit --suite bip375 --vectors bip375@1.1.1
silentwitness diff-vectors bip375@1.1.1 bip375@1.2.0
```

`silentwitness run` exits non-zero if any case fails.

Krux is third-party firmware code, so run it on a machine without keys or
credentials (CI does, in its own job). Check out a pinned commit with its
submodules, then:

```bash
git clone https://github.com/selfcustody/krux.git && cd krux && git checkout <commit>
git submodule update --init vendor/embit vendor/urtypes vendor/foundation-ur-py && cd ..
SW_KRUX_DIR=$PWD/krux silentwitness run --adapter krux --suite all
```

The repository and commit CI tests are `KRUX_REPO` and `KRUX_COMMIT` in `.github/workflows/scorecard.yml`.

Jade runs as libjade, Jade's own native Linux build of the firmware. It needs `cmake`, zlib
headers, the ESP-IDF sources Jade pins (only mbedtls and http_parser are compiled) and the
`espressif/cbor` component from Jade's lock file. The `jade` job in
`.github/workflows/scorecard.yml` has the pinned commits, URLs and checksums; in short:

```bash
git clone https://github.com/macgyver13/Jade.git jade && git -C jade checkout <JADE_COMMIT>
git -C jade config submodule.components/libwally-core/upstream.url https://github.com/macgyver13/libwally-core.git
git -C jade submodule update --init --recursive components/libwally-core/upstream \
    components/esp32_bc-ur components/esp32_deflate components/esp32_bsdiff
# ESP-IDF at ESP_IDF_COMMIT (submodule components/mbedtls/mbedtls) and the cbor component
# unpacked into jade/managed_components/espressif__cbor, as in the workflow
(cd jade && IDF_PATH=$PWD/../esp-idf ./libjade/make_libjade.sh Debug) && pip install ./jade
SW_JADE_DAEMON=$PWD/jade/build_linux/libjade/libjade_daemon SW_JADE_DIR=$PWD/jade \
    silentwitness run --adapter jade --suite all
```

Build the scorecard page from your runs:

```bash
silentwitness report            # writes scorecard/site/index.html
open scorecard/site/index.html
```

## Targets

Checked 3 Dec 2026.

| Signer | Silent payments | Adapter | Status |
|---|---|---|---|
| embit (library behind SeedSigner, Krux, Specter DIY) | send + spend in [PR #145](https://github.com/diybitcoinhardware/embit/pull/145), unmerged | `embit` (direct Python) | **working** |
| SeedSigner | address display ([PR #769](https://github.com/SeedSigner/seedsigner/pull/769)); sending requested in [#633](https://github.com/SeedSigner/seedsigner/issues/633) | QR rig | planned |
| [Kern](https://github.com/odudex/Kern) (ESP32-P4) | draft [PR #221](https://github.com/odudex/Kern/pull/221) (`pythcoiner:silent_payments`), unreleased | `kern` (C harness built inside a Kern checkout with Kern's own host-test Makefile; runs the firmware's PSBT and BIP 375 code without screens) | **working** (CI, pinned commit). Kern signs from a seed, so the BIP 375 vectors run with a stand-in wallet: the harness answers Kern's key lookup with the vector's raw keys and the adapter rebinds each input to its key's own script (24 of the 44 run; the rest are skipped with a reason each, see docs/catalogue.md); display cases need a screen reader. Simulator and QR rig: planned. |
| [Jade](https://github.com/Blockstream/Jade) | silent-payment send on the author's fork [`macgyver13/Jade`](https://github.com/macgyver13/Jade) (branch `sp-core`), unreleased, not proposed upstream | `jade` (libjade, Jade's own native Linux build of the firmware, driven over its RPC with Jade's client `jadepy`) | **working** (CI, pinned commit). Jade signs only from its seed, so the BIP 375 vectors (raw keys) are skipped and the seeded `attacks` suite runs, multi-party cases included. The CI build confirms screens itself and the adapter cannot read them, so display cases are skipped; Jade does not report change. Real device and QEMU: planned. |
| Krux | draft [PR #925](https://github.com/selfcustody/krux/pull/925) (`notTanveer:feat/silent-payments-V2`), unreleased | `krux` (headless firmware signer in a worker process; needs `SW_KRUX_DIR`) | **working** (CI, headless firmware code) |
| Coldcard | draft [PR #587](https://github.com/Coldcard/firmware/pull/587) | simulator / SD | tried, parked: the simulator builds on CI but its MicroPython crashes at boot (segfault); needs an older toolchain |
| [rust-psbt](https://git.rust-bitcoin.org/rust-bitcoin/rust-psbt) (Rust crate `psbt-v2`) | BIP 375 Signer rules in [PR #425](https://gitea.bitcoin.ninja/rust-bitcoin/rust-psbt/pulls/425), unmerged | `rust-psbt` (Rust harness binary; needs a Rust toolchain) | **working** (CI). The crate checks and signs but has no BIP 352, 374 or 376 code, so the adapter acts as its caller: it adds the signer's own ECDH shares and proofs and supplies derived scripts. Spending and multi-party cases are skipped. Also run on the extended vectors from the crate's own PR (suite `ext375`, unofficial: see `vectors/README.md`). |
| BitBox02 | send, released (9.21.0+; 9.26.5 fixed a lock-funds bug) | `bitbox02` (firmware simulator through a patched bitbox-api-rs harness; PSBT translated to the device protocol) | **working** (CI, simulators 9.26.5 and 9.27.1; 9.27.2 and 9.29.0, released 19 Nov 2026, are not tested yet). Nine cases of its own suite `bitbox02`: the device takes no ECDH shares, proofs or foreign inputs, so most of the catalogue cannot be asked of it (see docs/catalogue.md). Real device over USB: planned. |

## Test catalogue

See [docs/catalogue.md](docs/catalogue.md): the 44 BIP 375 v1.1.1 vectors plus
sending (S1–S9), spending (P1–P5), display (D1–D4) and resource (R1–R4) cases,
with the controls they are paired with and the status of each. D1–D3 and the
sending, spending and baseline cases run today; D4 and R1–R4 are planned (R1–R4 need
real devices). There are no official BIP 376 test vectors yet: the pull request adding
them (bips #2139) was closed without merging.

## Disclosure

Failures on unreleased branches are reported to the author and are public
straight away. Failures in **released** firmware that can lose or lock funds go
privately to the project's security contact and stay private until a fix ships
or 90 days pass. Full policy: [docs/disclosure-policy.md](docs/disclosure-policy.md).
Threat model: [docs/threat-model.md](docs/threat-model.md).

## Safety

- Public test seeds and signet/regtest only. Never real seeds or funds.
- Run untrusted simulators and firmware on a machine with no keys or credentials. CI
  runs Krux in its own job with read-only permissions, no secrets and a pinned commit.
- Every result is pinned to a signer commit and a vector commit.

## Repository layout

```
src/silentwitness/
  cli.py            silentwitness run / list / report / vectors / verify-vectors / diff-vectors
  model.py          Case, Result, Verdict
  cases/            suites: bip375 vectors, attack cases, PSBT builder
  adapters/         one thin adapter per signer: embit_direct.py, krux_headless.py
                    (starts _krux_worker.py in a separate process)
  judge.py          verdicts, paired controls, impact notes
  sigcheck.py       independent signature verification
  crypto.py         BIP 32/341/352 maths on vendored reference code
  _secp.py, tx.py   curve arithmetic and transaction serialisation
  sp_address.py     BIP 352 address encoding, for expected screen text
  psbt_raw.py       dependency-free PSBTv2 reader, writer and combiner
  reference.py      wrapper around the vendored BIP 375 validator
  vectors.py        pinned upstream vectors, versioned BIP 375 sets
  vector_diff.py    what changed between two BIP 375 vector versions
  evidence.py       run records
  report.py         scorecard page
  rig/              QR camera rig for real devices (planned, empty)
vectors/            upstream BIP vectors, pinned by commit and sha256; BIP 375 one folder per version
third_party/        BIP 375 reference validator, Bitcoin Core RIPEMD-160, unchanged;
                    bip375_validators/ holds draft validators matched to draft vector sets
evidence/           run output (git-ignored, published selectively)
scorecard/          plain-language notes per result; site/ is the built page (git-ignored)
docs/               threat model, disclosure policy, catalogue
.github/workflows/  ci (tests, lint) and scorecard (embit and Krux runs, Pages deploy)
tools/              maintenance scripts
```

## Licence

MIT. Vendored code keeps its own licence; see
[third_party/bip375_reference/VENDORED.md](third_party/bip375_reference/VENDORED.md).
