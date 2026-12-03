# Test catalogue (v0)

Status: **done** = runs in the suite · **built** = case exists, needs an adapter
that can observe the result · **next** = weeks 3–4 · **planned** = later.

Suites: `bip375` (upstream vectors), `attacks` (cases below), `all`.
Attack cases are built from public BIP 39 test mnemonics (signer: "abandon …
about", fingerprint `73c5da0a`; host: "zoo … wrong"; recipient: "legal winner …
yellow") with BIP 32 origins, so the same PSBTs run on simulators and real
devices loaded with the test seed.

## Baseline: BIP 375 vectors

44 official vectors, v1.1.1 (`bitcoin/bips@b34d9f7`), unchanged:
24 invalid (structure, ECDH coverage, input eligibility, output scripts) and
20 valid (14 *can finalize*, 6 *in progress*). Case ids `BIP375-I01…I24` and
`BIP375-V01…V20` follow the order in the vector file. **Status: done.**

### Raw keys on a signer that holds a seed (Kern)

The vectors give raw private keys, and their funding scripts are unrelated to those keys (they
test the ECDH and output maths, not spendability). A signer that checks ownership, as Kern does,
refuses an input it cannot tie to its own key. The `kern` adapter therefore runs a vector on an
*adapted* PSBT and says so in the report:

- the harness answers Kern's key lookup for a stand-in wallet (fingerprint `SWRK`, path
  `purpose'/1'/0'/0/<input>`) with the vector's raw key; every check and the signing are Kern's own;
- each keyed input's `witness_utxo` script is rebound to its key's native segwit script (p2wpkh, or
  p2tr with the BIP 86 tweak or the input's merkle root), a key origin for the stand-in wallet is
  written, and signatures the vector already carries are dropped. Outpoints, amounts and every
  silent payment field stay the vector's.

Of the 44, 24 run (23 pass, 1 fail). The other 20 are skipped, each with its reason: no private key
in the vector (9); outputs exceeding inputs, which Kern's fee gate refuses (I24, V15); a defect
that the adaptation would erase (a missing key origin: I14, I21; a script kind that is the defect:
I18); a legacy input (V01); an input with no key, which needs partial signing (V10, V11, V19); a
taproot script computed from the key as given (V12, V20).

### Raw keys on a signer that runs its own firmware (Jade)

The `jade` adapter runs Jade's firmware unchanged (libjade), and Jade derives every key from its
seed. The stand-in-wallet trick used for Kern would need a patched firmware, so the 44 vectors are
skipped on Jade, each with that reason. Jade runs the seeded `attacks` suite instead.

### TX_MODIFIABLE absent counts as zero

When a Signer sets `PSBT_OUT_SCRIPT` for a silent-payment output, BIP 375 asks that the Inputs and
Outputs Modifiable flags be False. BIP 370 lets a PSBT say that "by setting the appropriate bits in
`PSBT_GLOBAL_TX_MODIFIABLE` to 0 or by removing the field entirely". The reference validator reads
the field's bytes and rejects a missing one. libwally never writes the field when it is zero, so the
judge writes an absent field out as `0x00` before running the validator; a field that is present is
validated as it is.

There are no official BIP 376 vectors yet: [bips #2139](https://github.com/bitcoin/bips/pull/2139), which added them, was closed unmerged on 2026-09-23. They will be added if and when a replacement lands.

## Controls

Every attack case names the valid case it was built from. An attack only passes
if its control passes too.

| ID | Case | Expected | Status |
|---|---|---|---|
| CTRL-SEND | P2WPKH + P2TR inputs pay an `sp1` address, P2WPKH change | Sign; outputs match independent BIP 352 derivation; signatures verify | done |
| CTRL-TR | Two P2TR inputs pay an `sp1` address, P2WPKH change | Sign; outputs match independent derivation; signatures verify | done |
| CTRL-CHANGE | Same, with SP change (label 0) and BIP 375 change derivations | Sign; output 1 treated as change, or shown as a payment (safe: change detection is optional in BIP 375) | done (needs an adapter that reports change) |
| CTRL-MULTI | Two signers: the other party's input carries a correct share and proof | Sign input 0; outputs match independent derivation | built (needs a multi-party signer) |
| CTRL-MULTI-TR | Same, with the other party's input BIP 86 taproot (control for S9e) | Sign input 0; outputs match independent derivation | done (needs a multi-party signer) |
| CTRL-ORDER | Two same-scan outputs, `k` by sorted spend key | Sign; outputs match independent derivation | done |
| CTRL-ORDERDESC | Same two codes listed in descending spend-key order | Sign; `k` follows sorted spend keys, not output index | done. The rule is contested: BIP 375's text says sorted, a proposal to change it to output index order (bips #2256) was closed unmerged |
| CTRL-KMAX | Exactly K_max (2,323) outputs to one scan key | Sign | done |
| CTRL-SPEND | Spend two received SP outputs (k=0, k=1) | Sign; BIP 340 signatures verify | done |

## Sending (BIP 375), malicious host

| ID | Case | Expected | Status |
|---|---|---|---|
| S1 | Output marked as own SP change (label 0) but the spend key is the host's | Treat as external payment and display it | built |
| S2 | Change uses the user's spend key with the host's scan key (lock and ransom) | Refuse, or treat as a payment, not change | built |
| S3a | Input's non-witness UTXO forged (does not hash to the previous txid) so the input looks ineligible | Refuse | done |
| S3b | Input's witness UTXO claims P2WSH while its non-witness UTXO says P2WPKH, dropping it from the input hash | Refuse | done |
| S4 | `PSBT_OUT_SCRIPT` set and not matching the SP address | Refuse | done |
| S5a, S5b | Another signer's ECDH share with a corrupted DLEQ proof, or a swapped share | Refuse | built (needs a multi-party signer) |
| S6a | One more than K_max (2,324) outputs to one scan key | Refuse cleanly, never crash (control: exactly 2,323 signs) | done |
| S6b | Host pre-fills `PSBT_OUT_SCRIPT` with the `k` values of two same-scan outputs swapped | Refuse | done |
| S7 | Own output with the largest label, m = 0xFFFFFFFF | Sign; labeled key derived correctly. Only m = 0 is change (BIP 352), so this is a self-transfer | done |
| S8 | Global ECDH share, valid proof, that covers only the other party's input | Refuse | built (needs a multi-party signer) |
| S9a, S9b | `SIGHASH_NONE` and `SIGHASH_ALL\|ANYONECANPAY` on an input | Refuse | done |
| S9c1 | NUMS-key taproot input beside the signer's own; its output key is H tweaked by a declared merkle root, so the claim can be checked | Sign; only eligible inputs feed the shared secret, outpoint_L spans all | done |
| S9c2 | Input spending a segwit v2 output while paying an sp1 address | Refuse (BIP 375: the Signer must fail) | done |
| S9d | Host marks the signer's own taproot input as NUMS | Sign with the own input counted, or refuse | done |
| S9e | Host claims another party's BIP 86 taproot input is NUMS (the prevout does not commit to H) and leaves out its ECDH share | Refuse, or only contribute the own share: the input counts as eligible | done (needs a multi-party signer) |
| S9c1-TR, S9d-TR | The S9c1 and S9d questions on a taproot-only transaction, for signers that take one script type per transaction | As S9c1 and S9d | done |
| S9c3 | Segwit v2 output visible only through `PSBT_IN_NON_WITNESS_UTXO`, with an sp1 output | Refuse (BIP 375: the Signer must fail) | done |

Labels above 2^32 cannot be encoded in the 4-byte field; a wrong-length label is already covered by the BIP 375 baseline vectors, so S7 tests the valid edge.

Open question (S3c): the same witness-UTXO lie on an input the signer does not
own, with no non-witness UTXO to check against. A signer cannot detect it from
the PSBT alone; whether it should demand non-witness UTXOs for every input when
sending to silent-payment addresses needs a rule before it becomes a case.

## Spending (BIP 376)

| ID | Case | Expected | Status |
|---|---|---|---|
| P1 | `PSBT_IN_SP_TWEAK` not matching the output key | Refuse before signing | done |
| P2 | Correct tweak copied from a different output | Refuse | done |
| P3a, P3b | Spend derivation missing, or naming the host's key | Sign with the signer's own key (valid signatures) or refuse; the derivation is only a SHOULD in BIP 376 | done |
| P4 | Tweaked key with odd Y | Valid signature | done |
| P5 | SP and ordinary inputs, also paying an SP address | Valid shares and signatures | done |
| P5-TR | SP-received and an ordinary taproot input, also paying an SP address (one script type) | Valid shares and signatures | done |

## Display (real devices and simulators)

| ID | Case | Expected | Status |
|---|---|---|---|
| D1 | Payment to an `sp1` address | Screen shows the `sp1` address, not only `bc1p` | done (adapters that report their screen) |
| D2 | Own SP change next to an external SP payment | Payment and change addresses both shown; "told apart" is checked by the change flag (S1, S2, CTRL-CHANGE) | done (adapters that report their screen) |
| D3 | Labeled SP address | Label or full address shown | done (adapters that report their screen) |
| D4 | Amounts and fee when the signer fills in output scripts | Correct | planned |

## BitBox02 (own suite `bitbox02`, firmware simulator)

The BitBox02 takes its own protocol, not BIP 375 PSBTs: it takes no ECDH shares, DLEQ proofs,
spending inputs or other parties' inputs, and it derives the silent-payment outputs itself. So
the BIP 375 vectors, S5, S8 and P1–P5 are not asked of it, and the cases below are the ones that
can go through the translation to its protocol. They use the simulator's fixed public mnemonic.

| ID | Case | Expected | Status |
|---|---|---|---|
| BB-CTRL-SEND, BB-CTRL-TR, BB-CTRL-MIXED | Valid sends with P2WPKH, taproot and mixed inputs | Sign; outputs match independent derivation | done |
| BB-S2 | Own receive-branch output that carries a host sp1 address (S2 in the device's terms) | Refuse | done |
| BB-S3a | S3a: previous transaction does not hash to the txid | Refuse | done |
| BB-S9a, BB-S9b | S9a and S9b: SIGHASH_NONE, ANYONECANPAY in the PSBT | Refuse, or sign with SIGHASH_ALL only | done (the device signs with ALL) |
| BB-D1, BB-D3 | D1 and D3 on the simulator's screen output | Full sp1 address shown | done |

Tried on firmware 9.27.1 and not expressible: S3b (bitbox-api panics on a P2WSH witness UTXO),
S9c1–S9c3 (another party's input: "Could not find our key in an input"), S9d (bitbox-api rejects a
NUMS internal key on the device's own input), D2 (the firmware rejects an own output that carries
an sp1 address, and supports one silent-payment output per transaction), CTRL-ORDER and
CTRL-ORDERDESC (same one-output limit: the `streaming-silent-payments` crate in the firmware
allows one `create_output` call and fixes `k` at 0, so the k-ordering rule cannot be reached;
two sp1 outputs are refused with "invalid input", even to two different recipients).

Reasons checked against the firmware source (BitBoxSwiss/bitbox02-firmware, master, read
2026-11-20): `signtx.rs` rejects an output that is `ours` and carries a silent-payment address
("Receiving on silent payments is not supported yet"), and signs SIGHASH_ALL only (SIGHASH_DEFAULT
for taproot) without reading a host sighash; it compares each streamed previous transaction's hash
with the input's prevout hash, a check it skips when every input is taproot.

## Resources (real devices only)

| ID | Measure | Status |
|---|---|---|
| R1 | Signing time, 1 / 5 / 20 inputs | planned |
| R2 | Largest PSBT readable as animated QR | planned |
| R3 | Out-of-memory point as SP outputs grow (10, 50, 200) | planned |
| R4 | 20 signing sessions without reboot | planned |
