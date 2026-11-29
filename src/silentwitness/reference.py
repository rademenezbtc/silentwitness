"""Wrapper around the vendored BIP 375 reference validators.

The official validator lives in third_party/bip375_reference (unchanged upstream code).
A BIP 375 vector set that was changed together with its validator (a draft such as
bip375@1.2.0) names its own copy in vectors/MANIFEST.json ("validator"), and cases built
from that set are judged with it: each validator agrees with its own vectors only.

Validators are imported lazily and only by the judge, so their top-level module names
(validator, dleq, bitcoin_test, secp256k1lab) never meet a signer's code. A non-official
validator package is loaded under its own module name and shares the official deps,
which must be identical (see its VENDORED.md).
"""

from __future__ import annotations

import importlib
import sys
import types
from functools import cache

from . import vectors as _vectors
from .vectors import REPO_ROOT

REF_DIR = REPO_ROOT / "third_party" / "bip375_reference"
CHECKS = ("psbt_structure", "ecdh_coverage", "input_eligibility", "output_scripts")


def _put_deps_on_path() -> None:
    for path in (REF_DIR, REF_DIR / "deps", REF_DIR / "deps" / "secp256k1lab" / "src"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))


@cache
def _checks(validator: str | None = None):
    """(BIP375PSBT class, check functions) of the official validator, or of the validator
    package at `validator` (a repo-relative path from the manifest)."""
    _put_deps_on_path()
    if validator is None:
        package = "validator"
    else:
        path = REPO_ROOT / validator
        package = "_sw_bip375_validator_" + "".join(ch if ch.isalnum() else "_" for ch in validator)
        if package not in sys.modules:
            mod = types.ModuleType(package)
            mod.__path__ = [str(path)]
            sys.modules[package] = mod
    psbt_mod = importlib.import_module(f"{package}.psbt_bip375")
    checks_mod = importlib.import_module(f"{package}.validate_psbt")
    fns = {
        "psbt_structure": checks_mod.validate_psbt_structure,
        "ecdh_coverage": checks_mod.validate_ecdh_coverage,
        "input_eligibility": checks_mod.validate_input_eligibility,
        "output_scripts": checks_mod.validate_output_scripts,
    }
    return psbt_mod.BIP375PSBT, fns


def validator_for(vector_set: str | None) -> str | None:
    """The validator path for a BIP 375 vector set, or None for the official validator."""
    if vector_set is None:
        return None
    return _vectors.entry(vector_set).get("validator")


def vector_set_of(source: str) -> str | None:
    """The BIP 375 vector set a case came from ('bip375-v1.2.0' -> 'bip375@1.2.0'), or None
    for cases that are not BIP 375 vectors (judged with the official validator)."""
    if not source.startswith("bip375-v"):
        return None
    name = f"bip375@{source.removeprefix('bip375-v')}"
    try:
        return _vectors.resolve(name)
    except _vectors.UnknownVectorSet:
        return None


def validate(
    psbt_b64: str, checks: tuple[str, ...] = CHECKS, vector_set: str | None = None
) -> tuple[bool, str]:
    """Run the BIP 375 reference checks with the validator of `vector_set` (default: the
    official one). Returns (valid, message)."""
    psbt_cls, fns = _checks(validator_for(vector_set))
    name = "psbt_structure"  # a draft validator can raise ValidationError while parsing
    try:
        psbt = psbt_cls.from_base64(psbt_b64)
        for name in checks:
            # The official validator returns (ok, message); the hardened draft returns None
            # and raises ValidationError instead.
            outcome = fns[name](psbt)
            if outcome is not None:
                ok, msg = outcome
                if not ok:
                    return False, f"{name}: {msg}"
    except Exception as e:  # malformed PSBT, or a draft validator's ValidationError
        if type(e).__name__ == "ValidationError":
            return False, f"{name}: {e}"
        return False, f"reference validator raised {type(e).__name__}: {e}"
    return True, "all BIP 375 checks passed"


def dleq_share(a: int, scan33: bytes, aux: bytes) -> tuple[bytes, bytes]:
    """ECDH share a*B_scan and its BIP 374 DLEQ proof, from the vendored reference code.

    Used only to build test PSBTs for a second signer's input; never by a signer."""
    _checks()  # puts the vendored packages on sys.path
    from dleq import dleq_generate_proof
    from secp256k1lab.secp256k1 import GE

    b = GE.from_bytes_compressed(scan33)
    proof = dleq_generate_proof(a, b, aux)
    assert proof is not None
    return (a * b).to_bytes_compressed(), proof
