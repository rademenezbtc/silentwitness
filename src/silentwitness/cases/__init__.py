"""Case suites. A suite is a named function returning a list of Cases.

Every suite function takes the BIP 375 vector set to use (``bip375@1.1.1``); suites
that do not use the BIP 375 vectors ignore it.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import cache

from .. import vectors
from ..model import Case
from .attacks import attack_cases
from .baseline import bip375_cases
from .bitbox02 import bitbox02_cases
from .ext375 import ext375_cases


def _all(v: str) -> list[Case]:
    return bip375_cases(v) + attack_cases()


SUITES: dict[str, Callable[[str], list[Case]]] = {
    "bip375": bip375_cases,
    "attacks": lambda v: attack_cases(),
    "all": _all,
    # Extended vectors from rust-psbt PR #425: not an official BIP version, so not in "all".
    "ext375": lambda v: ext375_cases(),
    "all-ext375": lambda v: _all(v) + ext375_cases(),
    # Keyed to the BitBox02 simulator's fixed seed, so only the bitbox02 adapter can sign them.
    "bitbox02": lambda v: bitbox02_cases(),
}


@cache
def _built(name: str, bip375: str) -> tuple[Case, ...]:
    # Building the attack cases computes DLEQ proofs, which takes seconds. Cases are frozen,
    # so every caller can share one build.
    return tuple(SUITES[name](bip375))


def get_suite(name: str, bip375: str = "bip375") -> list[Case]:
    """Cases of a suite, with the BIP 375 vectors of the given set (default: the pinned default)."""
    return list(_built(name, vectors.resolve(bip375)))
