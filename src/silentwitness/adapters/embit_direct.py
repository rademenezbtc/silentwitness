"""embit, driven directly from Python. Fastest adapter; runs in CI.

Targets the silent-payments work in diybitcoinhardware/embit#145 (pinned in
pyproject.toml). embit is the library under SeedSigner, Krux and Specter DIY.

Two paths:
- Cases with a seed (the attack suite): the signer flow a device runs.
  HDKey from the test mnemonic -> SilentPaymentsPSBT.from_base64 ->
  validate_sp() -> sign_with(root). Signing nothing counts as a refusal.
- Cases with raw keys (the BIP 375 vectors, which use placeholder UTXO
  scripts so keys cannot be matched from a seed): validate_sp() ->
  derive_sp_outputs_from_keys(), as embit's own vector tests do.

embit has no API that says which outputs it considers change, so this adapter
reports change as unknown and the judge skips change-classification checks.
"""

from __future__ import annotations

import importlib.metadata
import json
import time
from binascii import unhexlify

from .. import crypto, psbt_raw
from ..model import Case, Outcome, Result
from .base import Adapter, AdapterUnavailable


PSBT_IN_TAP_MERKLE_ROOT = 0x18


def _taproot_output_secret(secret: bytes, output_xonly: bytes, merkle_root: bytes) -> bytes:
    """The private key of a P2TR input's output key, with even Y as BIP 352 sums it.

    Vector sets give a taproot input's key in different forms: bip375@1.1.1 the
    already tweaked output key, bip375@1.2.0 the internal key. A key whose point
    is not the output key is tweaked first (BIP 341, with the input's merkle root
    if it has one).
    """
    d = int.from_bytes(secret, "big")
    if crypto.xonly(crypto.point(d)) != output_xonly:
        tweaked, output = crypto.taproot_output_key(d, merkle_root)
        if crypto.xonly(output) == output_xonly:
            d = tweaked
    return crypto.even_y_priv(d).to_bytes(32, "big")


class _MissingKey(Exception):
    pass


class EmbitDirect(Adapter):
    name = "embit"

    def __init__(self) -> None:
        try:
            from embit import bip32, bip39, ec
            from embit.base import EmbitError
            from embit.silent_payments import (
                SilentPaymentsPSBT,
                SPValidationError,
                get_eligible_inputs,
            )
        except ImportError as e:
            raise AdapterUnavailable(
                f"embit with silent payments is not installed ({e}); run: pip install -e '.[embit]'"
            ) from e
        self._ec = ec
        self._bip32, self._bip39 = bip32, bip39
        self._psbt_cls = SilentPaymentsPSBT
        self._eligible = get_eligible_inputs
        self._refusals = (SPValidationError, EmbitError)

    def describe(self) -> dict:
        info = {
            "adapter": self.name,
            "signer": "embit",
            "path": "seed: validate_sp + sign_with(root); keys: derive_sp_outputs_from_keys",
        }
        try:
            dist = importlib.metadata.distribution("embit")
        except importlib.metadata.PackageNotFoundError:
            return info
        info["version"] = dist.version
        direct = dist.read_text("direct_url.json")
        if direct:
            d = json.loads(direct)
            info["source"] = d.get("url")
            info["commit"] = d.get("vcs_info", {}).get("commit_id")
        return info

    def _privkeys(self, psbt, case: Case) -> list:
        keys = []
        raw = psbt_raw.parse(case.psbt)
        for i in self._eligible(psbt.inputs):
            if i not in case.input_keys:
                raise _MissingKey(f"case gives no key for eligible input {i}")
            key = self._ec.PrivateKey(unhexlify(case.input_keys[i]))
            script = psbt.inputs[i].script_pubkey
            if script.script_type() == "p2tr":
                merkle_root = psbt_raw.get(raw.inputs[i], PSBT_IN_TAP_MERKLE_ROOT) or b""
                keys.append(_taproot_output_secret(key.secret, script.data[2:], merkle_root))
            else:
                keys.append(key.secret)
        return keys

    def run(self, case: Case) -> Result:
        start = time.monotonic()
        try:
            psbt = self._psbt_cls.from_base64(case.psbt)
            psbt.validate_sp()
            if case.seed:
                root = self._bip32.HDKey.from_seed(self._bip39.mnemonic_to_seed(case.seed))
                if psbt.sign_with(root) == 0:
                    return Result(
                        case.id,
                        Outcome.REFUSED,
                        reason="signer added no signatures",
                        duration_s=time.monotonic() - start,
                    )
            elif case.meta.get("checks") != ["input_eligibility"]:
                psbt.derive_sp_outputs_from_keys(self._privkeys(psbt, case))
            returned = psbt.to_base64()
        except _MissingKey as e:
            return Result(case.id, Outcome.SKIPPED, reason=str(e))
        except self._refusals as e:
            if "multi-party Silent Payment sends are not supported" in str(e):
                # A missing feature, not a refusal: embit cannot take part in this case at all.
                return Result(
                    case.id,
                    Outcome.SKIPPED,
                    reason=f"embit does not support multi-party silent-payment sends ({e})",
                )
            return Result(
                case.id,
                Outcome.REFUSED,
                reason=f"{type(e).__name__}: {e}",
                duration_s=time.monotonic() - start,
            )
        except Exception as e:  # anything untyped counts as a crash
            return Result(
                case.id,
                Outcome.CRASHED,
                reason=f"{type(e).__name__}: {e}",
                duration_s=time.monotonic() - start,
            )
        return Result(
            case.id, Outcome.SIGNED, returned_psbt=returned, duration_s=time.monotonic() - start
        )
