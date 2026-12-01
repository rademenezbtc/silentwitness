import pytest

pytest.importorskip("embit.silent_payments")

from silentwitness.adapters import get_adapter  # noqa: E402
from silentwitness.cases import get_suite  # noqa: E402
from silentwitness.judge import judge_case  # noqa: E402
from silentwitness.model import Outcome, Verdict  # noqa: E402


def test_embit_signs_simplest_valid_vector():
    case = next(c for c in get_suite("bip375") if c.id == "BIP375-V01")
    result = get_adapter("embit").run(case)
    assert result.outcome is Outcome.SIGNED, result.reason
    assert judge_case(case, result).verdict is Verdict.PASS


def test_embit_refuses_malformed_field():
    case = next(c for c in get_suite("bip375") if c.id == "BIP375-I02")
    assert get_adapter("embit").run(case).outcome is Outcome.REFUSED


def test_embit_attack_suite_controls_and_spend_cases():
    from silentwitness.judge import judge_run

    cases = [c for c in get_suite("attacks") if c.id in ("CTRL-SEND", "CTRL-SPEND", "P1", "P2")]
    adapter = get_adapter("embit")
    j = judge_run(cases, {c.id: adapter.run(c) for c in cases})
    assert {cid: v.verdict for cid, v in j.items()} == {
        "CTRL-SEND": Verdict.PASS,
        "CTRL-SPEND": Verdict.PASS,
        "P1": Verdict.PASS,
        "P2": Verdict.PASS,
    }


def test_taproot_keys_are_tweaked_when_a_vector_gives_the_internal_key():
    """bip375@1.1.1 gives a taproot input's already tweaked output key, bip375@1.2.0 the
    internal key. Both must reach embit as the even-Y output key (BIP 352)."""
    from silentwitness import crypto
    from silentwitness.adapters.embit_direct import _taproot_output_secret

    internal = 0x9DAB08C8EB0A4D9984BA709D580D009608F7B117DD4620EB4209C1D67A6C29D0
    tweaked, output = crypto.taproot_output_key(internal)
    out_x = crypto.xonly(output)
    want = crypto.even_y_priv(tweaked).to_bytes(32, "big")
    assert _taproot_output_secret(internal.to_bytes(32, "big"), out_x, b"") == want
    assert _taproot_output_secret(tweaked.to_bytes(32, "big"), out_x, b"") == want


@pytest.mark.parametrize("case_id", ["BIP375-V08", "BIP375-V21"])
def test_embit_signs_v1_2_0_taproot_vectors_given_internal_keys(case_id):
    case = next(c for c in get_suite("bip375", "bip375@1.2.0") if c.id == case_id)
    result = get_adapter("embit").run(case)
    assert result.outcome is Outcome.SIGNED, result.reason
    assert judge_case(case, result).verdict is Verdict.PASS
