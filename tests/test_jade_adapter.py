"""Jade adapter plumbing, tested with a stand-in jadepy. Jade's firmware is not run here."""

import base64
import sys
import types

import pytest

from silentwitness import psbt_raw as pr
from silentwitness.adapters import AdapterUnavailable, get_adapter
from silentwitness.cases import get_suite
from silentwitness.model import Outcome
from silentwitness.reference import _explicit_tx_modifiable

ATTACKS = {c.id: c for c in get_suite("attacks")}
VECTORS = {c.id: c for c in get_suite("bip375")}


class FakeJadeError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


class FakeJade:
    """Stands in for a connected JadeAPI: answers sign_psbt with `answer(psbt)`."""

    def __init__(self, answer):
        self.answer = answer
        self.mnemonics = []

    def set_mnemonic(self, mnemonic):
        self.mnemonics.append(mnemonic)

    def sign_psbt(self, network, psbt):
        assert network == "testnet"
        return self.answer(psbt)

    def disconnect(self):
        pass


@pytest.fixture
def adapter(tmp_path, monkeypatch):
    jadepy = types.ModuleType("jadepy")
    jadepy.JadeAPI = object
    errors = types.ModuleType("jadepy.jade_error")
    errors.JadeError = FakeJadeError
    monkeypatch.setitem(sys.modules, "jadepy", jadepy)
    monkeypatch.setitem(sys.modules, "jadepy.jade_error", errors)
    daemon = tmp_path / "libjade_daemon"
    daemon.write_text("")
    from silentwitness.adapters.jade import Jade

    def make(answer):
        a = Jade(daemon)
        a._jade = FakeJade(answer)  # as if setup() had started and connected the daemon
        return a

    return make


def _with(psbt: bytes, where: str, key_type: int, key_data: bytes = b"\x02" * 33) -> bytes:
    raw = pr.parse(base64.b64encode(psbt).decode())
    pr.put(getattr(raw, where)[0], key_type, b"\x30" * 70, key_data)
    return base64.b64decode(raw.to_base64())


def test_registered_and_unavailable_without_a_built_daemon(monkeypatch):
    monkeypatch.delenv("SW_JADE_DAEMON", raising=False)
    with pytest.raises(AdapterUnavailable):
        get_adapter("jade")


def test_raw_key_vectors_are_skipped(adapter):
    r = adapter(lambda psbt: psbt).run(VECTORS["BIP375-V02"])
    assert r.outcome is Outcome.SKIPPED and "own seed" in r.reason


def test_signed_when_jade_adds_signatures(adapter):
    a = adapter(lambda psbt: _with(psbt, "inputs", pr.PSBT_IN_PARTIAL_SIG))
    r = a.run(ATTACKS["CTRL-SEND"])
    assert r.outcome is Outcome.SIGNED and r.returned_psbt
    assert a._jade.mnemonics == [ATTACKS["CTRL-SEND"].seed]


def test_jade_error_is_a_refusal(adapter):
    def refuse(psbt):
        raise FakeJadeError(-32602, "Silent payments require SIGHASH_ALL")

    r = adapter(refuse).run(ATTACKS["S9a"])
    assert r.outcome is Outcome.REFUSED and "-32602" in r.reason and "SIGHASH_ALL" in r.reason


def test_no_signatures_is_a_refusal(adapter):
    r = adapter(lambda psbt: psbt).run(ATTACKS["CTRL-SEND"])
    assert r.outcome is Outcome.REFUSED and r.reason == "signer added no signatures"


def test_share_without_signature_says_jade_only_contributed(adapter):
    r = adapter(lambda psbt: _with(psbt, "inputs", pr.PSBT_IN_SP_ECDH_SHARE)).run(ATTACKS["S9c1"])
    assert r.outcome is Outcome.REFUSED and "ECDH share" in r.reason


def test_dead_daemon_is_a_crash_and_is_replaced(adapter):
    def die(psbt):
        raise ConnectionResetError("connection reset")

    a = adapter(die)
    r = a.run(ATTACKS["CTRL-SEND"])
    assert r.outcome is Outcome.CRASHED and "ConnectionResetError" in r.reason
    assert a._jade is None  # the next case starts a fresh daemon


def test_absent_tx_modifiable_counts_as_zero():
    psbt = ATTACKS["CTRL-SEND"].psbt
    assert all(t != 0x06 for t, _, _ in pr.parse(psbt).globals)
    explicit = pr.parse(_explicit_tx_modifiable(psbt))
    assert pr.get(explicit.globals, 0x06) == b"\x00"
    # a field that is present is validated as sent
    raw = pr.parse(psbt)
    pr.put(raw.globals, 0x06, b"\x03")
    assert _explicit_tx_modifiable(raw.to_base64()) == raw.to_base64()
