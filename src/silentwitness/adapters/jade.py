"""Jade firmware, run natively as libjade and driven through Jade's own client (jadepy).

Targets the silent-payment work on macgyver13/Jade (branch `sp-core`, unreleased, not yet
proposed upstream). libjade is Jade's Linux build of the firmware: the same message handlers,
PSBT parsing and signing code, with the hardware stubbed out. Jade's own CI tests run on it. Its
`libjade_daemon` serves the standard Jade RPC over TCP, so this adapter talks to it exactly as a
host wallet talks to a device over USB: `set_mnemonic`, then `sign_psbt` with the case's BIP 375
PSBT unchanged (Jade takes PSBT v2).

What this means for the results:
- The daemon is built in Jade's CI mode, which confirms every screen automatically. The adapter
  cannot read the screen, so display cases are skipped by the judge, not passed.
- Jade signs only with keys from its seed (`set_mnemonic` needs a DEBUG build, which libjade is).
  Cases that give raw private keys instead (the BIP 375 vectors) are skipped.
- Jade does not report which outputs it treated as change, so change checks are not made.

Build it (CI does this at a pinned commit; see .github/workflows/scorecard.yml):

    IDF_PATH=<esp-idf v5.5.5 checkout> "$JADE/libjade/make_libjade.sh" Debug
    pip install "$JADE"                    # jadepy

then set SW_JADE_DAEMON to $JADE/build_linux/libjade/libjade_daemon and, to record the source and
commit, SW_JADE_DIR to the checkout. The daemon is third-party code in its own process, with a
scrubbed environment and a temporary working directory. If it dies or stops answering, the case
is reported as a crash and a fresh daemon is started for the next case.
"""

from __future__ import annotations

import base64
import os
import re
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from .. import psbt_raw as pr
from ..model import Case, Outcome, Result
from .base import Adapter, AdapterUnavailable

TIMEOUT_S = 120.0  # per RPC; the CI build never waits for a person
START_TIMEOUT_S = 20.0
NETWORK = "testnet"  # the suite's seeded cases use coin type 1
SKIP_NO_SEED = (
    "the case gives raw input keys, and Jade signs only with keys derived from its own seed"
)


def _signatures(psbt: bytes) -> int:
    raw = pr.parse(base64.b64encode(psbt).decode())
    return sum(
        len(pr.get_all(e, pr.PSBT_IN_PARTIAL_SIG)) + len(pr.get_all(e, pr.PSBT_IN_TAP_KEY_SIG))
        for e in raw.inputs
    )


def _no_signature_reason(sent: bytes, returned: bytes) -> str:
    """Jade returns a PSBT without signatures when it only contributes to a send (its ECDH
    shares and proofs, as for a multi-party send). Say what it did add."""
    try:
        before = pr.parse(base64.b64encode(sent).decode())
        after = pr.parse(base64.b64encode(returned).decode())
    except pr.PSBTParseError:
        return "signer added no signatures"

    def count(maps: list[list[pr.Entry]], *types: int) -> int:
        return sum(1 for m in maps for t, _, _ in m if t in types)

    shares = (
        count(after.inputs, pr.PSBT_IN_SP_ECDH_SHARE)
        + count([after.globals], pr.PSBT_GLOBAL_SP_ECDH_SHARE)
        - count(before.inputs, pr.PSBT_IN_SP_ECDH_SHARE)
        - count([before.globals], pr.PSBT_GLOBAL_SP_ECDH_SHARE)
    )
    scripts = count(after.outputs, pr.PSBT_OUT_SCRIPT) - count(before.outputs, pr.PSBT_OUT_SCRIPT)
    if shares > 0 and scripts <= 0:
        return (
            f"signer added no signatures: it added {shares} ECDH share(s) with proofs but derived "
            "no output script, so it treats the send as needing another party's shares"
        )
    return "signer added no signatures"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Jade(Adapter):
    name = "jade"

    def __init__(self, daemon: str | os.PathLike | None = None) -> None:
        path = Path(daemon or os.environ.get("SW_JADE_DAEMON") or "")
        if not path.is_file():
            raise AdapterUnavailable(
                "libjade daemon not built; set SW_JADE_DAEMON to libjade_daemon (see "
                "src/silentwitness/adapters/jade.py and .github/workflows/scorecard.yml)"
            )
        try:
            from jadepy import JadeAPI
            from jadepy.jade_error import JadeError
        except ImportError as e:
            raise AdapterUnavailable(
                f"jadepy not installed (pip install <Jade checkout>): {e}"
            ) from e
        self._api, self._error = JadeAPI, JadeError
        self.daemon = path
        self.jade_dir = os.environ.get("SW_JADE_DIR", "")
        self._proc: subprocess.Popen | None = None
        self._jade = None
        self._home: tempfile.TemporaryDirectory | None = None
        self._version: dict = {}

    # -- the daemon ---------------------------------------------------------------------------

    def _start(self) -> None:
        self._home = tempfile.TemporaryDirectory(prefix="sw-jade-")
        port = _free_port()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self._home.name}
        self._proc = subprocess.Popen(
            [str(self.daemon), "--tcp", str(port), "--log-level", "ERROR"],
            cwd=self._home.name,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + START_TIMEOUT_S
        while True:
            if self._proc.poll() is not None:
                raise AdapterUnavailable(f"libjade daemon exited {self._proc.returncode} at start")
            try:
                socket.create_connection(("127.0.0.1", port), 0.5).close()
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise AdapterUnavailable("libjade daemon did not start listening") from None
                time.sleep(0.1)
        self._jade = self._api.create_serial(device=f"tcp:127.0.0.1:{port}", timeout=TIMEOUT_S)
        self._jade.connect()
        self._version = self._jade.get_version_info()

    def _stop(self) -> None:
        if self._jade is not None:
            try:
                self._jade.disconnect()
            except Exception:  # noqa: BLE001 - the daemon may already be gone
                pass
            self._jade = None
        if self._proc is not None:
            self._proc.kill()
            self._proc.wait(10)
            self._proc = None
        if self._home is not None:
            self._home.cleanup()
            self._home = None

    def setup(self) -> None:
        self._start()

    def teardown(self) -> None:
        self._stop()

    # -- reporting ----------------------------------------------------------------------------

    def describe(self) -> dict:
        info = {
            "adapter": self.name,
            "signer": "Jade (libjade, the firmware's native Linux build)",
            "mode": "Jade RPC over TCP via jadepy: set_mnemonic, sign_psbt; CI build, screens "
            "auto-confirmed and not read",
        }
        version = str(self._version.get("JADE_VERSION", ""))
        if re.fullmatch(r"\d+\.\d+\.\d+\S*", version):  # libjade reports a placeholder
            info["version"] = version
        if not self.jade_dir:
            info["commit"] = "unknown"
            return info
        try:
            for key, args in (
                ("source", ["remote", "get-url", "origin"]),
                ("commit", ["rev-parse", "HEAD"]),
            ):
                info[key] = subprocess.run(
                    ["git", "-C", self.jade_dir, *args],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                ).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            info.setdefault("commit", "unknown")
        return info

    # -- one case -----------------------------------------------------------------------------

    def run(self, case: Case) -> Result:
        start = time.monotonic()
        if not case.seed:
            return Result(case.id, Outcome.SKIPPED, reason=SKIP_NO_SEED)
        if self._jade is None:
            self._start()
        psbt = base64.b64decode(case.psbt)
        try:
            self._jade.set_mnemonic(case.seed)
            returned = self._jade.sign_psbt(NETWORK, psbt)
        except self._error as e:
            return Result(
                case.id,
                Outcome.REFUSED,
                reason=f"JadeError {e.code}: {e.message}",
                duration_s=time.monotonic() - start,
            )
        except Exception as e:  # noqa: BLE001 - a dead or silent daemon, or garbage: a crash
            alive = self._proc is not None and self._proc.poll() is None
            why = f"{type(e).__name__}: {e}" + ("" if alive else " (daemon died)")
            self._stop()  # never reuse a daemon in an unknown state
            return Result(case.id, Outcome.CRASHED, reason=why, duration_s=time.monotonic() - start)
        took = time.monotonic() - start
        if not isinstance(returned, bytes | bytearray):
            return Result(case.id, Outcome.CRASHED, reason="Jade sent garbage", duration_s=took)
        try:
            added = _signatures(bytes(returned)) - _signatures(psbt)
        except pr.PSBTParseError as e:
            return Result(
                case.id, Outcome.CRASHED, reason=f"unparsable PSBT returned: {e}", duration_s=took
            )
        if added <= 0:
            return Result(
                case.id,
                Outcome.REFUSED,
                reason=_no_signature_reason(psbt, bytes(returned)),
                duration_s=took,
            )
        return Result(
            case.id,
            Outcome.SIGNED,
            returned_psbt=base64.b64encode(bytes(returned)).decode(),
            duration_s=took,
        )
