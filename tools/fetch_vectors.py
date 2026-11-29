#!/usr/bin/env python3
"""Pin upstream test vectors into vectors/ and update vectors/MANIFEST.json.

Usage:
    python tools/fetch_vectors.py <bitcoin/bips commit>
        Re-pin every official file from bitcoin/bips at that commit. The BIP 375 file goes
        to vectors/bip375/v<version>/ and becomes the default; older versions stay pinned.

    python tools/fetch_vectors.py add-bip375 --upstream URL --commit SHA
                                  [--path P] [--from-file F] [--status S] [--default] [--force]
        Pin one more BIP 375 version next to the others, for example draft vectors from a
        bips pull request. GitHub upstreams are fetched at the commit; for anything else
        (or a file shared by hand) pass --from-file and the upstream it came from.
        --status defaults to "draft". It does not become the default unless --default.

Every run of the suite checks these files against the sha256 in the manifest, so
results always name the exact vector version they were produced with.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "vectors"
BIPS = "https://github.com/bitcoin/bips"
BIP375_PATH = "bip-0375/bip375_test_vectors.json"

# name -> (path in bitcoin/bips, path under vectors/). BIP 375 is versioned and handled apart.
FILES = {
    "bip352": (
        "bip-0352/send_and_receive_test_vectors.json",
        "bip352/send_and_receive_test_vectors.json",
    ),
    "bip341": ("bip-0341/wallet-test-vectors.json", "bip341/wallet-test-vectors.json"),
    "bip374-generate": (
        "bip-0374/test_vectors_generate_proof.csv",
        "bip374/test_vectors_generate_proof.csv",
    ),
    "bip374-verify": (
        "bip-0374/test_vectors_verify_proof.csv",
        "bip374/test_vectors_verify_proof.csv",
    ),
}


def _raw_url(upstream: str, commit: str, path: str) -> str:
    m = re.fullmatch(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?", upstream)
    if not m:
        sys.exit(f"{upstream}: only GitHub upstreams can be fetched; pass --from-file instead")
    return f"https://raw.githubusercontent.com/{m[1]}/{m[2]}/{commit}/{path}"


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read()


def _check_commit(commit: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        sys.exit(f"{commit!r}: give the full 40-character commit hash")


def _manifest() -> dict:
    return json.loads((ROOT / "MANIFEST.json").read_text())


def _write_manifest(m: dict) -> None:
    (ROOT / "MANIFEST.json").write_text(json.dumps(m, indent=2) + "\n")


def _pin_bip375(
    m: dict, data: bytes, *, upstream: str, commit: str, path: str, status: str, force: bool
) -> str:
    raw = json.loads(data)
    version = raw.get("version")
    if not version:
        sys.exit("the file has no top-level 'version'; is it a BIP 375 vectors file?")
    name = f"bip375@{version}"
    digest = hashlib.sha256(data).hexdigest()
    old = m["files"].get(name)
    if old and old["sha256"] == digest and not force:
        print(f"{name}: already pinned with these bytes ({old.get('status')}); left as it is")
        return name
    if old and old["sha256"] != digest and not force:
        sys.exit(
            f"{name} is already pinned with different bytes ({old['sha256'][:12]} from"
            f" {old.get('upstream')}@{old.get('commit', '')[:12]}). Same version number, different"
            " vectors: ask upstream to bump the version, or pass --force to replace it."
        )
    local = f"bip375/v{version}/bip375_test_vectors.json"
    dest = ROOT / local
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    m["files"][name] = {
        "path": local,
        "upstream": upstream,
        "commit": commit,
        "upstream_path": path,
        "sha256": digest,
        "version": version,
        "status": status,
    }
    counts = f"{len(raw.get('invalid', []))} invalid, {len(raw.get('valid', []))} valid"
    print(f"{name}: {local} ({len(data)} bytes, {counts}, {status})")
    return name


def sync(commit: str, force: bool) -> None:
    _check_commit(commit)
    m = _manifest()
    for name, (upstream, local) in FILES.items():
        data = _fetch(_raw_url(BIPS, commit, upstream))
        dest = ROOT / local
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        m["files"][name] = {
            "path": local,
            "upstream_path": upstream,
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        print(f"{name}: {local} ({len(data)} bytes)")
    data = _fetch(_raw_url(BIPS, commit, BIP375_PATH))
    name = _pin_bip375(
        m, data, upstream=BIPS, commit=commit, path=BIP375_PATH, status="official", force=force
    )
    m.setdefault("defaults", {})["bip375"] = name
    m.update(upstream=BIPS, commit=commit, fetched=datetime.date.today().isoformat())
    _write_manifest(_reorder(m))
    print(f"default bip375 -> {name}")
    print("Now re-copy third_party/bip375_reference/ at the same commit (see its VENDORED.md).")


def add_bip375(args: argparse.Namespace) -> None:
    _check_commit(args.commit)
    if args.from_file:
        data = Path(args.from_file).read_bytes()
    else:
        data = _fetch(_raw_url(args.upstream, args.commit, args.path))
    m = _manifest()
    name = _pin_bip375(
        m,
        data,
        upstream=args.upstream,
        commit=args.commit,
        path=args.path,
        status=args.status,
        force=args.force,
    )
    if args.default:
        m.setdefault("defaults", {})["bip375"] = name
        print(f"default bip375 -> {name}")
    _write_manifest(_reorder(m))


def _reorder(m: dict) -> dict:
    """Keep the manifest diff-friendly: top-level keys first, files sorted by name."""
    top = {k: m[k] for k in ("upstream", "commit", "fetched", "defaults") if k in m}
    return {**top, "files": dict(sorted(m["files"].items()))}


def main(argv: list[str]) -> None:
    if argv and argv[0] != "add-bip375" and not argv[0].startswith("-"):
        p = argparse.ArgumentParser(prog="fetch_vectors.py", usage=__doc__)
        p.add_argument("commit")
        p.add_argument("--force", action="store_true")
        a = p.parse_args(argv)
        sync(a.commit, a.force)
        return
    p = argparse.ArgumentParser(prog="fetch_vectors.py add-bip375", usage=__doc__)
    p.add_argument("cmd", choices=["add-bip375"])
    p.add_argument("--upstream", required=True, help="repository URL the file comes from")
    p.add_argument("--commit", required=True, help="full commit hash in that repository")
    p.add_argument("--path", default=BIP375_PATH, help=f"path in the repo (default {BIP375_PATH})")
    p.add_argument("--from-file", help="use this local copy instead of fetching")
    p.add_argument("--status", default="draft", help="official | draft (default draft)")
    p.add_argument("--default", action="store_true", help="make it the default BIP 375 set")
    p.add_argument("--force", action="store_true", help="replace a version pinned with other bytes")
    add_bip375(p.parse_args(argv))


if __name__ == "__main__":
    main(sys.argv[1:])
