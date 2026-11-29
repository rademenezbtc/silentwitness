"""Access to the pinned upstream test vectors in vectors/.

Every load is checked against the sha256 in vectors/MANIFEST.json, so a run can
never silently use a different vector version than the one it records.

Vector sets that change between versions (BIP 375) are kept side by side, one
entry per version, named ``<family>@<version>`` (``bip375@1.1.1``). The manifest's
``defaults`` maps the bare family name (``bip375``) to the version used when none
is asked for, so ``load("bip375")`` keeps working.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class VectorIntegrityError(RuntimeError):
    pass


class UnknownVectorSet(KeyError):
    def __str__(self) -> str:  # KeyError would quote the whole message
        return str(self.args[0])


def vectors_dir() -> Path:
    env = os.environ.get("SILENTWITNESS_VECTORS")
    return Path(env) if env else REPO_ROOT / "vectors"


def manifest() -> dict:
    return json.loads((vectors_dir() / "MANIFEST.json").read_text())


def versions(family: str, m: dict | None = None) -> list[str]:
    """Names of every pinned version of a family, oldest first: ['bip375@1.1.1', ...]."""
    m = m or manifest()
    names = [n for n in m["files"] if n.startswith(f"{family}@")]
    return sorted(names, key=lambda n: _version_key(n.split("@", 1)[1]))


def resolve(spec: str, m: dict | None = None) -> str:
    """Turn 'bip375', 'bip375@1.2.0' or 'bip375@v1.2.0' into a manifest entry name."""
    m = m or manifest()
    files = m["files"]
    if "@" in spec:
        family, version = spec.split("@", 1)
        name = f"{family}@{version.removeprefix('v')}"
    else:
        name = m.get("defaults", {}).get(spec, spec)
    if name not in files:
        family = spec.split("@", 1)[0]
        known = versions(family, m) or sorted(files)
        raise UnknownVectorSet(f"no pinned vector set {spec!r}; pinned: {', '.join(known)}")
    return name


def entry(spec: str) -> dict:
    m = manifest()
    name = resolve(spec, m)
    return {"name": name, **m["files"][name]}


def load(spec: str) -> bytes:
    e = entry(spec)
    data = (vectors_dir() / e["path"]).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != e["sha256"]:
        raise VectorIntegrityError(
            f"{e['path']}: sha256 {digest} does not match manifest {e['sha256']}"
        )
    return data


def describe(spec: str) -> dict:
    """What a run records about the vector set it used: enough to fetch the same bytes again."""
    e = entry(spec)
    keys = (
        "name",
        "version",
        "status",
        "upstream",
        "commit",
        "upstream_path",
        "sha256",
        "validator",
    )
    out = {k: e[k] for k in keys if k in e}
    out.setdefault("upstream", manifest().get("upstream"))
    out.setdefault("commit", manifest().get("commit"))
    return out


def verify_all() -> list[tuple[str, bool, str]]:
    results = []
    for name in manifest()["files"]:
        try:
            load(name)
            results.append((name, True, "ok"))
        except (VectorIntegrityError, OSError) as e:
            results.append((name, False, str(e)))
    return results


def _version_key(version: str) -> tuple:
    parts = []
    for p in version.split("."):
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return tuple(parts)
