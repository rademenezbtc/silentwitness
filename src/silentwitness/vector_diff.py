"""What changed between two pinned BIP 375 vector sets.

Vectors are matched first by their PSBT (the same bytes are the same test, even if
renumbered or re-described), then by description (same test, new PSBT). Case ids
(BIP375-I01...) are positional, so the same id in two versions can be a different
PSBT; the diff shows both sides' ids.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import vectors

_GROUPS = (("invalid", "I"), ("valid", "V"))


@dataclass(frozen=True)
class Vector:
    id: str
    group: str
    description: str
    psbt: str


@dataclass
class VectorDiff:
    old: str
    new: str
    same: list[tuple[Vector, Vector]] = field(default_factory=list)
    renumbered: list[tuple[Vector, Vector]] = field(default_factory=list)
    regrouped: list[tuple[Vector, Vector]] = field(default_factory=list)
    redescribed: list[tuple[Vector, Vector]] = field(default_factory=list)
    psbt_changed: list[tuple[Vector, Vector]] = field(default_factory=list)
    added: list[Vector] = field(default_factory=list)
    removed: list[Vector] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {
            "same": len(self.same),
            "renumbered": len(self.renumbered),
            "regrouped": len(self.regrouped),
            "redescribed": len(self.redescribed),
            "psbt_changed": len(self.psbt_changed),
            "added": len(self.added),
            "removed": len(self.removed),
        }


def _vectors(raw: dict) -> list[Vector]:
    out = []
    for group, prefix in _GROUPS:
        for n, vec in enumerate(raw.get(group, []), start=1):
            out.append(Vector(f"BIP375-{prefix}{n:02d}", group, vec["description"], vec["psbt"]))
    return out


def diff_raw(old_raw: dict, new_raw: dict, old: str = "old", new: str = "new") -> VectorDiff:
    d = VectorDiff(old, new)
    olds, news = _vectors(old_raw), _vectors(new_raw)
    unmatched_new = list(news)

    # 1. Same PSBT bytes: same test.
    by_psbt: dict[str, list[Vector]] = {}
    for v in unmatched_new:
        by_psbt.setdefault(v.psbt, []).append(v)
    rest_old = []
    for o in olds:
        cands = by_psbt.get(o.psbt)
        if not cands:
            rest_old.append(o)
            continue
        n = next((c for c in cands if c.group == o.group), cands[0])
        cands.remove(n)
        unmatched_new.remove(n)
        if n.group != o.group:
            d.regrouped.append((o, n))
        elif n.description != o.description:
            d.redescribed.append((o, n))
        elif n.id != o.id:
            d.renumbered.append((o, n))
        else:
            d.same.append((o, n))

    # 2. Same description, different PSBT: the test was rewritten.
    by_desc: dict[tuple[str, str], list[Vector]] = {}
    for v in unmatched_new:
        by_desc.setdefault((v.group, v.description), []).append(v)
    for o in rest_old:
        cands = by_desc.get((o.group, o.description))
        if cands:
            n = cands.pop(0)
            unmatched_new.remove(n)
            d.psbt_changed.append((o, n))
        else:
            d.removed.append(o)

    d.added = unmatched_new
    return d


def diff(old_spec: str, new_spec: str) -> VectorDiff:
    old_name, new_name = vectors.resolve(old_spec), vectors.resolve(new_spec)
    return diff_raw(
        json.loads(vectors.load(old_name)), json.loads(vectors.load(new_name)), old_name, new_name
    )


def format_diff(d: VectorDiff) -> str:
    lines = [f"{d.old} -> {d.new}"]
    lines.append("  " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in d.summary().items()))

    def pairs(title: str, items: list[tuple[Vector, Vector]], show_desc: bool = False) -> None:
        if not items:
            return
        lines.append(f"\n{title}:")
        for o, n in items:
            lines.append(f"  {o.id:12} -> {n.id:12} {n.description}")
            if show_desc:
                lines.append(f"  {'':12}    was: {o.description}")

    pairs("Renumbered (same PSBT)", d.renumbered)
    pairs("Moved between valid and invalid (same PSBT)", d.regrouped)
    pairs("Description changed (same PSBT)", d.redescribed, show_desc=True)
    pairs("PSBT changed (same description)", d.psbt_changed)
    for title, items in (("Added", d.added), ("Removed", d.removed)):
        if items:
            lines.append(f"\n{title}:")
            lines.extend(f"  {v.id:12} {v.group:8} {v.description}" for v in items)
    return "\n".join(lines)
