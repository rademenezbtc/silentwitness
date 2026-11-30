"""Triage: what each wrong result turned out to be.

A fail or unearned verdict says the signer did not do what the vectors expect. Triage
says why, once someone has looked: a signer bug, a problem in the vectors, an open
question in the BIP, a test newer than the signer's code, or our own harness.

Labels live in scorecard/triage.json, by adapter and case:

    {"embit": {"BIP375-I10@1.1.1": {"label": "spec-question", "commit": "e89d799",
                                    "note": "...", "link": "https://..."}}}

BIP 375 vector cases are always keyed "<id>@<version>": ids are positions in one
version's file, so the same id is a different test in another version. Other cases
(attacks) use the plain id. "commit" is the signer commit the label was checked at; a
run of another commit shows the label as needing a recheck. Without "commit" a label
applies to every commit.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

LABELS = {
    "bug": "Signer bug",
    "vector-issue": "Problem in the vectors",
    "spec-question": "Open question in the BIP",
    "new-vector": "Test newer than the signer's code",
    "harness": "Our harness, not the signer",
}
NEEDS_TRIAGE = ("fail", "unearned")


@dataclass(frozen=True)
class Triage:
    label: str  # a LABELS key, or "untriaged"
    note: str = ""
    link: str = ""
    commit: str = ""
    stale: bool = False  # checked at another signer commit

    @property
    def title(self) -> str:
        return LABELS.get(self.label, "Untriaged")


UNTRIAGED = Triage("untriaged")


def case_key(case: dict) -> str:
    """Triage key of a case from a run.json: '<id>@<version>' for BIP 375 vectors."""
    source = case["source"]
    if source.startswith("bip375-v"):
        return f"{case['id']}@{source.removeprefix('bip375-v')}"
    return case["id"]


def load(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


def for_case(case: dict, run: dict, by_key: dict) -> Triage | None:
    """The triage of one case of a run, or None when its verdict needs none."""
    if case["verdict"] not in NEEDS_TRIAGE:
        return None
    entry = by_key.get(case_key(case))
    if not entry:
        return UNTRIAGED
    commit = entry.get("commit", "")
    run_commit = run["adapter"].get("commit") or ""
    stale = bool(commit) and not run_commit.startswith(commit)
    return Triage(entry["label"], entry.get("note", ""), entry.get("link", ""), commit, stale)


def for_run(run: dict, triage: dict) -> dict[str, Triage]:
    """Triage of every case of a run that needs one, by case id."""
    by_key = triage.get(run["adapter"].get("adapter", ""), {})
    out = {}
    for c in run["cases"]:
        t = for_case(c, run, by_key)
        if t:
            out[c["id"]] = t
    return out


def problems(triage: dict) -> list[str]:
    """Mistakes in a triage file: unknown labels, BIP 375 keys without a version, empty notes."""
    out = []
    for adapter, entries in triage.items():
        for key, e in entries.items():
            where = f"{adapter} {key}"
            if e.get("label") not in LABELS:
                out.append(f"{where}: label {e.get('label')!r} is not one of {', '.join(LABELS)}")
            if key.startswith("BIP375-") and "@" not in key:
                out.append(f"{where}: BIP 375 cases need the vector version, e.g. {key}@1.1.1")
            if not e.get("note", "").strip():
                out.append(f"{where}: say in a note what the evidence shows")
    return out
