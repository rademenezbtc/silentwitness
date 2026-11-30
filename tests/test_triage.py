"""Triage of wrong results: keys, staleness, the repo's triage.json, scorecard and CLI."""

import json
from pathlib import Path

from silentwitness import triage, vectors
from silentwitness.report import build

ROOT = Path(__file__).resolve().parents[1]


def _case(cid, source, verdict):
    return {
        "id": cid,
        "title": "t",
        "source": source,
        "rule": "r",
        "expect": "must_refuse",
        "outcome": "signed",
        "verdict": verdict,
        "reason": "",
        "notes": [],
        "sent_psbt": "cHNidP8=",
        "returned_psbt": None,
        "control": None,
    }


def _run(commit="e89d799abc", cases=None):
    return {
        "written": "2026-11-30T01:00:00+00:00",
        "adapter": {"adapter": "embit", "signer": "embit", "commit": commit},
        "vectors": {"commit": "b34d9f75"},
        "cases": cases
        or [
            _case("BIP375-I10", "bip375-v1.2.0", "fail"),
            _case("BIP375-I11", "bip375-v1.2.0", "fail"),
            _case("S3b", "silentwitness-attacks-v0", "fail"),
            _case("S1", "silentwitness-attacks-v0", "pass"),
        ],
    }


LABELS = {
    "embit": {
        "BIP375-I10@1.2.0": {"label": "new-vector", "commit": "e89d799", "note": "n"},
        "BIP375-I10@1.1.1": {"label": "bug", "note": "about the v1.1.1 test"},
        "S3b": {"label": "bug", "commit": "0000000", "note": "n", "link": "https://x/1"},
    }
}


def test_bip375_keys_carry_the_vector_version():
    assert triage.case_key(_case("BIP375-I10", "bip375-v1.2.0", "fail")) == "BIP375-I10@1.2.0"
    assert triage.case_key(_case("S3b", "silentwitness-attacks-v0", "fail")) == "S3b"


def test_labels_match_by_version_commit_and_verdict():
    tri = triage.for_run(_run(), LABELS)
    assert set(tri) == {"BIP375-I10", "BIP375-I11", "S3b"}  # passes need no triage
    assert tri["BIP375-I10"].label == "new-vector" and not tri["BIP375-I10"].stale
    assert tri["BIP375-I11"] is triage.UNTRIAGED  # the 1.1.1 label is a different test
    assert tri["S3b"].label == "bug" and tri["S3b"].stale  # checked at another commit


def test_problems_in_a_triage_file():
    bad = {
        "embit": {
            "BIP375-I10": {"label": "bug", "note": "n"},
            "S1": {"label": "maybe", "note": ""},
        }
    }
    found = "\n".join(triage.problems(bad))
    assert "need the vector version" in found
    assert "'maybe' is not one of" in found
    assert "say in a note" in found


def test_the_repos_triage_file_is_valid():
    data = triage.load(ROOT / "scorecard" / "triage.json")
    assert data, "scorecard/triage.json should not be empty"
    assert triage.problems(data) == []
    pinned = {n.split("@", 1)[1] for n in vectors.versions("bip375")}
    for entries in data.values():
        for key in entries:
            if "@" in key:
                assert key.split("@", 1)[1] in pinned, key


def test_scorecard_shows_triage_and_counts_untriaged(tmp_path):
    ev = tmp_path / "ev" / "r"
    ev.mkdir(parents=True)
    (ev / "run.json").write_text(json.dumps(_run()))
    (tmp_path / "t.json").write_text(json.dumps(LABELS))
    html = build(
        tmp_path / "ev", tmp_path / "site", tmp_path / "none.json", "https://x", tmp_path / "t.json"
    ).read_text()
    assert "Test newer than the signer&#x27;s code" in html
    assert (
        "Signer bug · recheck" in html and "checked at signer commit <code>0000000</code>" in html
    )
    assert "Nobody has checked yet" in html
    assert "2 untriaged" in html  # I11 untriaged + S3b stale, in the tally and the overview
    assert 'href="https://x/1"' in html


def test_cli_lists_what_needs_triage(tmp_path, capsys):
    from silentwitness.cli import main

    ev = tmp_path / "ev" / "r"
    ev.mkdir(parents=True)
    (ev / "run.json").write_text(json.dumps(_run()))
    (tmp_path / "t.json").write_text(json.dumps(LABELS))
    assert (
        main(["triage", "--evidence", str(tmp_path / "ev"), "--triage", str(tmp_path / "t.json")])
        == 0
    )
    out = capsys.readouterr().out
    assert "BIP375-I11@1.2.0" in out and "untriaged" in out
    assert "recheck (bug at 0000000)" in out
    assert "BIP375-I10@1.2.0" not in out
    assert "2 to triage" in out
