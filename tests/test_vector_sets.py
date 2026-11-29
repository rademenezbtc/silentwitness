"""Versioned BIP 375 vector sets: resolving, loading, diffing, recording and annotating."""

import hashlib
import json
import shutil

import pytest

from silentwitness import vectors
from silentwitness.cases import get_suite
from silentwitness.report import _case_notes, _vectors_label
from silentwitness.vector_diff import diff, diff_raw

OFFICIAL = "bip375@1.1.1"


def test_bare_family_name_resolves_to_the_default_version():
    assert vectors.resolve("bip375") == OFFICIAL
    assert vectors.load("bip375") == vectors.load(OFFICIAL)


@pytest.mark.parametrize("spec", ["bip375@1.1.1", "bip375@v1.1.1"])
def test_version_spellings(spec):
    assert vectors.resolve(spec) == OFFICIAL


def test_unknown_version_names_the_pinned_ones():
    with pytest.raises(vectors.UnknownVectorSet, match=r"bip375@9\.9.*pinned: bip375@1\.1\.1"):
        vectors.resolve("bip375@9.9")


def test_every_bip375_version_lives_in_its_own_folder():
    m = vectors.manifest()
    for name in vectors.versions("bip375", m):
        e = m["files"][name]
        assert e["path"] == f"bip375/v{e['version']}/bip375_test_vectors.json"
        assert name == f"bip375@{e['version']}"
        assert e["status"] in ("official", "draft")
        assert len(e["commit"]) == 40 and e["upstream"].startswith("https://")
        assert json.loads(vectors.load(name))["version"] == e["version"]


def test_default_is_official():
    m = vectors.manifest()
    assert m["files"][m["defaults"]["bip375"]]["status"] == "official"


def test_describe_records_where_the_bytes_came_from():
    d = vectors.describe("bip375")
    assert d["name"] == OFFICIAL and d["version"] == "1.1.1" and d["status"] == "official"
    assert d["upstream"] == "https://github.com/bitcoin/bips" and len(d["commit"]) == 40
    assert d["sha256"] == vectors.manifest()["files"][OFFICIAL]["sha256"]


def test_suite_takes_a_vector_set():
    cases = get_suite("bip375", OFFICIAL)
    assert cases == get_suite("bip375")
    assert {c.source for c in cases} == {"bip375-v1.1.1"}


def test_diff_of_a_set_with_itself_is_all_same():
    d = diff(OFFICIAL, "bip375")
    s = d.summary()
    assert s["same"] == 44 and sum(s.values()) == 44


def test_diff_classifies_each_kind_of_change():
    old = json.loads(vectors.load(OFFICIAL))
    new = json.loads(json.dumps(old))
    removed = new["invalid"].pop(0)  # shifts every later invalid id down by one
    new["valid"][0]["description"] += " (reworded)"
    new["valid"][1]["psbt"] = new["valid"][2]["psbt"][::-1]  # same description, new PSBT
    moved = new["valid"].pop(3)
    new["invalid"].append(moved)  # same PSBT, now must be refused
    new["valid"].append({"description": "brand new", "psbt": "cHNidP8BAAo="})
    d = diff_raw(old, new)
    assert [v.description for v in d.removed] == [removed["description"]]
    assert [v.description for v in d.added] == ["brand new"]
    assert [(o.id, n.id) for o, n in d.redescribed] == [("BIP375-V01", "BIP375-V01")]
    assert [(o.id, n.id) for o, n in d.psbt_changed] == [("BIP375-V02", "BIP375-V02")]
    assert [(o.group, n.group) for o, n in d.regrouped] == [("valid", "invalid")]
    assert ("BIP375-I02", "BIP375-I01") in [(o.id, n.id) for o, n in d.renumbered]


def test_draft_set_added_next_to_the_official_one(tmp_path, monkeypatch):
    root = tmp_path / "vectors"
    shutil.copytree(vectors.vectors_dir(), root)
    raw = json.loads(vectors.load(OFFICIAL))
    raw["version"] = "1.9.9-test"
    raw["valid"].append({"description": "can finalize: new case", "psbt": "cHNidP8BAAo="})
    data = json.dumps(raw).encode()
    (root / "bip375" / "v1.9.9-test").mkdir()
    (root / "bip375" / "v1.9.9-test" / "bip375_test_vectors.json").write_bytes(data)
    m = json.loads((root / "MANIFEST.json").read_text())
    m["files"]["bip375@1.9.9-test"] = {
        "path": "bip375/v1.9.9-test/bip375_test_vectors.json",
        "upstream": "https://github.com/example/bips",
        "commit": "a" * 40,
        "upstream_path": "bip-0375/bip375_test_vectors.json",
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": "1.9.9-test",
        "status": "draft",
    }
    (root / "MANIFEST.json").write_text(json.dumps(m))
    monkeypatch.setenv("SILENTWITNESS_VECTORS", str(root))

    assert vectors.versions("bip375") == [OFFICIAL, "bip375@1.2.0", "bip375@1.9.9-test"]
    assert vectors.resolve("bip375") == OFFICIAL  # adding a draft does not move the default
    assert all(ok for _, ok, _ in vectors.verify_all())
    assert diff(OFFICIAL, "bip375@1.9.9-test").summary()["added"] == 1
    from silentwitness.cases.baseline import bip375_cases

    cases = bip375_cases("bip375@1.9.9-test")
    assert len(cases) == 45 and {c.source for c in cases} == {"bip375-v1.9.9-test"}
    assert vectors.describe("bip375@1.9.9-test")["status"] == "draft"


def test_versions_sort_numerically():
    m = {"files": {f"bip375@{v}": {} for v in ("1.10.0", "1.2.0", "1.1.1")}}
    assert vectors.versions("bip375", m) == ["bip375@1.1.1", "bip375@1.2.0", "bip375@1.10.0"]


def _case(cid, source):
    return {"id": cid, "source": source}


def test_plain_annotations_stay_on_the_version_they_were_written_for():
    run = {
        "cases": [_case("BIP375-I10", "bip375-v1.2.0"), _case("S3b", "silentwitness-attacks-v0")]
    }
    notes = {"BIP375-I10": "about the 1.1.1 vector", "S3b": "attack note"}
    assert _case_notes(run, notes) == {"S3b": "attack note"}

    run["cases"][0]["source"] = "bip375-v1.1.1"
    assert _case_notes(run, notes)["BIP375-I10"] == "about the 1.1.1 vector"


def test_versioned_annotation_keys():
    run = {"cases": [_case("BIP375-I10", "bip375-v1.2.0")]}
    notes = {"BIP375-I10": "old", "BIP375-I10@1.2.0": "new"}
    assert _case_notes(run, notes) == {"BIP375-I10": "new"}


def test_run_details_name_the_vector_set_and_flag_drafts():
    old_run = {"vectors": {"commit": "b34d9f751791"}}
    assert "bitcoin/bips" in _vectors_label(old_run)
    draft = {
        "vector_set": {
            "version": "1.2.0",
            "status": "draft",
            "upstream": "https://github.com/example/bips",
            "commit": "a" * 40,
        }
    }
    label = _vectors_label(draft)
    assert "BIP 375 v1.2.0" in label and "(draft)" in label


def test_run_records_the_vector_set_only_when_bip375_vectors_ran(tmp_path):
    pytest.importorskip("embit")
    from silentwitness.cli import main

    main(["run", "--adapter", "embit", "--case", "BIP375-V01", "--out", str(tmp_path / "a")])
    (run,) = (tmp_path / "a").glob("*/run.json")
    vs = json.loads(run.read_text())["vector_set"]
    assert vs["name"] == OFFICIAL and vs["status"] == "official"
    assert "BIP 375 set bip375@1.1.1" in (run.parent / "summary.md").read_text()

    main(["run", "--adapter", "embit", "--suite", "attacks"]
         + ["--case", "CTRL-SEND", "--out", str(tmp_path / "b")])  # fmt: skip
    (run,) = (tmp_path / "b").glob("*/run.json")
    assert json.loads(run.read_text())["vector_set"] is None


def test_cli_rejects_an_unpinned_vector_set(capsys):
    from silentwitness.cli import main

    assert main(["list", "--vectors", "bip375@9.9"]) == 2
    assert "pinned: bip375@1.1.1" in capsys.readouterr().err


def test_each_vector_set_is_judged_by_its_own_validator():
    from silentwitness import reference

    assert reference.validator_for("bip375@1.2.0") == (
        "third_party/bip375_validators/v1.2.0/validator"
    )
    assert reference.validator_for(OFFICIAL) is None
    assert reference.vector_set_of("bip375-v1.2.0") == "bip375@1.2.0"
    assert reference.vector_set_of("bip375-v1.1.1") == OFFICIAL
    assert reference.vector_set_of("silentwitness-attacks-v0") is None
    assert reference.vector_set_of("bip375-v0.0.1") is None  # not pinned: official validator

    # A taproot input signed with SIGHASH_DEFAULT: valid in v1.2.0, which the official
    # validator rejects. Both validators load side by side in one process.
    (v08,) = [c for c in get_suite("bip375", "bip375@1.2.0") if c.id == "BIP375-V08"]
    assert "SIGHASH_DEFAULT" in v08.title
    assert reference.validate(v08.psbt, vector_set="bip375@1.2.0")[0] is True
    assert reference.validate(v08.psbt)[0] is False
    (v01,) = [c for c in get_suite("bip375") if c.id == "BIP375-V01"]
    assert reference.validate(v01.psbt)[0] is True  # official still works after the draft


def test_judge_uses_the_cases_own_validator():
    from silentwitness.judge import judge_case
    from silentwitness.model import Outcome, Result

    (v08,) = [c for c in get_suite("bip375", "bip375@1.2.0") if c.id == "BIP375-V08"]
    signed = Result(v08.id, Outcome.SIGNED, returned_psbt=v08.psbt)
    verdict = judge_case(v08, signed)
    assert not any("reference validator" in n for n in verdict.notes), verdict.notes
