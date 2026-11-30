"""Command line: silentwitness run | list | report | triage | vectors | (verify|diff)-vectors."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import vectors
from .adapters import ADAPTERS, AdapterUnavailable, get_adapter
from .cases import SUITES, get_suite
from .evidence import new_run_dir, write_run
from .judge import judge_run
from .model import Verdict


def _suite(args: argparse.Namespace):
    try:
        return get_suite(args.suite, args.vectors)
    except vectors.UnknownVectorSet as e:
        print(e, file=sys.stderr)
        return None


def _cmd_list(args: argparse.Namespace) -> int:
    cases = _suite(args)
    if cases is None:
        return 2
    for case in cases:
        print(f"{case.id:14} {case.expect.value:13} {case.title}")
    return 0


def _cmd_verify(_: argparse.Namespace) -> int:
    ok = True
    for name, good, msg in vectors.verify_all():
        print(f"{'ok  ' if good else 'BAD '} {name}: {msg}")
        ok &= good
    return 0 if ok else 1


def _cmd_vectors(_: argparse.Namespace) -> int:
    m = vectors.manifest()
    defaults = {v: k for k, v in m.get("defaults", {}).items()}
    for name, e in m["files"].items():
        tags = [e.get("status", "external" if e.get("external") else "")]
        if name in defaults:
            tags.append(f"default for {defaults[name]}")
        tags = ", ".join(t for t in tags if t)
        print(f"{name:16} {e['path']:44} {tags}")
    return 0


def _cmd_diff_vectors(args: argparse.Namespace) -> int:
    from .vector_diff import diff, format_diff

    try:
        print(format_diff(diff(args.old, args.new)))
    except vectors.UnknownVectorSet as e:
        print(e, file=sys.stderr)
        return 2
    return 0


def _vector_set(cases: list, spec: str) -> dict | None:
    """The BIP 375 set a run used, or None when its suite has no BIP 375 vectors."""
    if not any(c.source.startswith("bip375") for c in cases):
        return None
    return vectors.describe(spec)


def _cmd_run(args: argparse.Namespace) -> int:
    cases = _suite(args)
    if cases is None:
        return 2
    if args.case:
        wanted = set(args.case)
        cases = [c for c in cases if c.id in wanted]
    try:
        adapter = get_adapter(args.adapter)
    except AdapterUnavailable as e:
        print(f"adapter {args.adapter!r} unavailable: {e}", file=sys.stderr)
        return 2

    vector_set = _vector_set(cases, args.vectors)
    if vector_set and vector_set.get("status") != "official":
        judged = (
            f"its vectors are judged with the reference validator from the same commit"
            f" ({vector_set['validator']})"
            if vector_set.get("validator")
            else "the judge's reference validator is pinned to the official version, so check"
            " any disagreement against the new vectors before calling it a bug"
        )
        print(
            f"note: {vector_set['name']} is {vector_set.get('status', 'unofficial')}, not merged in"
            f" bitcoin/bips; {judged}.",
            file=sys.stderr,
        )

    adapter.setup()
    try:
        results = {c.id: adapter.run(c) for c in cases}
    finally:
        adapter.teardown()
    judgements = judge_run(cases, results)

    run_dir = new_run_dir(Path(args.out), adapter.name)
    record = write_run(
        run_dir,
        adapter_info=adapter.describe(),
        suite=args.suite,
        vectors_manifest=vectors.manifest(),
        vector_set=vector_set,
        cases=cases,
        results=results,
        judgements=judgements,
        operator_note=args.note,
    )

    for c in cases:
        j, r = judgements[c.id], results[c.id]
        detail = ("; ".join(j.notes) or r.reason)[:90]
        print(f"{c.id:14} {c.expect.value:13} {r.outcome.value:8} {j.verdict.value:9} {detail}")
    print()
    print("summary:", ", ".join(f"{k} {v}" for k, v in record["summary"].items()))
    print("evidence:", run_dir)
    failed = any(j.verdict in (Verdict.FAIL, Verdict.UNEARNED) for j in judgements.values())
    return 1 if failed else 0


def _cmd_report(args: argparse.Namespace) -> int:
    from .report import build

    page = build(
        Path(args.evidence), Path(args.out), Path(args.annotations), args.repo, Path(args.triage)
    )
    print("scorecard:", page)
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    """Wrong results that nobody has triaged yet (or triaged at another signer commit)."""
    from . import triage
    from .report import _run_key, _signer_name, load_runs

    data = triage.load(Path(args.triage))
    bad = triage.problems(data)
    for line in bad:
        print("triage.json:", line, file=sys.stderr)
    todo = 0
    for run in load_runs(Path(args.evidence)):
        a = run["adapter"]
        open_ = [
            (c, t)
            for c in run["cases"]
            if (t := triage.for_case(c, run, data.get(a.get("adapter", ""), {})))
            and (t.label == "untriaged" or t.stale)
        ]
        if not open_:
            continue
        print(f"{_signer_name(run)} [{_run_key(run)}] commit {(a.get('commit') or '?')[:7]}")
        for c, t in open_:
            state = f"recheck ({t.label} at {t.commit})" if t.stale else "untriaged"
            print(f"  {triage.case_key(c):20} {c['verdict']:9} {state:28} {c['title'][:70]}")
        todo += len(open_)
    print(f"{todo} to triage; labels: {', '.join(triage.LABELS)}")
    return 1 if bad else 0


VECTORS_HELP = (
    "BIP 375 vector set, e.g. bip375@1.2.0"
    " (default: the pinned default; see `silentwitness vectors`)"
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="silentwitness", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run a suite against a signer")
    r.add_argument("--adapter", required=True, choices=sorted(ADAPTERS))
    r.add_argument("--suite", default="bip375", choices=sorted(SUITES))
    r.add_argument("--vectors", default="bip375", help=VECTORS_HELP)
    r.add_argument("--case", action="append", help="run only this case id (repeatable)")
    r.add_argument("--out", default="evidence", help="evidence folder (default: evidence/)")
    r.add_argument("--note", default="", help="operator note stored with the run")
    r.set_defaults(func=_cmd_run)

    ls = sub.add_parser("list", help="list the cases in a suite")
    ls.add_argument("--suite", default="bip375", choices=sorted(SUITES))
    ls.add_argument("--vectors", default="bip375", help=VECTORS_HELP)
    ls.set_defaults(func=_cmd_list)

    rp = sub.add_parser("report", help="build the scorecard page from evidence runs")
    rp.add_argument("--evidence", default="evidence", help="folder with run.json files")
    rp.add_argument(
        "--out", default="scorecard/site", help="output folder (default: scorecard/site)"
    )
    rp.add_argument("--annotations", default="scorecard/annotations.json")
    rp.add_argument("--triage", default="scorecard/triage.json")
    rp.add_argument("--repo", default="https://github.com/rademenezbtc/silentwitness")
    rp.set_defaults(func=_cmd_report)

    tg = sub.add_parser("triage", help="list wrong results that still need triage")
    tg.add_argument("--evidence", default="evidence", help="folder with run.json files")
    tg.add_argument("--triage", default="scorecard/triage.json")
    tg.set_defaults(func=_cmd_triage)

    v = sub.add_parser("verify-vectors", help="check pinned vectors against MANIFEST.json")
    v.set_defaults(func=_cmd_verify)

    vs = sub.add_parser("vectors", help="list the pinned vector sets and the defaults")
    vs.set_defaults(func=_cmd_vectors)

    dv = sub.add_parser("diff-vectors", help="what changed between two BIP 375 vector sets")
    dv.add_argument("old", help="e.g. bip375@1.1.1")
    dv.add_argument("new", help="e.g. bip375@1.2.0")
    dv.set_defaults(func=_cmd_diff_vectors)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
