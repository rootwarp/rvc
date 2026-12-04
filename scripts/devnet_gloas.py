#!/usr/bin/env python3
"""Verdict of a --profile gloas run: the rvc duties before and after the fork.

Reads chain-before.json and chain-after.json (validator_perf.py --json) and
metrics-end.txt of one run dir, and the log of rvc. Writes gloas.json.
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import devnet_scorecard as scorecard

MIN_RATE = 0.95
EXIT_OK, EXIT_ERROR, EXIT_THRESHOLD = 0, 1, 4


def check(phase: str, name: str, ok: bool, value: str) -> dict:
    return {"phase": phase, "check": name, "pass": ok, "value": value}


def rate_check(phase: str, name: str, rate: float | None, partial: bool = False) -> dict:
    if rate is None or partial:
        return check(phase, name, False, "no data" if rate is None else "partial")
    return check(phase, name, rate >= MIN_RATE, f"{rate:.4f}")


def chain_checks(phase: str, chain: dict) -> list[dict]:
    aggregate = chain["aggregate"]
    partial = {row["metric"] for row in chain["degradations"]}
    sync = [v["sync"]["participation_rate"] for v in chain["validators"] if v["sync"]]
    sync = [rate for rate in sync if rate is not None]
    proposals = aggregate["proposals"]
    scheduled, included = proposals["scheduled"], proposals["included"]
    return [
        rate_check(
            phase, "attestations", aggregate["participation_rate"], "attestation" in partial
        ),
        rate_check(
            phase, "sync_messages", sum(sync) / len(sync) if sync else None, "sync" in partial
        ),
        check(
            phase,
            "proposals",
            bool(scheduled) and included == scheduled,
            f"{included}/{scheduled}",
        ),
    ]


def ptc_check(families: dict) -> dict:
    # A duty that fails before the signature is dropped but not scheduled (#1051).
    success = scorecard.sample_sum(
        families, scorecard.PTC_ATTESTATIONS, {"status": "success"}
    )
    dropped = scorecard.sample_sum(families, scorecard.PTC_DUTIES, {"outcome": "dropped"})
    total = success + dropped
    return rate_check("after", "payload_attestations", success / total if total else None)


def evaluate(before: dict, after: dict, families: dict, starts: int) -> list[dict]:
    slashable = scorecard.slashable_events(families)
    slashable += sum(
        count
        for status, count in after["aggregate"]["by_status"].items()
        if "slashed" in status
    )
    return [
        *chain_checks("before", before),
        *chain_checks("after", after),
        ptc_check(families),
        check("run", "slashable_events", slashable == 0, f"{slashable:g}"),
        check("run", "no_restart", starts == 1, f"{starts} start"),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--rvc-log", required=True, type=Path)
    args = parser.parse_args()
    run_dir = args.run_dir
    try:
        before, after = (
            json.loads(scorecard._read_text(run_dir / name))
            for name in ("chain-before.json", "chain-after.json")
        )
        families = scorecard.parse_metrics(scorecard._read_text(run_dir / "metrics-end.txt"))
        missing = scorecard.missing_required_families(families)
        if missing:
            raise ValueError("missing metric: " + ", ".join(missing))
        starts = scorecard._read_text(args.rvc_log).count("rvc::cli: rvc starting ")
        checks = evaluate(before, after, families, starts)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        scorecard.ScorecardError,
        scorecard.UsageError,
    ) as exc:
        print(f"devnet_gloas.py: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    ok = all(row["pass"] for row in checks)
    doc = {
        "schema_version": 1,
        "verdict": "pass" if ok else "fail",
        "epochs": {"before": before.get("window"), "after": after.get("window")},
        "checks": checks,
    }
    # mkstemp: a new file with mode 0600, so a planted link is never followed.
    fd, tmp = tempfile.mkstemp(dir=run_dir, prefix="gloas.json.")
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, run_dir / "gloas.json")
    for row in checks:
        mark = "pass" if row["pass"] else "FAIL"
        print(f"{row['phase']:<7} {row['check']:<21} {row['value']:>8}  {mark}")
    return EXIT_OK if ok else EXIT_THRESHOLD


if __name__ == "__main__":
    sys.exit(main())
