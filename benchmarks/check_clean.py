"""Compare complete clean-file JSONL runs against a reference."""
import argparse
import json
import math
from pathlib import Path
from statistics import median

from .clean_files import MODES, corpus, fingerprint


def summarize(rows):
    results = {}
    size = len(list(corpus(True)))
    digest = fingerprint(True)
    for row in rows:
        mode = row["mode"]
        if mode not in MODES or mode in results:
            raise ValueError("unexpected or repeated mode")
        if row["files"] != size or row["corpus"] != digest:
            raise ValueError("extended corpus mismatch")
        if len(row["warm"]) < 3:
            raise ValueError("need at least three warm passes")
        runs = [row["first"], *row["warm"]]
        for run in runs:
            if not (0 <= run["flagged"] <= size and run["alerts"] >= run["flagged"]):
                raise ValueError("invalid counts")
            if not math.isfinite(run["seconds"]) or run["seconds"] <= 0:
                raise ValueError("invalid duration")
        results[mode] = dict(flagged=max(r["flagged"] for r in runs),
                             alerts=max(r["alerts"] for r in runs),
                             seconds=median(r["seconds"] for r in row["warm"]))
    if set(results) != set(MODES):
        raise ValueError("incomplete mode coverage")
    return results


def regressions(reference, current, slowdown=None):
    for mode in MODES:
        for key in ("flagged", "alerts", "seconds"):
            if key == "seconds" and slowdown is None:
                continue
            before, after = reference[mode][key], current[mode][key]
            limit = before * (1 + slowdown / 100) if key == "seconds" else before
            if after > limit:
                yield f"{mode} {key} increased from {before} to {after}"


def read(path):
    with path.open(encoding="utf-8") as stream:
        return summarize(json.loads(line) for line in stream)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("--reference", type=Path,
                        default=Path(__file__).with_name("clean_reference.jsonl"))
    parser.add_argument("--max-slowdown-percent", type=float)
    args = parser.parse_args()
    limit = args.max_slowdown_percent
    if limit is not None and (not math.isfinite(limit) or limit < 0):
        parser.error("slowdown must be finite and nonnegative")
    try:
        current = read(args.current)
        errors = list(regressions(read(args.reference), current, limit))
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(dict(metrics=current, regressions=errors)))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
