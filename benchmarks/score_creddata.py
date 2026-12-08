"""Score cloot against a downloaded CredData subset (see benchmarks/README or README.md).

CredData ground truth: meta/<repo>.csv rows with GroundTruth=T and ValueStart/ValueEnd
(char offsets within the LineStart line) mark the exact secret spans. cloot findings are
matched per file:

  exact  — a finding whose secret equals the expected value (or extends it, e.g. trailing '!')
  line   — any finding on the labeled line
  extra  — findings on lines with no T-label in that file (unlabeled != wrong, report only)

Usage:
  python3 benchmarks/score_creddata.py                 # CNN + regex only (fast)
  python3 benchmarks/score_creddata.py --llm           # full pipeline
  python3 benchmarks/score_creddata.py --limit 50 --json
"""
import argparse
import csv
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

CREDDATA = os.path.join(ROOT, "benchmarks", "CredData")


def load_expected(meta_dir, data_dir):
    """file_abspath -> list of {line, value, category}; only files present on disk."""
    expected = {}
    for meta in glob.glob(os.path.join(meta_dir, "*.csv")):
        for row in csv.DictReader(open(meta, encoding="utf-8")):
            if row["GroundTruth"] != "T":
                continue
            path = os.path.join(CREDDATA, row["FilePath"])
            if not os.path.isfile(path):
                continue
            expected.setdefault(path, []).append({
                "line": int(row["LineStart"]),
                "line_end": int(row["LineEnd"]),
                "vs": int(row["ValueStart"]) if row["ValueStart"] not in ("", "-1") else None,
                "ve": int(row["ValueEnd"]) if row["ValueEnd"] not in ("", "-1") else None,
                "category": row["Category"],
            })
    return expected


def secret_at(path, e):
    """Exact expected value from the labeled line offsets, or None for multi-line/whole-line rows."""
    if e["vs"] is None or e["ve"] is None or e["line"] != e["line_end"]:
        return None
    try:
        line = open(path, encoding="utf-8", errors="replace").read().splitlines()[e["line"] - 1]
    except (OSError, IndexError):
        return None
    v = line[e["vs"]:e["ve"]]
    return v or None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", action="store_true", help="enable the LLM stage (slow on CPU)")
    ap.add_argument("--sweep", action="store_true", help="LLM on every chunk (old recall-first mode)")
    ap.add_argument("--keep-cnn", action="store_true", help="keep CNN hits the LLM did not confirm")
    ap.add_argument("--limit", type=int, help="scan only N files (smoke test)")
    ap.add_argument("--data", default=os.path.join(CREDDATA, "data"))
    ap.add_argument("--meta", default=os.path.join(CREDDATA, "meta"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    expected = load_expected(a.meta, a.data)
    files = sorted(expected)
    if a.limit:
        files = files[:a.limit]

    from cloot.cli import DEFAULT_MODEL, DEFAULT_PREFILTER, DEFAULT_LLM, _resolve
    from cloot.detector import SecretDetector
    from cloot.pipeline import Scanner
    analyzer = None
    if a.llm:
        from cloot.llm import ContextAnalyzer
        analyzer = ContextAnalyzer(_resolve(DEFAULT_LLM))
    scanner = Scanner(SecretDetector(_resolve(DEFAULT_MODEL), prefilter=_resolve(DEFAULT_PREFILTER)),
                      analyzer, llm_sweep=a.sweep, keep_cnn=a.keep_cnn)

    n_expected = n_exact = n_line = n_extra = n_scanned = 0
    misses = []
    for i, path in enumerate(files):
        exps = expected[path]
        found = scanner.scan_paths([path])
        if not found and not os.path.getsize(path) < 2_000_000:
            pass  # skipped by MAX_BYTES; counts as misses below
        n_scanned += 1
        rel = os.path.relpath(path, CREDDATA)
        t_lines = {e["line"] for e in exps}
        for e in exps:
            n_expected += 1
            want = secret_at(path, e)
            hit_exact = want and any(
                f.secret and (f.secret == want or f.secret.startswith(want) or want.startswith(f.secret))
                for f in found)
            hit_line = any(f.line == e["line"] for f in found)
            n_exact += bool(hit_exact)
            n_line += bool(hit_line)
            if not hit_line and len(misses) < 30:
                misses.append({"file": rel, "line": e["line"], "category": e["category"],
                               "value": (want[:40] if want else None)})
        n_extra += sum(1 for f in found if f.line not in t_lines)
        if not a.json and (i + 1) % 50 == 0:
            print(f"{i + 1}/{len(files)} files...", file=sys.stderr)

    summary = {
        "files": n_scanned,
        "expected_secrets": n_expected,
        "exact_recall": round(n_exact / n_expected, 3) if n_expected else None,
        "line_recall": round(n_line / n_expected, 3) if n_expected else None,
        "exact": n_exact,
        "line_hits": n_line,
        "extra_findings": n_extra,
        "llm": a.llm,
        "sweep": a.sweep,
        "keep_cnn": a.keep_cnn,
    }
    if a.json:
        print(json.dumps({"summary": summary, "sample_misses": misses}, ensure_ascii=False, indent=2))
    else:
        for k, v in summary.items():
            print(f"{k:18} {v}")
        if misses:
            print("\nfirst misses (line-level):")
            for m in misses:
                print(f"  {m['file']}:{m['line']}  [{m['category']}]  {m['value']}")


if __name__ == "__main__":
    main()
