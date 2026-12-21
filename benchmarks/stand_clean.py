"""Generate disposable negative controls from Stand path group sizes only."""
import json
import tempfile
from pathlib import Path

from .clean_files import measure


def layout(root):
    groups = {}
    reports = 0
    for report in sorted(root.rglob("*.json")):
        if report.is_symlink() or not report.is_file():
            continue
        with report.open("rb") as stream:
            first = stream.readline()
            if not first.strip():
                continue
            try:
                obj = json.loads(first)
            except ValueError:
                continue
            if not isinstance(obj, dict) or not {"FilePath", "RuleName"} <= obj.keys():
                continue
            reports += 1
            stream.seek(0)
            for line in stream:
                if line.strip():
                    row = json.loads(line)
                    groups.setdefault(row["FilePath"], []).append(bool(row.get("Matched_Line")))
    if not groups:
        raise ValueError("No matching reports")
    return reports, list(groups.values())


def synthetic_files(groups, folder):
    paths = []
    index = 0
    for number, group in enumerate(groups):
        path = folder / f"sample_{number}.txt"
        lines = []
        for present in group:
            index += 1
            if not present:
                lines.append("[no context]")
            elif index % 64 == 0:
                lines.append('password = os.getenv("APP_PASSWORD")')
            else:
                lines.append(f"Inventory row {index}: {index % 37} notebooks")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths.append(str(path))
    return paths


def main():
    from cloot.cli import DEFAULT_MODEL, DEFAULT_PREFILTER
    from cloot.detector import SecretDetector
    from cloot.llm import ContextAnalyzer
    from cloot.pipeline import Scanner

    reports, groups = layout(Path("benchmarks/Stand"))
    with tempfile.TemporaryDirectory() as folder:
        paths = synthetic_files(groups, Path(folder))
        summary = dict(reports=reports, files=len(paths), rows=sum(map(len, groups)),
                       with_context=sum(map(sum, groups)))
        for mode in ("cnn", "lora"):
            calls = []
            analyzer = None
            if mode == "lora":
                analyzer = ContextAnalyzer("models/bonsai-1.7b/mlx::models/bonsai-1.7b/lora",
                                           on_stats=lambda *_: calls.append(1))
            detector = SecretDetector(DEFAULT_MODEL, threshold=0.5, prefilter=DEFAULT_PREFILTER)
            scanner = Scanner(detector, analyzer, db_unlock=False)
            result = measure(scanner, paths)
            summary[mode] = dict(result, generation_events=len(calls))
            print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
