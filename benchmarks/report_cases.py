"""Labeled output controls. No model or source files required."""
import io
import json
from unittest.mock import patch

from rich.console import Console

from cloot import report, ui
from cloot.pipeline import Finding

MARKERS = ("Q7x", "Ёжик42", "DEMO_ONLY_314", "例示テスト", "Fake[blue]42", "🐝demo123")
FIELDS = ("file", "username", "destination", "description", "entry_path")


def cases():
    for field in FIELDS:
        for marker in MARKERS:
            for sensitive in (True, False):
                hit = Finding("sample", 1, marker if sensitive else None, "password", 1., "cnn")
                setattr(hit, field, f"before-{marker}-after")
                yield field, marker, sensitive, hit


def render(hit, channel, show=False):
    out = io.StringIO()
    if channel == "json":
        report.render_json([hit], show=show, out=out)
        return str(json.loads(out.getvalue()))
    if channel == "plain":
        report.render_console([hit], show=show, out=out)
    elif channel == "rich":
        with patch.object(ui, "console", Console(file=out, width=320, highlight=False)):
            ui.render_file(hit.file, [hit], show=show)
    else:
        raise ValueError(channel)
    return out.getvalue()


def evaluate():
    results = {}
    for channel in ("plain", "rich", "json"):
        counts = dict(leaked=0, lost_public=0, passed=0)
        for _, marker, sensitive, hit in cases():
            output = render(hit, channel)
            if sensitive and marker in output:
                counts["leaked"] += 1
            elif not sensitive and marker not in output:
                counts["lost_public"] += 1
            else:
                counts["passed"] += 1
        results[channel] = counts
    return results


if __name__ == "__main__":
    results = evaluate()
    print(json.dumps(results))
    raise SystemExit(int(any(r["leaked"] or r["lost_public"] for r in results.values())))
