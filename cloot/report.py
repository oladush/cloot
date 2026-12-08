"""Rendering findings for humans and machines."""
import json
import sys

from .pipeline import mask


def render_console(findings, show=False, out=sys.stdout):
    from . import ui
    if out is sys.stdout and ui.console.is_terminal:
        if findings:
            ui.findings_table(findings, show=show)
        else:
            ui.console.print("  [bold green]no credentials found[/]")
        return
    for f in findings:
        secret = f.secret if show else mask(f.secret)
        print(f"{f.file}:{f.line}  [{f.source} {f.score:.2f}]  {f.kind}", file=out)
        parts = []
        if f.username:
            parts.append(f"user: {f.username}")
        parts.append(f"secret: {secret}")
        if f.destination:
            parts.append(f"dest: {f.destination}")
        print("    " + "   ".join(parts), file=out)
        if f.description:
            print(f"    {f.description}", file=out)
    if findings:
        print(f"\n{len(findings)} finding(s)", file=out)


def render_json(findings, show=False, out=sys.stdout):
    for f in findings:
        print(json.dumps(f.to_dict(mask_secret=not show), ensure_ascii=False), file=out)
