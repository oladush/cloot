"""Terminal UI: banner, styled findings tables, progress. Plain-text fallbacks live in report.py."""
import sys

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text

console = Console(highlight=False)

BANNER = r"""
 ▄████████  ▄█        ▄██████▄   ▄██████▄      ███
███    ███ ███       ███    ███ ███    ███ ▀█████████▄
███    █▀  ███       ███    ███ ███    ███    ▀███▀▀██
███        ███       ███    ███ ███    ███     ███   ▀
███        ███       ███    ███ ███    ███     ███
███    █▄  ███       ███    ███ ███    ███     ███
███    ███ ███▌    ▄ ███    ███ ███    ███     ███
████████▀  █████▄▄██  ▀██████▀   ▀██████▀     ▄████▀
           ▀
""".strip("\n")

TAGLINE = "creds + loot · contextual credential extraction"

KIND_STYLE = {"password": "bold red", "api_key": "magenta", "token": "magenta",
              "private_key": "bold red", "login": "cyan", "generic": "white",
              "credential_store": "bold cyan"}
SRC_STYLE = {"cnn+llm": "bold green", "llm": "dodger_blue1", "url": "magenta",
             "cli": "magenta", "connstr": "magenta", "pem": "bold red",
             "ssh": "cyan", "cnn": "yellow", "kdbx": "bold cyan"}


def describe_models(model, prefilter, llm_model):
    """Short human-readable description of the active models."""
    import os

    def short(p):
        p = p.strip().partition("::")[0]  # drop a "::adapter" suffix, the base names the model
        parts = p.rstrip("/").split("/")
        if p.endswith(".onnx") and len(parts) >= 3:
            return "/".join(parts[-3:-1])  # models/onnx/ru/default/model_int8.onnx -> ru/default
        if parts[-1] == "mlx" and len(parts) >= 2:
            return parts[-2]  # models/bonsai-8b/mlx -> bonsai-8b
        return parts[-1].removesuffix(".gguf")

    cnn = " + ".join(short(m) for m in model.split(","))
    if llm_model in ("", "off"):
        llm = "off"
    else:
        llm = f"{short(llm_model)} [{'llama.cpp' if llm_model.partition('::')[0].endswith('.gguf') else 'mlx'}]"
    pre = short(prefilter) if prefilter else "off"
    return f"cnn: {cnn} · prefilter: {pre} · llm: {llm}"


def banner(version="", models=""):
    """ASCII banner with a cyan->magenta gradient; only on a real terminal."""
    if not console.is_terminal:
        return
    lines = BANNER.splitlines()
    n = max(len(lines) - 1, 1)
    for i, line in enumerate(lines):
        r, g, b = int(255 * i / n), int(255 * (1 - i / n)), 255
        console.print(line, style=f"bold #{r:02x}{g:02x}{b:02x}", highlight=False)
    console.print(f"  {TAGLINE}", style="dim")
    if version:
        console.print(f"  v{version}", style="dim italic")
    if models:
        console.print(f"  {models}", style="dim cyan")
    console.print()


def progress():
    """Transient spinner showing the file being scanned and LLM generation speed."""
    return Progress(SpinnerColumn(style="cyan"),
                    TextColumn("[bold cyan]scanning"),
                    TextColumn("[dim]{task.fields[file]}"),
                    TextColumn("[magenta]{task.fields[tok]}"),
                    TimeElapsedColumn(),
                    console=console, transient=True)


def render_file(file, fs, show=False):
    """One panel with the findings of a single file (used for streaming output)."""
    from .pipeline import mask_fields
    from .report import masked_finding
    t = Table(box=box.SIMPLE_HEAD, header_style="bold dim", pad_edge=False, expand=True)
    t.add_column("line", justify="right", style="dim", no_wrap=True)
    t.add_column("kind", no_wrap=True)
    t.add_column("score", justify="right", no_wrap=True)
    t.add_column("src", no_wrap=True)
    t.add_column("user", style="cyan", overflow="fold", ratio=2, min_width=8)
    t.add_column("secret", overflow="fold", ratio=3, min_width=12)
    t.add_column("dest", style="green", overflow="fold", ratio=3, min_width=10)
    t.add_column("note", style="dim italic", overflow="fold", ratio=3, min_width=10)
    for f in fs:
        if not show:
            file = mask_fields(file, f.secret)
            f = masked_finding(f)
        secret = f.secret
        note = f.description or ""
        if f.entry_path:
            note = f.entry_path + (f" — {note}" if note else "")
        t.add_row(str(f.line) if f.line is not None else "—",
                  f"[{KIND_STYLE.get(f.kind, 'white')}]{f.kind}[/]",
                  f"{f.score:.2f}",
                  f"[{SRC_STYLE.get(f.source, 'white')}]{f.source}[/]",
                  Text(f.username or "—"),
                  Text(secret, style="bold") if secret else "—",
                  Text(f.destination or "—"),
                  Text(note))
    console.print(Panel(t, title=Text(file, style="bold cyan"), title_align="left",
                        border_style="dim blue", padding=(0, 1)))


def render_summary(findings):
    if not findings:
        console.print("  [bold green]no credentials found[/]")
        return
    files = len({f.file for f in findings})
    n_confirmed = sum(1 for f in findings if f.source == "cnn+llm")
    stores = sum(1 for f in findings if f.record_type == "artifact")
    verified_store_creds = sum(1 for f in findings if f.container and f.verified)
    extra = f" · [cyan]{stores} store(s)[/]" if stores else ""
    if verified_store_creds:
        extra += f" · [bold green]{verified_store_creds}[/] verified store creds"
    console.print(f"  [bold]{len(findings)}[/] finding(s) in [bold]{files}[/] file(s)"
                  f" · [bold green]{n_confirmed}[/] confirmed by LLM"
                  f" · [dim]{sum(1 for f in findings if f.record_type == 'credential' and f.secret is None)} login-only[/]" + extra)


def findings_table(findings, show=False):
    """Grouped-by-file panels with one styled table of findings per file."""
    by_file = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    for file, fs in by_file.items():
        render_file(file, fs, show=show)
    render_summary(findings)
