"""Command line interface.

  cloot scan FILE_OR_DIR [...] [--no-llm] [--json] [--mask]
  cloot eval testdata/corpus
  cat notes.txt > f.txt; cloot scan f.txt
"""
import argparse
import os
import platform
import sys

DEFAULT_MODEL = "models/onnx/ru/default/model_int8.onnx,models/onnx/ru/large/model_int8.onnx"
DEFAULT_PREFILTER = "models/onnx/ru/tiny/model_int8.onnx"
# MLX on Apple Silicon, llama.cpp (.gguf, CPU) elsewhere; override with --llm-model
_IS_APPLE_SILICON = sys.platform == "darwin" and platform.machine() == "arm64"
DEFAULT_LLM = ("models/bonsai-1.7b/mlx" if _IS_APPLE_SILICON
               else "models/bonsai-1.7b/Bonsai-1.7B-Q1_0.gguf")

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Where an installed cloot finds models: $CLOOT_HOME, else the XDG data dir.
_DATA_ROOT = os.environ.get(
    "CLOOT_HOME",
    os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "cloot"))


def _resolve(path):
    """Accept paths relative to the cwd, falling back to the project root and the data dir."""
    if not path or os.path.exists(path):
        return path
    for root in (_PROJECT_ROOT, _DATA_ROOT):
        alt = os.path.join(root, path)
        if os.path.exists(alt):
            return alt
    return path


def _build_scanner(a, use_llm):
    from .detector import SecretDetector
    from .kdbx import KdfLimits
    from .pipeline import Scanner
    if a.max_db_candidates < 1 or a.db_unlock_timeout <= 0 or a.db_total_timeout <= 0 \
            or a.db_max_kdf_memory_mb < 1 or a.db_max_aes_rounds < 1:
        raise ValueError("database unlock limits must be positive")
    db_password = None
    if a.db_password_file:
        with open(a.db_password_file, encoding="utf-8") as f:
            raw = f.read()
        db_password = raw.splitlines()[0] if raw.splitlines() else ""
    db_keyfile = _resolve(a.db_keyfile) if a.db_keyfile else None
    if db_keyfile and not os.path.isfile(db_keyfile):
        raise ValueError(f"keyfile not found: {db_keyfile}")
    det = SecretDetector(",".join(_resolve(p) for p in a.model.split(",")),
                         threshold=a.threshold,
                         prefilter=_resolve(a.prefilter) if a.prefilter else None)
    analyzer = None
    if use_llm:
        from .llm import ContextAnalyzer
        # "<model dir>::<adapter dir>" — resolve each part (installed tool runs
        # from any cwd; models live in the project root or the data dir)
        analyzer = ContextAnalyzer("::".join(_resolve(p) for p in a.llm_model.split("::")))
    return Scanner(
        det, analyzer, llm_sweep=getattr(a, "sweep", False),
        keep_cnn=getattr(a, "keep_cnn", False),
        db_unlock=a.db_unlock or db_password is not None,
        max_db_candidates=a.max_db_candidates,
        db_unlock_timeout=a.db_unlock_timeout,
        db_total_timeout=a.db_total_timeout,
        db_kdf_limits=KdfLimits(max_kdf_memory_mb=a.db_max_kdf_memory_mb,
                                max_aes_rounds=a.db_max_aes_rounds),
        db_password=db_password, db_keyfile=db_keyfile,
    )


def _add_common(ap):
    ap.add_argument("--model", help="CNN model(s), comma-separated ensemble")
    ap.add_argument("--prefilter", help="fast pre-filter model ('' to disable)")
    ap.add_argument("--threshold", type=float)
    ap.add_argument("--llm-model", help="path to the LLM: a directory for MLX, a .gguf file for llama.cpp")
    ap.add_argument("--db-unlock", action=argparse.BooleanOptionalAction, default=None,
                    help="try context passwords/keyfiles to open KeePass databases (default: on; --no-db-unlock disables)")
    ap.add_argument("--max-db-candidates", type=int,
                    help="maximum KDF attempts per KeePass database (default: 32)")
    ap.add_argument("--db-unlock-timeout", type=float,
                    help="maximum seconds to open one KeePass database (default: 30)")
    ap.add_argument("--db-total-timeout", type=float,
                    help="total time budget in seconds for opening databases (default: 300)")
    ap.add_argument("--db-max-kdf-memory-mb", type=int,
                    help="skip databases whose Argon2 memory setting exceeds this MiB limit (default: 256)")
    ap.add_argument("--db-max-aes-rounds", type=int,
                    help="skip databases whose AES-KDF rounds exceed this limit (default: 100000000)")
    ap.add_argument("--db-password-file",
                    help="also try this explicit master password from a file (first line) against KeePass databases")
    ap.add_argument("--db-keyfile", help="also try this KeePass keyfile against discovered KeePass databases")


def _resolve_config(a):
    """Apply precedence: CLI flag > env var > cloot.toml > built-in default."""
    from .config import load_config, pick, pick_bool
    cfg = load_config()
    a.model = pick(a.model, "CLOOT_MODEL", cfg, "model", DEFAULT_MODEL)
    a.prefilter = pick(a.prefilter, "CLOOT_PREFILTER", cfg, "prefilter", DEFAULT_PREFILTER)
    a.llm_model = pick(a.llm_model, "CLOOT_LLM_MODEL", cfg, "llm_model", DEFAULT_LLM)
    a.threshold = float(pick(a.threshold, "CLOOT_THRESHOLD", cfg, "threshold", 0.5))
    a.db_unlock = pick_bool(a.db_unlock, "CLOOT_DB_UNLOCK", cfg, "db_unlock", True)
    a.max_db_candidates = int(pick(a.max_db_candidates, "CLOOT_MAX_DB_CANDIDATES", cfg, "max_db_candidates", 32))
    a.db_unlock_timeout = float(pick(a.db_unlock_timeout, "CLOOT_DB_UNLOCK_TIMEOUT", cfg, "db_unlock_timeout", 30.0))
    a.db_total_timeout = float(pick(a.db_total_timeout, "CLOOT_DB_TOTAL_TIMEOUT", cfg, "db_total_timeout", 300.0))
    a.db_max_kdf_memory_mb = int(pick(a.db_max_kdf_memory_mb, "CLOOT_DB_MAX_KDF_MEMORY_MB", cfg, "db_max_kdf_memory_mb", 256))
    a.db_max_aes_rounds = int(pick(a.db_max_aes_rounds, "CLOOT_DB_MAX_AES_ROUNDS", cfg, "db_max_aes_rounds", 100_000_000))
    a.db_password_file = pick(a.db_password_file, "CLOOT_DB_PASSWORD_FILE", cfg, "db_password_file", None)
    a.db_keyfile = pick(a.db_keyfile, "CLOOT_DB_KEYFILE", cfg, "db_keyfile", None)
    if a.llm_model == DEFAULT_LLM:
        # a locally trained LoRA adapter (train/finetune_llm.py) upgrades the default model:
        # the MLX adapter dir next to the MLX model, or any *.gguf adapter for llama.cpp
        lora = os.path.join(os.path.dirname(DEFAULT_LLM), "lora")
        lora = _resolve(lora)
        if DEFAULT_LLM.endswith("/mlx") and os.path.isdir(lora):
            a.llm_model = f"{DEFAULT_LLM}::{lora}"
        elif DEFAULT_LLM.endswith(".gguf"):
            import glob
            adapters = sorted(glob.glob(os.path.join(lora, "*.gguf")))
            if adapters:
                a.llm_model = f"{DEFAULT_LLM}::{adapters[0]}"
    return a


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cloot",
                                 description="Extract credentials from files: CNN finds secrets, "
                                             "a local LLM understands their context.")
    from . import __version__
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="scan files or directories")
    sp.add_argument("paths", nargs="+", help="files or directories")
    sp.add_argument("--no-llm", action="store_true", help="CNN only, skip context analysis")
    sp.add_argument("--sweep", action="store_true",
                    help="send every chunk to the LLM instead of gating by CNN hits "
                         "(recall-first but ~10x slower)")
    sp.add_argument("--keep-cnn", action="store_true",
                    help="also report CNN hits the LLM did not confirm (source=cnn)")
    sp.add_argument("--json", action="store_true", help="one JSON object per finding")
    sp.add_argument("--mask", action="store_true", help="mask secret values in the output")
    sp.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    _add_common(sp)

    ep = sub.add_parser("eval", help="evaluate against a corpus with ground_truth.json")
    ep.add_argument("corpus", help="directory containing ground_truth.json")
    ep.add_argument("--json", action="store_true", help="machine-readable report (single JSON document)")
    ep.add_argument("--mask", action="store_true", help="mask secret values in the report")
    ep.add_argument("--summary-only", action="store_true", help="emit only aggregate JSON counts")
    _add_common(ep)

    a = ap.parse_args(argv)
    a = _resolve_config(a)

    if a.cmd == "scan":
        from . import __version__, report, ui
        models = ui.describe_models(a.model, a.prefilter, a.llm_model if not a.no_llm else "off")
        if not a.json:
            ui.banner(__version__, models)
            if not ui.console.is_terminal and not a.quiet:
                print(f"models: {models}", file=sys.stderr)
        try:
            scanner = _build_scanner(a, use_llm=not a.no_llm)
        except (OSError, ValueError) as e:
            ap.error(str(e))
        show = not a.mask

        if a.json:  # stream JSONL as files are scanned
            found_any = False
            for _, fs in scanner.iter_paths(a.paths):
                if fs:
                    report.render_json(fs, show=show)
                    found_any = True
            return 1 if found_any else 0

        if ui.console.is_terminal:  # stream panels above the live progress spinner
            findings = []
            if a.quiet:
                for path, fs in scanner.iter_paths(a.paths):
                    if fs:
                        ui.render_file(path, fs, show=show)
                    findings.extend(fs)
            else:
                with ui.progress() as prog:
                    task = prog.add_task("", file="", tok="")
                    if scanner.analyzer:
                        scanner.analyzer.on_stats = lambda last, avg: prog.update(
                            task, tok=f"{last:.0f} tok/s · avg {avg:.0f}")
                    for path, fs in scanner.iter_paths(
                            a.paths, progress=lambda p: prog.update(task, file=p)):
                        if fs:
                            ui.render_file(path, fs, show=show)
                        findings.extend(fs)
            ui.render_summary(findings)
            return 1 if findings else 0

        progress = (lambda p: print(f"scanning {p} ...", file=sys.stderr)) if not a.quiet else None
        findings = scanner.scan_paths(a.paths, progress=progress)
        report.render_console(findings, show=show)
        return 1 if findings else 0

    if a.cmd == "eval":
        from . import __version__, ui
        if not (a.json or a.summary_only):
            ui.banner(__version__, ui.describe_models(a.model, a.prefilter, a.llm_model))
        from .eval import evaluate
        try:
            scanner = _build_scanner(a, use_llm=True)
        except (OSError, ValueError) as e:
            ap.error(str(e))
        return evaluate(scanner, a.corpus, json_out=a.json, show=not a.mask,
                        summary_only=a.summary_only)

    return 2


if __name__ == "__main__":
    sys.exit(main())
