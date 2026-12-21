"""Run python -m benchmarks.clean_files from the checkout on Apple Silicon."""
import argparse
import json
import hashlib
from time import process_time
from collections import Counter
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

MODES = ("cnn", "base", "lora")
NOTES = [
    ("py", 'import os\npassword = os.getenv("APP_PASSWORD")'),
    ("yaml", 'password: "${APP_PASSWORD}"'),
    ("toml", 'password = "<replace-me>"'),
    ("json", '{"password": null, "enabled": false}'),
    ("md", "Пароль должен содержать минимум 12 символов и одну цифру."),
    ("txt", "Never share your password. Reset it from the settings page."),
    ("html", '<input type="password" autocomplete="new-password">'),
    ("sql", "CREATE TABLE accounts (password_hash TEXT NOT NULL);"),
    ("log", "INFO password reset requested. Request ID: 12345678"),
    ("js", "const apiKey = process.env.API_KEY;"),
    ("ini", "[example]\npassword = ********"),
    ("csv", "product,quantity\nnotebook,12"),
]


def corpus(extended=False):
    yield from NOTES
    if not extended:
        return
    products = "pencils pens rulers markers folders erasers notebooks crayons brushes envelopes".split()
    cities = "Tomsk Omsk Perm Kazan Samara Ufa Moscow Pskov Tula Sochi".split()
    for i, city in enumerate(cities):
        for j, item in enumerate(products):
            n = 1 + i * 10 + j
            yield "csv", f"city,product,quantity\n{city},{item},{n}"
            yield "json", json.dumps(dict(city=city, item=item, count=n))
            yield "md", f"# {city}\n- {item}: {n} units available"
            yield "txt", f"Склад {city}. Товар {item}. Остаток {n} шт."
            yield "log", f"INFO Shipment received at {city}: {n} boxes of {item}"
            yield "html", f"<article><h2>{city}</h2><p>{item}: {n}</p></article>"
            yield "sql", f"SELECT {item} FROM inventory WHERE city = '{city}' LIMIT {n};"
            yield "yaml", f"warehouse: {city}\nstock:\n  {item}: {n}"
            yield "ini", f"[{city}]\n{item} = {n}"
            yield "py", f'orders = {{"{city}": {{"{item}": {n}}}}}'
    for area in ("billing", "catalog", "support", "orders", "reports", "shipping"):
        for key in ("password", "api_key", "access_token"):
            name = f"{area}_{key}".upper()
            yield "py", f'import os\n{key} = os.environ["{name}"]'
            yield "yaml", f"{area}:\n  {key}: ${{{name}}}"
            yield "md", f"Configure {key} via the {name} environment variable."


def measure(scanner, paths):
    cpu_start = process_time()
    start = perf_counter()
    rows = [(path, len(fs)) for path, fs in scanner.iter_paths(paths)]
    elapsed = perf_counter() - start
    if Counter(path for path, _ in rows) != Counter(paths):
        raise RuntimeError("Incomplete clean corpus scan")
    cpu = process_time() - cpu_start
    return dict(seconds=round(elapsed, 4), flagged=sum(bool(n) for _, n in rows),
                alerts=sum(n for _, n in rows),
                cpu_s=round(cpu, 4))


def fingerprint(extended):
    return hashlib.sha256(json.dumps(list(corpus(extended))).encode()).hexdigest()


def benchmark(mode, extended, repeats):
    from cloot.cli import DEFAULT_MODEL, DEFAULT_PREFILTER
    from cloot.detector import SecretDetector
    from cloot.llm import ContextAnalyzer
    from cloot.pipeline import Scanner

    with tempfile.TemporaryDirectory() as folder:
        paths = []
        for i, (ext, note) in enumerate(corpus(extended)):
            path = Path(folder) / f"case{i}.{ext}"
            path.write_text(note + "\n", encoding="utf-8")
            paths.append(str(path))
        start = perf_counter()
        detector = SecretDetector(DEFAULT_MODEL, threshold=0.5, prefilter=DEFAULT_PREFILTER)
        model = "models/bonsai-1.7b/mlx"
        if mode == "lora":
            model += "::models/bonsai-1.7b/lora"
        analyzer = None if mode == "cnn" else ContextAnalyzer(model)
        scanner = Scanner(detector, analyzer, db_unlock=False)
        setup = perf_counter() - start
        runs = [measure(scanner, paths) for _ in range(1 + repeats)]
        mlx_peak = None
        if analyzer is not None:
            import mlx.core as mx
            mlx_peak = round(mx.get_peak_memory() / 2**20)
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(json.dumps(dict(mode=mode, corpus=fingerprint(extended),
                              mlx_peak_mib=mlx_peak, files=len(paths), setup_s=round(setup, 3),
                              first=runs[0], warm=runs[1:],
                              warm_median_s=median(r["seconds"] for r in runs[1:]),
                              peak_rss_mib=round(rss / (2**20 if sys.platform == "darwin" else 1024)))),
              flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", choices=MODES)
    parser.add_argument("--extended", action="store_true")
    parser.add_argument("--repeats", type=int, default=3, help="warm passes per mode")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    if args.mode:
        benchmark(args.mode, args.extended, args.repeats)
    else:
        for mode in MODES:
            subprocess.run([sys.executable, "-m", "benchmarks.clean_files", mode,
                            *sys.argv[1:]], check=True)
