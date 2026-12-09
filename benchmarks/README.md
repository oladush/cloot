# CredData benchmark

Validating cloot against the external [Samsung/CredData](https://github.com/Samsung/CredData)
labels (see [docs/benchmarks.md](../docs/benchmarks.md)). Data and repo clones are kept out
of git (see `.gitignore`).

## Reproducing

```bash
pip install pybase62                       # dependency of CredData's download_data.py
git clone --depth 1 https://github.com/Samsung/CredData benchmarks/CredData

# subset: 8 repositories with a medium number of labeled secrets (24..118 per repo)
cd benchmarks/CredData
python3 - <<'EOF'
import json, binascii
CHOSEN = {'8ba59c91','a0cd6261','e0b41e26','7f0408de','5aefaef8','638eb0c6','288eaba8','9bc5ca9e'}
snap = json.load(open('snapshot.json'))
sub = {k: v for k, v in snap.items()
       if f"{binascii.crc32(binascii.unhexlify(k)):08x}" in CHOSEN}
json.dump(sub, open('snapshot.subset.json', 'w'), indent=1)
EOF
cp snapshot.json snapshot.full.json && cp snapshot.subset.json snapshot.json
python3 download_data.py --data_dir data --jobs 4   # an obfuscate error at the end is fine,
cp snapshot.full.json snapshot.json                 # obfuscation is an optional step

# scoring (from the repository root)
python3 benchmarks/score_creddata.py            # CNN + regex, fast
python3 benchmarks/score_creddata.py --llm      # full pipeline, slow on CPU
python3 benchmarks/score_creddata.py --json     # machine-readable, with sample misses
```

## Metrics

CredData ground truth: rows with `GroundTruth=T` and `ValueStart/ValueEnd` offsets within
the line — the exact secret span. Our scorer reports:

- **exact** — a finding with a matching value (an extended tail such as `!` is allowed);
- **line** — any finding on the labeled line;
- **extra** — findings on unlabeled lines (not necessarily wrong: CredData only labels
  suspicious lines).

## First result (145 files, 441 secrets)

| metric | CNN + regex | + LLM (Bonsai-1.7B) |
|---|---|---|
| exact recall | 0.741 | 0.549 |
| line recall | 0.868 | 0.338 |
| extra findings | 1552 | 184 |
| time | ~15 s | ~75 min (CPU) |

Takeaways:

- Typical CNN misses are dictionary-like test passwords (`testpassword`, `password`),
  which it filters out as placeholders; CredData labels them as true.
- The LLM mode acts as a strict filter: findings are built only from the LLM's answer,
  and unconfirmed CNN hits are dropped (`pipeline.py`). Hence the high precision
  (extras drop 8x) and the low recall against CredData labels — a labeling-philosophy
  clash, not a regression. CNN-only is the correct mode for comparing with
  gitleaks/CredSweeper.
- Improvement candidate: the `--keep-cnn` flag keeps LLM-unconfirmed CNN findings
  marked as unconfirmed (implemented; see [docs/usage.md](../docs/usage.md)).
