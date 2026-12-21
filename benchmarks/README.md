# External benchmarks

Three external benchmarks live here (all out of git, see `.gitignore`):

- **CredData** (Samsung) — labeled credential lines from real repos, scorer below.
- **CredDetX** — span-level benchmark, closest to cloot's task. Code and scorer are
  cloned from [cobuild-tech/CredDetX](https://github.com/cobuild-tech/CredDetX); the
  dataset (3,027 texts, 4,016 secret spans, dev/test splits) is downloaded from
  [Hugging Face](https://huggingface.co/datasets/CobuildX-AI/CredDetX) into
  `CredDetX/data/` (sha256-verified against `checksums.sha256`). Score a detector with
  `python src/score.py --gold data/test.jsonl --pred my_predictions.jsonl` (predictions:
  JSONL `{"id": ..., "spans": [{"start", "end", "label"}]}`).
- **wrongsecrets** ([OWASP](https://github.com/OWASP/wrongsecrets)) — an intentionally
  vulnerable app with secrets hidden across the codebase, git history, binaries and CI;
  for end-to-end `cloot scan` runs. No line-level labels — use it qualitatively.

## CredData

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

| metric | CNN + regex (initial) | CNN + regex (current) | + LLM (Bonsai-1.7B, initial) |
|---|---|---|---|
| exact recall | 0.741 | **0.771** | 0.549 |
| line recall | 0.868 | 0.574* | 0.338 |
| extra findings | 1552 | **937** | 184 |
| time | ~15 s | ~15 s | ~75 min (CPU) |

\* The current CNN-only path runs the same deduplication (`add()`) and deterministic
parsers as the full pipeline: repeated copies of one credential collapse to the first
occurrence, so a single finding no longer hits every repeated line of the same secret.
The exact-secret recall rises (327 → 340) and noise drops by ~40%.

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
