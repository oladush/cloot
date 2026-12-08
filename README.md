<div align="center">
  <img src="assets/logo.svg" width="320" alt="cloot logo">
  <h1>cloot</h1>
  <p><b>c</b>reds + <b>loot</b> — contextual credential extraction from files</p>
  <p>
    <img src="https://img.shields.io/badge/models-models--v1-00e5ff" alt="models-v1">
    <img src="https://img.shields.io/badge/python-3.11%2B-3572A5" alt="python 3.11+">
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey" alt="macOS | Linux">
    <img src="https://img.shields.io/badge/LLM-MLX%20%7C%20llama.cpp-ff2ea6" alt="MLX | llama.cpp">
  </p>
</div>

Extracts credentials from files **with context understanding**: not just
"this string looks like a password", but which login it belongs to, what the secret is, and
where it works (host, service, connection string).

<p align="center">
  <img src="assets/demo.svg" width="720" alt="cloot scan demo">
</p>


Hybrid pipeline:

1. **CNN** ([bardsai/password-detector](https://huggingface.co/bardsai/password-detector),
   byte-level, ONNX int8, 0.7 MB), **fine-tuned on Russian context** (see `train/`) —
   quickly finds and scores secret-looking strings.
2. **LLM** ([Bonsai](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit), 1-bit, local:
   MLX on Apple Silicon, [llama.cpp](https://github.com/abetlen/llama-cpp-python) + GGUF
   on Linux/CPU) — reads the file and binds secrets into structured findings:
   `username / secret / destination / kind`. Drops placeholders and `os.environ`-style
   references, handles Russian prose where the CNN goes blind.
3. **Deterministic parsing** — connection strings (`scheme://user:pass@host`, including `@`
   inside the password), `ssh user@host` without a password, and `remote` hosts of OpenVPN
   profiles are parsed by code, not by a model.
4. **Validation** — every LLM value is checked: the secret must appear verbatim in the file,
   the login "snaps" to the closest text token, hallucinated destinations are dropped,
   truncated password tails (`GuestNet2026` → `GuestNet2026!`) are restored via the CNN.

## Installation

```bash
pip install -r requirements.txt

# models — assets of the models-v1 release (requires gh: https://cli.github.com):
gh release download models-v1 --dir /tmp/cloot-models
tar -xzf /tmp/cloot-models/cloot-onnx.tar.gz                                    # CNN detectors (required)
mkdir -p models/bonsai-1.7b
mv /tmp/cloot-models/Bonsai-1.7B-Q1_0.gguf models/bonsai-1.7b/                  # LLM, default on Linux/CPU
tar -xzf /tmp/cloot-models/cloot-bonsai-1.7b-mlx.tar.gz                         # LLM, default on macOS (MLX, fast)
tar -xzf /tmp/cloot-models/cloot-bonsai-8b-mlx.tar.gz                           # macOS, quality option (47/52 vs 41/52)
mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/ 2>/dev/null || \
  { mkdir -p models/bonsai-8b && mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/; }  # optional: quality CPU option
```

Without `gh`, the same files are available at direct URLs:
`https://github.com/oladush/cloot/releases/download/models-v1/<file_name>`
(the LLM backend is picked by the path: a directory means MLX, `.gguf` means llama.cpp;
see `--llm-model`). Alternative to the release — download weights straight from HuggingFace
(`bardsai/password-detector`, `prism-ml/Bonsai-8B-mlx-1bit`, `prism-ml/Bonsai-1.7B-mlx-1bit`,
`prism-ml/Bonsai-1.7B-gguf`, `prism-ml/Bonsai-8B-gguf`).

## Usage

```bash
# scan files/directories
python -m cloot scan path/to/loot/

# JSONL output, value masking, no LLM (CNN only, very fast)
python -m cloot scan loot/ --json
python -m cloot scan loot/ --mask
python -m cloot scan big_repo/ --no-llm

# by default the LLM only reads windows around CNN hits (CNN as the prefilter).
# Full LLM pass over every chunk (recall-first, ~10x slower):
python -m cloot scan loot/ --sweep
# also report CNN hits the LLM did not confirm (source=cnn):
python -m cloot scan loot/ --keep-cnn

# evaluate against a corpus with ground_truth.json
python -m cloot eval testdata/corpus
# same in machine-readable form (a single JSON document: per-file results + summary)
python -m cloot eval testdata/corpus --json
```

Sample output:

```
testdata/corpus/config.ini:10  [cnn+llm 1.00]  password
    user: inv_sync   secret: R3plic@!Sync_77   dest: db-replica.corp.local
    MySQL password for replica host
```

`scan` exit codes: `1` — findings, `0` — clean. Useful flags: `--threshold`,
`--model`, `--prefilter`, `--llm-model` (see `--help`). Active models are printed
in the startup header.

## Configuration

Models and the threshold can be fixed in a config file instead of passing flags every time.
Precedence: **CLI flag > environment variable > config file > built-in default**.

- config: `./cloot.toml` or `~/.config/cloot/config.toml` (see `cloot.toml.example`);
- environment variables: `CLOOT_MODEL`, `CLOOT_PREFILTER`, `CLOOT_LLM_MODEL`, `CLOOT_THRESHOLD`.

```toml
# cloot.toml
llm_model = "models/bonsai-8b/Bonsai-8B.gguf"   # quality option instead of the default 1.7B
threshold = 0.5
```

## Quality (testdata/corpus, 23 ground-truth entries)

| metric | result |
|---|---|
| passwords found | 23/23 |
| usernames correct | 23/23 |
| destination correct | 22/23 |
| extra findings | 0 |

Full corpus run (12 files) with the LLM — ~35 s on Apple Silicon; `--no-llm` — fractions of a second.

## Fine-tuning the CNN for Russian (`train/`)

The original model was trained on en/pl/de/es/fr and scored passwords in Russian prose ~0.0001.
The model is byte-level with no tokenizer, so fine-tuning on synthetic data is enough:

```bash
pip install torch onnx
python3 train/finetune.py --size all --docs 12000 --epochs 4   # -> models/onnx/ru/{tiny,default,large}/
```

`train/gen_data.py` generates documents with exact secret spans: Russian positives
(notes, chats, configs with Russian comments), trap negatives (password policy,
placeholders, env references, logs with timestamps/uuids/jti) and an English mix
against catastrophic forgetting. Fine-tuning starts from the `models/onnx/*/model.pt`
checkpoints (LR 1e-4, best epoch by min(F1_ru, F1_en)); export is fp32 ONNX + dynamic
int8, identical format to the original.

Result (val F1@0.5, synthetic): ru 0.43 → 1.00, en 0.99 → 1.00. On the corpus: Russian
files (`notes.txt`, `chat_export.txt`, `client.ovpn`) are now found by the CNN itself
(`cnn+llm 1.00` instead of `llm 0.00`), no false positives on logs. The CLI defaults are
the fine-tuned models (`models/onnx/ru/`); the originals remain in
`models/onnx/{tiny,default,large}/` and are enabled via `--model` / `--prefilter`.

## External benchmarks and corpora (for validation)

Our own `testdata/corpus` is synthetic; for validation on external data:

- **[Samsung/CredData](https://github.com/Samsung/CredData)** — files from open-source
  projects with manual true/false credential labeling. The de-facto standard:
  [CredSweeper](https://github.com/Samsung/CredSweeper) and
  [gitleaks](https://github.com/zricethezav/creddata_helpers/blob/main/benchmark.py)
  benchmark against it. Comparing with cloot requires an adapter: their labels are
  "line contains a credential", ours are `username/password/destination` triples, so
  the fair comparison is secret recall. See `benchmarks/` for a ready-made scorer.
- **[CredDetX](https://github.com/cobuild-tech/CredDetX)** — a span-level benchmark
  (dataset on HuggingFace, scorer and baselines included). The closest format to our task.
- **[OWASP/wrongsecrets](https://github.com/OWASP/wrongsecrets)** — an intentionally
  vulnerable repository with secrets hidden across the codebase (git history, binaries,
  CI) — for end-to-end `cloot scan` runs over a tree.
- Scanner fixtures: [gitleaks testdata](https://github.com/gitleaks/gitleaks),
  trufflehog — many small files with fake tokens of known formats (AWS/GitHub/Slack),
  covering secret types missing from our corpus.
- [canarytokens.org](https://canarytokens.org) — generates unique fake tokens to plant
  in your own test files.

Real breach dumps (Collection #1, RockYou, etc.) are not used: they contain real people's
credentials and have no labels.

## Limitations

- LLM stage: Bonsai-1.7B via MLX on Apple Silicon, Bonsai-1.7B via llama.cpp on Linux/CPU
  (defaults can be overridden with `--llm-model` or `cloot.toml`). Without an LLM, use
  `--no-llm` (CNN only, no context binding).
- LLM choice — speed vs quality (test corpus, 52 ground-truth pairs):
  [Bonsai-1.7B MLX](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) (macOS default) — 23 s, 41/52;
  [Bonsai-8B MLX](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) — 74 s, 47/52;
  [Bonsai-1.7B gguf](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) (Linux/CPU default) — 59 s, 42/52;
  [Bonsai-8B gguf](https://huggingface.co/prism-ml/Bonsai-8B-gguf) — 203 s, 47/52.
  The 1.7B drop is mostly destination binding. Switch via `--llm-model` or `cloot.toml`.
  Vanilla Qwen3-1.7B without thinking is not suitable for this task (22/52).
- Files larger than 2 MB are skipped; binary files are skipped.
- The LLM reads only ±600-character windows around CNN hits (CNN as the prefilter). A secret
  the CNN scored below 0.05 never reaches the LLM; `--sweep` disables gating (recall-first, slow).
- The same password under two different logins with a matching prefix may merge into one
  finding (deduplication heuristic).

## Acknowledgements

CNN models and the candidate-scoring idea — [bardsai/password-detector](https://huggingface.co/bardsai/password-detector) (Apache-2.0).
LLM — [Prism ML Bonsai](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) (Apache-2.0).
