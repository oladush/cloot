# Quality and limitations

## Quality (testdata/corpus, 52 ground-truth pairs)

| metric | Bonsai-1.7B | + LoRA adapter |
|---|---|---|
| passwords found | 41/52 | **49/52** |
| username correct | 36/41 | **48/49** |
| destination correct | 29/41 | **44/49** |
| extra findings | 1 | 2 |

Full corpus run (23 files) with the LLM — ~25 s on Apple Silicon; `--no-llm` —
fractions of a second.

## Choosing the LLM — speed vs quality

Test corpus, 52 ground-truth pairs:

| model | backend | time | score |
|---|---|---|---|
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) + LoRA | MLX (macOS default, adapter picked up automatically) | 25 s | **49/52** |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) + LoRA | gguf (same adapter converted to GGUF, see [fine-tuning](training.md)) | 100 s | **49/52** |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) | MLX | 25 s | 41/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) | MLX | 74 s | 47/52 |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) | gguf (Linux/CPU default) | 59 s | 42/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-gguf) | gguf | 203 s | 47/52 |

A locally trained 1.7B + LoRA (`train/finetune_llm.py`, see
[CNN & LLM fine-tuning](training.md)) beats the stock 8B at a third of its
latency, and the adapter transfers to llama.cpp (GGUF) at full quality — the
Linux/CPU default gets the same 49/52. Switch models via `--llm-model` or
`cloot.toml`. Vanilla Qwen3-1.7B without thinking is not suitable for this
task (22/52).

## Limitations

- LLM stage: Bonsai-1.7B via MLX on Apple Silicon, Bonsai-1.7B via llama.cpp on
  Linux/CPU (defaults can be overridden with `--llm-model` or `cloot.toml`).
  Without an LLM, use `--no-llm` (CNN only, no context binding).
- Text files larger than 2 MB are skipped; non-KeePass binary files are skipped.
  KeePass files are inspected separately (default max 64 MB) and can be larger or
  arbitrarily renamed. Legacy `.kdb` is detect-only; attachments and Windows user
  account (DPAPI) database protection are not handled in this stage. Automatically
  linked keyfiles use `.key`/`.keyx` extensions; use `--db-keyfile` for another name.
- The LLM reads only windows around CNN hits (CNN as the prefilter): ±600
  characters around every hit scoring ≥ 0.05, plus windows around weaker
  candidates (down to 1e-5) when a password keyword ("пароль", "password",
  "учётка", …) appears nearby — the CNN sees only ~64 bytes of left context and
  goes blind when the keyword is a line away. `--sweep` disables gating
  entirely (recall-first, slow).
- The same password under two different logins with a matching prefix may merge
  into one finding (deduplication heuristic).
