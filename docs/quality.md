# Quality and limitations

## Quality (testdata/corpus, 23 ground-truth entries)

| metric | result |
|---|---|
| passwords found | 23/23 |
| usernames correct | 23/23 |
| destination correct | 22/23 |
| extra findings | 0 |

Full corpus run (12 files) with the LLM — ~35 s on Apple Silicon; `--no-llm` —
fractions of a second.

## Choosing the LLM — speed vs quality

Test corpus, 52 ground-truth pairs:

| model | backend | time | score |
|---|---|---|---|
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) | MLX (macOS default) | 23 s | 41/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) | MLX | 74 s | 47/52 |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) | gguf (Linux/CPU default) | 59 s | 42/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-gguf) | gguf | 203 s | 47/52 |

The 1.7B drop is mostly destination binding. Switch via `--llm-model` or
`cloot.toml`. Vanilla Qwen3-1.7B without thinking is not suitable for this
task (22/52).

## Limitations

- LLM stage: Bonsai-1.7B via MLX on Apple Silicon, Bonsai-1.7B via llama.cpp on
  Linux/CPU (defaults can be overridden with `--llm-model` or `cloot.toml`).
  Without an LLM, use `--no-llm` (CNN only, no context binding).
- Files larger than 2 MB are skipped; binary files are skipped.
- The LLM reads only ±600-character windows around CNN hits (CNN as the prefilter).
  A secret the CNN scored below 0.05 never reaches the LLM; `--sweep` disables
  gating (recall-first, slow).
- The same password under two different logins with a matching prefix may merge
  into one finding (deduplication heuristic).
