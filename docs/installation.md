# Installation

## As a tool (recommended)

[pipx](https://pipx.pypa.io) keeps cloot in an isolated environment and puts the
`cloot` command on your PATH:

```bash
# macOS (Apple Silicon) — LLM backend: MLX (+ KeePass unlocking)
pipx install 'cloot[mlx,keepass] @ git+https://github.com/oladush/cloot.git'
# Linux/CPU (and Intel Macs) — LLM backend: llama.cpp (+ KeePass unlocking)
pipx install 'cloot[llamacpp,keepass] @ git+https://github.com/oladush/cloot.git'
# CNN only (no LLM; KeePass detection still works, opening needs [keepass]):
pipx install git+https://github.com/oladush/cloot.git
```

The `[llm]` extra pulls the right backend for your platform automatically.
The `[keepass]` extra (`pykeepass`, `defusedxml`) is needed to **open** KDBX databases;
signature/header detection and context evidence collection work without it.

## From a checkout

```bash
pip install '.[mlx,keepass]'   # or '.[llamacpp,keepass]'
# development (includes LLM backend + KeePass):
pip install -r requirements.txt
```

## Models

Models are downloaded separately and live in the data dir `~/.local/share/cloot`
(override with the `CLOOT_HOME` environment variable). Relative model paths from
flags, `cloot.toml` and the built-in defaults are resolved against the cwd first,
then this directory (from a source checkout, `models/` in the repo root keeps working).

From a checkout, `make models` runs the whole download below, picking the LLM and
its pretrained LoRA adapter for your platform automatically (`make models-8b` adds
the quality 8B option):

```bash
DATA="${CLOOT_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/cloot}"
mkdir -p "$DATA" && cd "$DATA"

# models — assets of the models-v1 release (requires gh: https://cli.github.com)
gh release download models-v1 --repo oladush/cloot --dir /tmp/cloot-models --clobber
tar -xzf /tmp/cloot-models/cloot-onnx.tar.gz                                    # CNN detectors (required)
mkdir -p models/bonsai-1.7b/lora
mv /tmp/cloot-models/Bonsai-1.7B-Q1_0.gguf models/bonsai-1.7b/                  # LLM, default on Linux/CPU
mv /tmp/cloot-models/Bonsai-1.7B-cloot-lora-f16.gguf models/bonsai-1.7b/lora/   # LoRA, llama.cpp (49/52 vs 42/52)
tar -xzf /tmp/cloot-models/cloot-bonsai-1.7b-mlx.tar.gz                         # LLM, default on macOS (MLX, fast)
tar -xzf /tmp/cloot-models/cloot-bonsai-1.7b-lora-mlx.tar.gz                    # LoRA, MLX (49/52 vs 41/52)
tar -xzf /tmp/cloot-models/cloot-bonsai-8b-mlx.tar.gz                           # macOS, quality option (47/52 vs 41/52)
mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/ 2>/dev/null || \
  { mkdir -p models/bonsai-8b && mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/; }  # optional: quality CPU option
```

The LoRA adapters are also available separately:
`cloot-bonsai-1.7b-lora-mlx.tar.gz` (macOS) and
`Bonsai-1.7B-cloot-lora-f16.gguf` (llama.cpp). Extract or place them into
`models/bonsai-1.7b/lora/`; the CLI picks up the adapter for the default model
automatically.

Without `gh`, the same files are available at direct URLs:
`https://github.com/oladush/cloot/releases/download/models-v1/<file_name>`.
Alternative to the release — download weights straight from HuggingFace
(`bardsai/password-detector`, `prism-ml/Bonsai-8B-mlx-1bit`, `prism-ml/Bonsai-1.7B-mlx-1bit`,
`prism-ml/Bonsai-1.7B-gguf`, `prism-ml/Bonsai-8B-gguf`).

The LLM backend is picked by the model path: a directory means MLX, a `.gguf` file
means llama.cpp (see `--llm-model` and [configuration.md](configuration.md)).
