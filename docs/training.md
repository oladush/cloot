# Fine-tuning the CNN for Russian (`train/`)

The original model was trained on en/pl/de/es/fr and scored passwords in Russian
prose ~0.0001. The model is byte-level with no tokenizer, so fine-tuning on
synthetic data is enough:

```bash
pip install -e .[train]
python3 train/finetune.py --size all --docs 12000 --epochs 4   # -> models/onnx/ru/{tiny,default,large}/
```

`train/gen_data.py` generates documents with exact secret spans: Russian positives
(notes, chats, configs with Russian comments), trap negatives (password policy,
placeholders, env references, logs with timestamps/uuids/jti) and an English mix
against catastrophic forgetting. Fine-tuning starts from the `models/onnx/*/model.pt`
checkpoints (LR 1e-4, best epoch by min(F1_ru, F1_en)); export is fp32 ONNX +
dynamic int8, identical format to the original.

Result (val F1@0.5, synthetic): ru 0.43 → 1.00, en 0.99 → 1.00. On the corpus:
Russian files (`notes.txt`, `chat_export.txt`, `client.ovpn`) are now found by the
CNN itself (`cnn+llm 1.00` instead of `llm 0.00`), no false positives on logs. The
CLI defaults are the fine-tuned models (`models/onnx/ru/`); the originals remain in
`models/onnx/{tiny,default,large}/` and are enabled via `--model` / `--prefilter`.

# Fine-tuning the LLM (`train/finetune_llm.py`)

The stock Bonsai-1.7B binds secrets to their context ~as well as prompt
engineering allows; a LoRA adapter trained on synthetic extraction data closes
most of the gap to the 8B model (see [quality](quality.md)).
`train/gen_sft.py` generates `(fragment, hints) → JSON` samples that mirror the
runtime I/O exactly (same system prompt, same chat template, loss masked to the
answer): Russian prose, env files, connection strings, `.pgpass`, shell history,
onboarding letters, call transcripts, placeholders/env-references as negatives.
Nothing is copied from `testdata/corpus`.

```bash
python3 train/finetune_llm.py --samples 2000 --iters 600 --batch-size 2 \
    --adapter-path models/bonsai-1.7b/lora      # ~40 min on Apple Silicon
```

The CLI picks up `models/bonsai-1.7b/lora` automatically when the default MLX
model is used; explicitly:
`--llm-model "models/bonsai-1.7b/mlx::models/bonsai-1.7b/lora"`
(`<model dir>::<adapter dir>`). Training is sensitive to the data mix and the
iteration budget: in our runs 600 iters @ lr 1e-5 on the base mix scored best
(49/52); heavier mixes and resumed runs overfit the synthetic distribution and
lost 2–4 points on the corpus. Always compare against
`cloot eval testdata/corpus` before adopting a new adapter.

## Running the adapter on llama.cpp (GGUF)

Prebuilt MLX and GGUF LoRA adapters are attached to the `models-v1` release;
`make models` downloads the one matching your platform. To rebuild it yourself,
the MLX adapter converts to a GGUF LoRA that llama.cpp applies on top of the
Q1_0 base at inference time (the 1-bit base itself is never fused, so no
precision is lost):

```bash
# 1. MLX adapter -> HF PEFT layout (lora_a/lora_b transpose to lora_A/lora_B,
#    mlx scale 20.0 == lora_alpha 320 at rank 16)
python3 train/export_lora_hf.py models/bonsai-1.7b/lora .cache/lora_hf

# 2. HF PEFT -> GGUF LoRA (needs a llama.cpp checkout for conversion/ + gguf-py;
#    --base only needs config/tokenizer files, no weights)
python3 /path/to/llama.cpp/convert_lora_to_gguf.py \
    --base models/bonsai-1.7b/mlx \
    --outfile models/bonsai-1.7b/lora/Bonsai-1.7B-cloot-lora-f16.gguf \
    --outtype f16 .cache/lora_hf
```

The CLI picks up `lora/*.gguf` next to the default GGUF model automatically;
explicitly: `--llm-model "models/bonsai-1.7b/Bonsai-1.7B-Q1_0.gguf::models/bonsai-1.7b/lora/Bonsai-1.7B-cloot-lora-f16.gguf"`
(`<model.gguf>::<adapter.gguf>`). Requires a llama.cpp build with Q1_0 support
(b9599+ tested).
