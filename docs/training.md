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
