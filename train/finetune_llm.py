"""LoRA fine-tune of the context-extraction LLM (Bonsai-1.7B, MLX) on synthetic data.

The training sequences are rendered through the exact runtime prompt path
(cloot.llm._messages + the tokenizer chat template with enable_thinking=False), so what the
model sees at training time is byte-identical to what ContextAnalyzer sends at scan time.
The loss is masked to the answer (the JSON array + <|im_end|>).

Run from the project root:
    python3 train/finetune_llm.py --samples 1500 --iters 600 --adapter-path models/bonsai-1.7b/lora

Use the adapter at scan time:
    python3 -m cloot scan loot/ --llm-model "models/bonsai-1.7b/mlx::models/bonsai-1.7b/lora"
"""
import argparse
import json
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_sft
from cloot.llm import _messages


class SFTDataset:
    """Pre-rendered (tokens, offset) pairs; the trainer masks loss to tokens[offset:]."""

    def __init__(self, samples, tokenizer, render):
        self.items = [render(s, tokenizer) for s in samples]

    def process(self, item):
        return item  # already rendered; CacheDataset calls this

    def __getitem__(self, idx):
        return self.items[idx]

    def __len__(self):
        return len(self.items)


def render(sample, tok):
    prompt = tok.apply_chat_template(_messages(sample["fragment"], sample["hints"]),
                                     tokenize=False, add_generation_prompt=True,
                                     enable_thinking=False)
    answer = json.dumps(sample["answer"], ensure_ascii=False)
    p_ids = tok.encode(prompt)
    a_ids = tok.encode(answer) + [tok.eos_token_id]
    return p_ids + a_ids, len(p_ids)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/bonsai-1.7b/mlx")
    ap.add_argument("--adapter-path", default="models/bonsai-1.7b/lora")
    ap.add_argument("--samples", type=int, default=1500)
    ap.add_argument("--iters", type=int, default=600)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--learning-rate", type=float, default=1e-5)
    ap.add_argument("--num-layers", type=int, default=16)
    ap.add_argument("--rank", type=int, default=16)
    ap.add_argument("--grad-checkpoint", action="store_true")
    ap.add_argument("--resume", help="adapter file to continue training from")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()

    import mlx_lm.lora as lora
    from mlx_lm import load

    print(f"generating {a.samples} synthetic samples ...")
    samples = gen_sft.generate(a.samples, seed=a.seed)
    n_pos = sum(1 for s in samples if s["answer"])
    print(f"  {n_pos} positive / {len(samples) - n_pos} negative")

    print("loading model ...")
    model, tokenizer = load(a.model, tokenizer_config={"trust_remote_code": True})

    split = max(1, int(a.samples * 0.05))
    valid = SFTDataset(samples[:split], tokenizer, render)
    train = SFTDataset(samples[split:], tokenizer, render)
    lens = sorted(len(t) for t, _ in train.items)
    print(f"  seq len p50={lens[len(lens)//2]} p95={lens[int(len(lens)*0.95)]} max={lens[-1]}")

    cfg = dict(lora.CONFIG_DEFAULTS)
    cfg.update(model=a.model, train=True, data="", seed=a.seed,
               num_layers=a.num_layers, batch_size=a.batch_size, iters=a.iters,
               learning_rate=a.learning_rate, adapter_path=a.adapter_path,
               steps_per_report=20, steps_per_eval=200, save_every=100,
               grad_checkpoint=a.grad_checkpoint,
               resume_adapter_file=a.resume,
               val_batches=min(10, len(valid) // a.batch_size or 1),
               lora_parameters={"rank": a.rank, "dropout": 0.0, "scale": 20.0})
    lora.train_model(types.SimpleNamespace(**cfg), model, train, valid)
    print(f"adapter saved to {a.adapter_path}")


if __name__ == "__main__":
    main()
