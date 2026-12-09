"""Export an MLX LoRA adapter (train/finetune_llm.py) to a HF PEFT directory,
the input format of llama.cpp's convert_lora_to_gguf.py.

MLX stores lora_a [in, rank] / lora_b [rank, out] with y += scale * x @ a @ b;
PEFT stores lora_A.weight [rank, in] / lora_B.weight [out, rank] with scaling
lora_alpha / r, so the tensors transpose and mlx scale == lora_alpha / r.

Usage: python3 train/export_lora_hf.py <adapter dir> <output dir>
"""
import json
import sys
from pathlib import Path

import torch
from safetensors.torch import load_file, save_file


def main(src, dst):
    src, dst = Path(src), Path(dst)
    cfg = json.load(open(src / "adapter_config.json"))
    rank = cfg["lora_parameters"]["rank"]
    alpha = cfg["lora_parameters"]["scale"] * rank

    peft = {}
    for k, v in load_file(str(src / "adapters.safetensors")).items():
        if k.endswith(".lora_a"):
            peft["base_model.model." + k[:-7] + ".lora_A.weight"] = v.T.contiguous().to(torch.float32)
        elif k.endswith(".lora_b"):
            peft["base_model.model." + k[:-7] + ".lora_B.weight"] = v.T.contiguous().to(torch.float32)
        else:
            raise SystemExit(f"unexpected tensor: {k}")
    if not peft:
        raise SystemExit(f"no lora tensors in {src}")

    dst.mkdir(parents=True, exist_ok=True)
    save_file(peft, str(dst / "adapter_model.safetensors"))
    json.dump({
        "base_model_name_or_path": cfg.get("model", "prismml/Bonsai-1.7B"),
        "peft_type": "LORA",
        "task_type": "CAUSAL_LM",
        "r": rank,
        "lora_alpha": alpha,
        "lora_dropout": cfg["lora_parameters"].get("dropout", 0.0),
        "target_modules": sorted({k.rsplit(".", 2)[-2] for k in peft}),
        "bias": "none",
    }, open(dst / "adapter_config.json", "w"), indent=2)
    print(f"{len(peft)} tensors (r={rank}, alpha={alpha}) -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
