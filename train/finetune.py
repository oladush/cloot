"""Fine-tune the password-detector CNN on Russian context and re-export to ONNX.

Run from anywhere:  python3 train/finetune.py --size all --docs 9000 --epochs 4

Pipeline per model size (tiny/default/large):
  1. generate synthetic docs (RU positives/negatives + EN mix), label candidates
  2. measure the original checkpoint on a held-out val split (baseline)
  3. fine-tune with a small LR, keep the best epoch by min(F1_ru, F1_en)
  4. export fp32 ONNX + dynamic-int8 ONNX into models/onnx/ru/<size>/, save the .pt too
"""
import argparse
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # after site-packages:
# models/ holds the onnx/ dir with the checkpoints; appending (not prepending) keeps
# the real onnx package importable

import numpy as np
import torch

from creds_extractor.candidates import extract
from creds_extractor.encode import TYPES, encode
from creds_extractor.model import build
from train.gen_data import generate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def is_ru(text):
    return any("а" <= ch.lower() <= "я" or ch == "ё" for ch in text)


def make_samples(docs, neg_per_doc=4, seed=0):
    """Encode docs into (ids, seg, label, type_idx, lang). Positives come from the exact spans
    plus extractor candidates overlapping them; a few non-overlapping candidates per doc
    become negatives — the same distribution the model sees at inference."""
    r = np.random.RandomState(seed)
    ids_l, seg_l, y_l, t_l, lang_l = [], [], [], [], []
    for text, spans in docs:
        lang = is_ru(text)
        for s, e, kind in spans:
            ids, seg = encode(text, s, e)
            ids_l.append(ids); seg_l.append(seg); y_l.append(1); t_l.append(TYPES.index(kind)); lang_l.append(lang)
        negs = []
        for c in extract(text):
            hit, partial = False, False
            for s, e, kind in spans:
                inter = min(c.end, e) - max(c.start, s)
                if inter <= 0:
                    continue
                if inter >= 0.5 * (c.end - c.start) or inter >= 0.6 * (e - s):
                    hit = True
                else:
                    partial = True
                break
            if hit or partial:
                continue
            negs.append(c)
        r.shuffle(negs)
        for c in negs[:neg_per_doc]:
            ids, seg = encode(text, c.start, c.end)
            ids_l.append(ids); seg_l.append(seg); y_l.append(0); t_l.append(0); lang_l.append(lang)
    return (np.stack(ids_l), np.stack(seg_l), np.array(y_l, dtype=np.float32),
            np.array(t_l, dtype=np.int64), np.array(lang_l))


def f1_at(p, y, thr=0.5):
    pred = p >= thr
    tp = float(np.sum(pred & (y == 1))); fp = float(np.sum(pred & (y == 0))); fn = float(np.sum(~pred & (y == 1)))
    return 2 * tp / max(2 * tp + fp + fn, 1e-9)


@torch.no_grad()
def predict(model, ids, seg, device, bs=512):
    model.eval()
    out = []
    for i in range(0, len(ids), bs):
        lo, _ = model(torch.from_numpy(ids[i:i + bs]).to(device), torch.from_numpy(seg[i:i + bs]).to(device))
        out.append(torch.sigmoid(lo).cpu().numpy())
    return np.concatenate(out) if out else np.zeros(0)


def report(model, data, device, tag):
    ids, seg, y, _, lang = data
    p = predict(model, ids, seg, device)
    res = {}
    for name, m in (("ru", lang), ("en", ~lang), ("all", np.ones(len(y), bool))):
        res[name] = f1_at(p[m], y[m]) if m.any() else float("nan")
    print(f"  {tag:<10} F1 ru={res['ru']:.3f}  en={res['en']:.3f}  all={res['all']:.3f}")
    return res


def export_onnx(model, out_dir):
    from onnxruntime.quantization import QuantType, quantize_dynamic

    class Prob(torch.nn.Module):
        """The published ONNX graphs output probabilities, not raw logits — keep the contract."""
        def __init__(self, m):
            super().__init__()
            self.m = m

        def forward(self, ids, seg):
            lo, tl = self.m(ids, seg)
            return torch.sigmoid(lo), torch.softmax(tl, -1)

    wrapped = Prob(model.cpu().eval()).eval()
    ids = torch.zeros(2, 194, dtype=torch.int64); seg = torch.zeros(2, 194, dtype=torch.int64)
    fp32 = os.path.join(out_dir, "model.onnx")
    torch.onnx.export(wrapped, (ids, seg), fp32, input_names=["ids", "seg"], output_names=["p", "t"],
                      dynamic_axes={"ids": {0: "batch"}, "seg": {0: "batch"},
                                    "p": {0: "batch"}, "t": {0: "batch"}},
                      opset_version=17, dynamo=False)
    quantize_dynamic(fp32, os.path.join(out_dir, "model_int8.onnx"), weight_type=QuantType.QInt8)


def finetune(size, docs_train, docs_val, epochs, lr, out_root, device):
    ck = torch.load(os.path.join(ROOT, "models", "onnx", size, "model.pt"), map_location="cpu", weights_only=True)
    model = build(ck["config"]).to(device)
    model.load_state_dict(ck["state"])

    tr = make_samples(docs_train, seed=1)
    va = make_samples(docs_val, seed=2)
    print(f"[{size}] train {len(tr[2])} samples ({int(tr[2].sum())} pos), val {len(va[2])}")
    base = report(model, va, device, "baseline")

    ids_t = torch.from_numpy(tr[0]).to(device); seg_t = torch.from_numpy(tr[1]).to(device)
    y_t = torch.from_numpy(tr[2]).to(device); t_t = torch.from_numpy(tr[3]).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    bce = torch.nn.BCEWithLogitsLoss(); ce = torch.nn.CrossEntropyLoss()

    best, best_state = -1.0, None
    n = len(y_t)
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(n, device=device)
        tot = 0.0
        for i in range(0, n, 256):
            b = perm[i:i + 256]
            lo, tl = model(ids_t[b], seg_t[b])
            loss = bce(lo, y_t[b]) + 0.3 * ce(tl, t_t[b])
            opt.zero_grad(); loss.backward(); opt.step()
            tot += float(loss) * len(b)
        sched.step()
        res = report(model, va, device, f"epoch {ep + 1}")
        score = min(res["ru"], res["en"])
        if score > best:
            best, best_state = score, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    print(f"[{size}] best min(ru,en) F1 = {best:.3f} (baseline min = {min(base['ru'], base['en']):.3f})")

    model.load_state_dict(best_state)
    out_dir = os.path.join(out_root, size)
    os.makedirs(out_dir, exist_ok=True)
    torch.save({"config": ck["config"], "state": best_state}, os.path.join(out_dir, "model.pt"))
    export_onnx(model, out_dir)
    print(f"[{size}] exported -> {out_dir}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", default="all", choices=["tiny", "default", "large", "all"])
    ap.add_argument("--docs", type=int, default=9000)
    ap.add_argument("--epochs", type=int, default=4)
    ap.add_argument("--lr", type=float, default=1e-4)
    ap.add_argument("--out", default=os.path.join(ROOT, "models", "onnx", "ru"))
    a = ap.parse_args()

    docs = generate(a.docs, seed=42)
    n_val = len(docs) // 20
    docs_val, docs_train = docs[:n_val], docs[n_val:]
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    print(f"device={device}, {len(docs_train)} train docs / {len(docs_val)} val docs")

    for size in (["tiny", "default", "large"] if a.size == "all" else [a.size]):
        finetune(size, docs_train, docs_val, a.epochs, a.lr, a.out, device)


if __name__ == "__main__":
    main()
