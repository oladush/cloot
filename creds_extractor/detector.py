"""CNN secret scoring on top of ONNX models (byte-level, no tokenizer)."""
import numpy as np

from .candidates import extract
from .encode import TYPES, encode


class SecretDetector:
    def __init__(self, path, threshold=0.5, prefilter=None, prefilter_threshold=0.005):
        """path: an .onnx file, or several comma-separated files averaged as an ensemble.

        prefilter: optional small fast model (the tiny variant). Candidates it scores below
        prefilter_threshold get score 0 without running the main model; on code this skips
        ~98% of candidates at no measured F1 cost.
        """
        self.threshold = threshold
        self.pre = SecretDetector(prefilter) if prefilter else None
        self.pre_thr = prefilter_threshold
        self.members = [SecretDetector(p, threshold) for p in path.split(",")] if "," in path else None
        if self.members:
            return
        import onnxruntime as ort
        so = ort.SessionOptions(); so.intra_op_num_threads = 1
        self.sess = ort.InferenceSession(path, so, providers=["CPUExecutionProvider"])

    def _run(self, ids, seg):
        if self.pre is not None and len(ids):
            p0, t0 = self.pre._run(ids, seg)
            keep = np.flatnonzero(p0 >= self.pre_thr)
            p, t = np.zeros_like(p0), t0.copy()
            if len(keep):
                p[keep], t[keep] = self._run_main(ids[keep], seg[keep])
            return p, t
        return self._run_main(ids, seg)

    def _run_main(self, ids, seg):
        if self.members:
            outs = [m._run(ids, seg) for m in self.members]
            return np.mean([o[0] for o in outs], 0), np.mean([o[1] for o in outs], 0)
        if len(ids) == 0:
            return np.zeros(0), np.zeros((0, len(TYPES)))
        p, t = self.sess.run(None, {"ids": ids.astype(np.int64), "seg": seg.astype(np.int64)})
        return p, t

    def score_spans(self, text, spans, bs=1024):
        out_p, out_t = [], []
        for i in range(0, len(spans), bs):
            enc = [encode(text, s, e) for s, e in spans[i:i + bs]]
            ids = np.stack([a for a, _ in enc]); seg = np.stack([b for _, b in enc])
            p, t = self._run(ids, seg); out_p.append(p); out_t.append(t)
        if not out_p:
            return np.zeros(0), np.zeros((0, len(TYPES)))
        return np.concatenate(out_p), np.concatenate(out_t)

    def classify(self, strings, context=None):
        """Score bare strings (optionally with a shared context string, e.g. the key name)."""
        res = []
        for s in strings:
            text = (context + " " if context else "") + s
            p, t = self.score_spans(text, [(len(text) - len(s), len(text))])
            res.append({"value": s, "score": float(p[0]), "type": TYPES[int(t[0].argmax())]})
        return res

    def scan(self, text, threshold=None):
        """Find secrets in free text. Overlapping hits are merged, keeping the highest score."""
        thr = self.threshold if threshold is None else threshold
        cands = extract(text)
        p, t = self.score_spans(text, [(c.start, c.end) for c in cands])
        hits = [dict(start=c.start, end=c.end, value=c.value, score=float(pi), type=TYPES[int(ti.argmax())])
                for c, pi, ti in zip(cands, p, t) if pi >= thr]
        hits.sort(key=lambda h: -h["score"])
        kept = []
        for h in hits:
            if all(h["end"] <= k["start"] or h["start"] >= k["end"] for k in kept):
                kept.append(h)
        return sorted(kept, key=lambda h: h["start"])
