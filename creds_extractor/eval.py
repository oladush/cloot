"""Evaluate the pipeline against a corpus with ground_truth.json (username/password/destination).

Matching is keyed on the password (exact). Username and destination are then compared loosely:
null must stay null, strings match when equal or one contains the other (a host vs the full
connection URL are the same destination). Findings whose kind is not "password" and that have no
ground-truth counterpart are reported as "extra", not as false positives — the ground truth only
covers credential triples, not every token in the corpus.
"""
import json
import os


def _norm(s):
    return s.strip().lower() if isinstance(s, str) else None


def _match_field(expected, got):
    e, g = _norm(expected), _norm(got)
    if e is None or g is None:
        return e == g
    return e == g or e in g or g in e


def evaluate(scanner, corpus_dir, json_out=False, show=False):
    gt_path = os.path.join(corpus_dir, "ground_truth.json")
    with open(gt_path, encoding="utf-8") as f:
        gt = json.load(f)["files"]

    per_file, tot = [], dict(tp=0, fn=0, extra=0, user_ok=0, dest_ok=0, matched=0)
    for entry in gt:
        fname = os.path.join(corpus_dir, entry["file"])
        found = scanner.scan_text(open(fname, encoding="utf-8").read(), fname)
        remaining = list(found)
        rows = []
        for exp in entry["expected"]:
            if exp["password"] is None:  # login without a password: match on username
                cands = [f for f in remaining if _match_field(exp["username"], f.username)
                         and _match_field(exp["destination"], f.destination)]
                hit = cands[0] if cands else None
            else:
                cands = [f for f in remaining if f.secret == exp["password"]]
                # several findings may share the password (e.g. one VPN password, two remotes):
                # prefer the one whose destination matches
                hit = next((f for f in cands if _match_field(exp["destination"], f.destination)),
                           cands[0] if cands else None)
            if hit is None:
                rows.append(("MISS", exp, None))
                tot["fn"] += 1
                continue
            remaining.remove(hit)
            tot["tp"] += 1
            tot["matched"] += 1
            u_ok = _match_field(exp["username"], hit.username)
            d_ok = _match_field(exp["destination"], hit.destination)
            tot["user_ok"] += u_ok
            tot["dest_ok"] += d_ok
            rows.append(("OK" if u_ok and d_ok else "PARTIAL", exp, hit, u_ok, d_ok))
        extras = [f for f in remaining if f.kind == "password"]
        tot["extra"] += len(extras)
        per_file.append((entry["file"], rows, extras))

    m = tot["matched"] or 1
    if json_out:
        from .pipeline import mask
        files = []
        for fname, rows, extras in per_file:
            entries = []
            for r in rows:
                exp = dict(r[1])
                if not show and exp.get("password"):
                    exp["password"], pwd = mask(exp["password"]), exp["password"]
                    if isinstance(exp.get("evidence"), str):
                        exp["evidence"] = exp["evidence"].replace(pwd, mask(pwd))
                if r[0] == "MISS":
                    entries.append({"result": "MISS", "expected": exp})
                else:
                    _, _, hit, u_ok, d_ok = r
                    entries.append({"result": r[0], "expected": exp,
                                    "found": hit.to_dict(mask_secret=not show),
                                    "username_ok": u_ok, "destination_ok": d_ok})
            entries.extend({"result": "EXTRA", "found": f.to_dict(mask_secret=not show)}
                           for f in extras)
            files.append({"file": fname, "results": entries})
        print(json.dumps({"files": files,
                          "summary": {"found": tot["tp"], "missed": tot["fn"], "extra": tot["extra"],
                                      "username_correct": tot["user_ok"],
                                      "destination_correct": tot["dest_ok"], "matched": m}},
                         ensure_ascii=False, indent=2))
    else:
        print(f"{'file':<26} {'result':<8} details")
        for fname, rows, extras in per_file:
            for r in rows:
                if r[0] == "MISS":
                    want = r[1]["password"] if r[1]["password"] is not None else f"login {r[1]['username']!r}"
                    print(f"{fname:<26} {'MISS':<8} expected {want!r}")
                else:
                    _, exp, hit, u_ok, d_ok = r
                    marks = []
                    if not u_ok:
                        marks.append(f"user: got {hit.username!r} want {exp['username']!r}")
                    if not d_ok:
                        marks.append(f"dest: got {hit.destination!r} want {exp['destination']!r}")
                    print(f"{fname:<26} {r[0]:<8} {'; '.join(marks) or exp['password']!r}")
            for f in extras:
                print(f"{fname:<26} {'EXTRA':<8} {f.secret!r} (kind=password, not in ground truth)")

        print(f"\npasswords: {tot['tp']} found / {tot['fn']} missed / {tot['extra']} extra password-kind findings")
        print(f"username correct:    {tot['user_ok']}/{m}")
        print(f"destination correct: {tot['dest_ok']}/{m}")
    return 0 if tot["fn"] == 0 and tot["extra"] == 0 else 1
