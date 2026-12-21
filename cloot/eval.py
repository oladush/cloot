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
    return e == g or bool(e and g and (e in g or g in e))


def evaluate(scanner, corpus_dir, json_out=False, show=False):
    gt_path = os.path.join(corpus_dir, "ground_truth.json")
    with open(gt_path, encoding="utf-8") as f:
        gt = json.load(f)["files"]

    per_file, tot = [], dict(tp=0, fn=0, extra=0, user_ok=0, dest_ok=0, matched=0)
    by_file = {}
    for f in scanner.scan_paths([corpus_dir]):
        by_file.setdefault(os.path.normpath(f.file), []).append(f)
    for entry in gt:
        fname = os.path.normpath(os.path.join(corpus_dir, entry["file"]))
        found = by_file.get(fname, [])
        remaining = list(found)
        rows = []
        for exp in entry.get("expected", []):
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

    m = tot["matched"]
    from .pipeline import mask

    def display(value):
        return value if show or value is None else mask(value)

    def field(value, pwd):
        if not show and pwd and isinstance(value, str):
            return value.replace(pwd, mask(pwd))
        return value

    def found_dict(hit):
        result = hit.to_dict(mask_secret=not show)
        for key in ("username", "destination", "description", "entry_path"):
            result[key] = field(result[key], hit.secret)
        return result

    if json_out:
        files = []
        for fname, rows, extras in per_file:
            entries = []
            for r in rows:
                exp = dict(r[1])
                if not show and exp.get("password"):
                    exp["password"], pwd = mask(exp["password"]), exp["password"]
                    for key in ("evidence", "username", "destination"):
                        if key in exp:
                            exp[key] = field(exp[key], pwd)
                if r[0] == "MISS":
                    entries.append({"result": "MISS", "expected": exp})
                else:
                    _, _, hit, u_ok, d_ok = r
                    entries.append({"result": r[0], "expected": exp,
                                    "found": found_dict(hit),
                                    "username_ok": u_ok, "destination_ok": d_ok})
            entries.extend({"result": "EXTRA", "found": found_dict(f)}
                           for f in extras)
            files.append({"file": fname, "results": entries})
        print(json.dumps({"files": files,
                          "summary": {"found": tot["tp"], "missed": tot["fn"], "extra": tot["extra"],
                                      "username_correct": tot["user_ok"],
                                      "destination_correct": tot["dest_ok"], "matched": m}},
                         ensure_ascii=False, indent=2))
    else:
        from rich import box
        from rich.table import Table
        from rich.text import Text

        from . import ui
        STATUS_STYLE = {"OK": "bold green", "PARTIAL": "yellow", "MISS": "bold red", "EXTRA": "dim"}
        t = Table(box=box.SIMPLE_HEAD, header_style="bold dim", pad_edge=False)
        t.add_column("file", style="cyan", overflow="fold")
        t.add_column("result", no_wrap=True)
        t.add_column("details", overflow="fold")
        for fname, rows, extras in per_file:
            for r in rows:
                if r[0] == "MISS":
                    want = display(r[1]["password"]) if r[1]["password"] is not None else f"login {r[1]['username']!r}"
                    details = f"expected {want!r}"
                else:
                    _, exp, hit, u_ok, d_ok = r
                    marks = []
                    for key, label, correct in (("username", "user", u_ok),
                                                ("destination", "dest", d_ok)):
                        if not correct:
                            got = field(getattr(hit, key), hit.secret)
                            want = field(exp[key], exp["password"])
                            marks.append(f"{label}: got {got!r} want {want!r}")
                    details = "; ".join(marks) or repr(display(exp["password"]))
                t.add_row(Text(fname), f"[{STATUS_STYLE[r[0]]}]{r[0]}[/]", Text(details))
            for f in extras:
                t.add_row(Text(fname), "[dim]EXTRA[/]", Text(f"{display(f.secret)!r} (kind=password, not in ground truth)"))
        ui.console.print(t)

        ui.console.print(
            f"\npasswords: [bold green]{tot['tp']} found[/] / "
            f"[{'bold green' if tot['fn'] == 0 else 'bold red'}]{tot['fn']} missed[/] / "
            f"[{'bold green' if tot['extra'] == 0 else 'yellow'}]{tot['extra']} extra[/]"
            f" · username [bold]{tot['user_ok']}/{m}[/]"
            f" · destination [bold]{tot['dest_ok']}/{m}[/]")
    return 0 if tot["fn"] == 0 and tot["extra"] == 0 else 1
