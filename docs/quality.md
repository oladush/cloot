# Quality and limitations

## Reading evaluation results

Use `cloot eval testdata/corpus --summary-only` for JSON counts without file
names, expected values, or findings. The current manifest has 24 files and
52 records, including two login-only records. Every file has at least one
expected record. This corpus cannot estimate the false alarm rate on clean files.

`found` includes both `complete` and `partial`. Complete records pass both
context checks under the evaluator's loose matching rules. For login-only
records the evaluator checks both fields to establish the match. The exit
status still depends on misses and extra passwords. Partial matches alone
do not cause failure.

## Historical measurements (52 records)

The tables predate the complete count. Separate username and destination
counts cannot establish how often both fields were correct on the same row.


| metric | Bonsai-1.7B | + LoRA adapter | + LoRA & parser improvements |
|---|---|---|---|
| records matched | 41/52 | 49/52 | **51/52** |
| complete (both fields) | — | 43/52 | **50/52** |
| username correct | 36/41 | 48/49 | **51/51** |
| destination correct | 29/41 | 44/49 | **50/51** |
| extra findings | 1 | 2 | 1 |

The last column keeps the same LoRA adapter and adds deterministic parsers for
ADO.NET/JDBC strings and CLI tools (`mysql`, `docker login`, `curl`, `sshpass`,
`redis-cli`, `mount`) plus stricter destination/placeholder post-processing.
The remaining miss is a cross-sentence password reuse ("same as VPN" for an
email account), and the remaining partial match picks an XML `<id>` slug over
the host in `<description>`.

Historical corpus run (23 files) with the LLM — ~25 s on Apple Silicon; `--no-llm` —
fractions of a second.

## Choosing the LLM — speed vs quality

Test corpus, 52 ground-truth pairs:

| model | backend | time | score |
|---|---|---|---|
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) + LoRA | MLX (macOS default, adapter picked up automatically) | 25 s | **49/52** |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) + LoRA | gguf (same adapter converted to GGUF, see [fine-tuning](training.md)) | 100 s | **49/52** |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) | MLX | 25 s | 41/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) | MLX | 74 s | 47/52 |
| [Bonsai-1.7B](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) | gguf (Linux/CPU default) | 59 s | 42/52 |
| [Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-gguf) | gguf | 203 s | 47/52 |

A locally trained 1.7B + LoRA (`train/finetune_llm.py`, see
[CNN & LLM fine-tuning](training.md)) beats the stock 8B at a third of its
latency, and the adapter transfers to llama.cpp (GGUF) at full quality — the
Linux/CPU default gets the same 49/52. Switch models via `--llm-model` or
`cloot.toml`. Vanilla Qwen3-1.7B without thinking is not suitable for this
task (22/52).

## Limitations

- LLM stage: Bonsai-1.7B via MLX on Apple Silicon, Bonsai-1.7B via llama.cpp on
  Linux/CPU (defaults can be overridden with `--llm-model` or `cloot.toml`).
  Without an LLM, use `--no-llm` (CNN only, no context binding).
- Text files larger than 2 MB are skipped; non-KeePass binary files are skipped.
  KeePass files are inspected separately (default max 64 MB) and can be larger or
  arbitrarily renamed. Legacy `.kdb` is detect-only; attachments and Windows user
  account (DPAPI) database protection are not handled in this stage. Automatically
  linked keyfiles use `.key`/`.keyx` extensions; use `--db-keyfile` for another name.
- The LLM reads only windows around CNN hits (CNN as the prefilter): ±600
  characters around every hit scoring ≥ 0.05, plus windows around weaker
  candidates (down to 1e-5) when a password keyword ("пароль", "password",
  "учётка", …) appears nearby — the CNN sees only ~64 bytes of left context and
  goes blind when the keyword is a line away. `--sweep` disables gating
  entirely (recall-first, slow).
- The same password under two different logins with a matching prefix may merge
  into one finding (deduplication heuristic).

## Field test on an infrastructure dump (`benchmarks/Stand`)

Tested against 54 collected files and 11 Snaffler JSONL reports (15,736 match rows,
223 unique matched substrings). Most Snaffler rows are broad keyword hits
(`KeepPassOrKeyInCode`, localized UI strings matching the AWS prefix, or
`Integrated Security=True` without a password). Of the 17 unique substrings with
high-entropy/digit values, cloot covers all real secrets (the remaining ones are
Snaffler's own rule-definition examples such as `s3://bucket-name/key`).

Running the real artifacts exposed four gaps that are now fixed:

- PEM private keys (`id_rsa`, `mitmproxy-ca*.pem`) were detected by the CNN but
  lost with the LLM enabled (the 1.7B model echoed few-shot examples instead of
  copying multiline base64). They are now extracted verbatim (`source=pem`).
- Windows CMD credentials (`net user /domain NAME PASS /add` in `test.bat`, and
  `net use \\HOST\share /user:USER PASS`) were invisible to the CNN; now parsed
  deterministically (`source=cli`).
- Slack incoming webhooks (`https://hooks.slack.com/services/T.../B.../...`)
  carry their secret in the URL path and are now extracted as `kind=token`.
- Empty or sub-12-byte files (e.g. `work.data`) were misclassified as truncated
  KeePass databases because the header read failed before the magic check.

KeePass `test_base.kdbx` is inventoried correctly and stays locked because no
master password exists anywhere in the dump. Large noisy files (>1 MB IIS log or
Snaffler report) open ~160–230 LLM gate windows each; use `--no-llm` for fast
triage of such logs or lower `MAX_BYTES` / file filters for LLM scans.

## Clean-file regression check

Run `python -m benchmarks.clean_files` from the checkout with the local MLX
weights on Apple Silicon. Each mode runs in a fresh process with database
unlocking disabled. The benchmark writes 12 fixed synthetic files to a
temporary directory and reports counts only. A file with multiple alerts
counts once in the flagged column. First scan time includes lazy loading
and excludes scanner construction. Warm time is the median of three more
scans of all 12 files. Peak RSS covers the process and does not measure
total GPU memory.

The reference in `benchmarks/clean_reference.jsonl` used five warm passes
(`--extended --repeats 5`). Times below cover the entire corpus.

| Mode | Flagged files | First scan | Warm median | Warm range | Peak RSS | MLX peak |
|---|---:|---:|---:|---:|---:|---:|
| cnn | 4/1066 | 0.543 s | 0.522 s | 0.515–0.536 s | 72 MiB | — |
| base | 26/1066 | 10.468 s | 7.655 s | 7.611–7.918 s | 642 MiB | 1203 MiB |
| lora | 20/1066 | 10.773 s | 8.296 s | 8.010–8.447 s | 655 MiB | 1735 MiB |

Flagged counts were stable across all six passes. RSS and MLX memory
can overlap. The JSON field `cpu_s` is process CPU time per scan.

### Regression check

Activate the project environment and run `make check-clean`. This writes
`benchmarks/results/clean-current.jsonl` and checks each mode against the
reference. An increase in the maximum number of alerts or flagged files
across any pass fails the check. The checker requires the same corpus
fingerprint, all three modes and at least three warm measurements each.

To also check median warm time on comparable hardware, run
`python -m benchmarks.check_clean benchmarks/results/clean-current.jsonl --max-slowdown-percent 15`.
The example allows 15% timing variation. Timing is informational by default.
Exit codes are 0 for success, 1 for a regression and 2 for invalid input.

## Labeled report controls

Run `python -m benchmarks.report_cases` without models. Each of six invented
markers appears in five fields. Each pair includes a private copy that must
be masked and a public control that must survive unchanged. Plain text, Rich
and JSON each receive 60 cases. The unit test also checks unmasked output,
surrounding text and input immutability. A nonzero exit indicates a failed
control. These labels describe output visibility for already constructed
findings. They do not measure detector precision or recall.

The paired labels follow the general idea of explicit review labels in
[CredData](https://github.com/Samsung/CredData). The masking checks reflect
[OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
No external examples are included.
