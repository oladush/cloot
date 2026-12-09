# External benchmarks and corpora (for validation)

Our own `testdata/corpus` is synthetic; for validation on external data:

- **[Samsung/CredData](https://github.com/Samsung/CredData)** — files from
  open-source projects with manual true/false credential labeling. The de-facto
  standard: [CredSweeper](https://github.com/Samsung/CredSweeper) and
  [gitleaks](https://github.com/zricethezav/creddata_helpers/blob/main/benchmark.py)
  benchmark against it. Comparing with cloot requires an adapter: their labels are
  "line contains a credential", ours are `username/password/destination` triples,
  so the fair comparison is secret recall. See `benchmarks/` for a ready-made scorer.
- **[CredDetX](https://github.com/cobuild-tech/CredDetX)** — a span-level benchmark
  (dataset on HuggingFace, scorer and baselines included). The closest format to
  our task.
- **[OWASP/wrongsecrets](https://github.com/OWASP/wrongsecrets)** — an intentionally
  vulnerable repository with secrets hidden across the codebase (git history,
  binaries, CI) — for end-to-end `cloot scan` runs over a tree.
- Scanner fixtures: [gitleaks testdata](https://github.com/gitleaks/gitleaks),
  trufflehog — many small files with fake tokens of known formats
  (AWS/GitHub/Slack), covering secret types missing from our corpus.
- [canarytokens.org](https://canarytokens.org) — generates unique fake tokens to
  plant in your own test files.

Real breach dumps (Collection #1, RockYou, etc.) are not used: they contain real
people's credentials and have no labels.
