# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for security vulnerabilities.

Report them privately via [GitHub's private vulnerability reporting](https://github.com/oladush/cloot/security/advisories/new)
(the "Security" tab of the repository). Include a description, reproduction steps,
and the affected version (`cloot --version` or the commit hash). You will get a
response within a few days; confirmed issues are fixed in the next release and
credited in the changelog unless you prefer to stay anonymous.

## Scope notes

- cloot processes files **entirely locally**: the CNN runs via ONNX Runtime and the
  LLM via MLX/llama.cpp on your machine. Scanned content and findings are never
  sent anywhere — a network connection is only used to download the models.
- Findings printed to the terminal or `--json` output contain live credentials by
  design; use `--mask` when sharing output, and treat reports as sensitive data.
- The scanner reads untrusted input (arbitrary files). Bugs that let a crafted file
  crash the tool are regular issues; bugs leading to code execution or data
  exfiltration from the scanning machine are vulnerabilities — report them privately.

## Supported versions

Only the latest release is supported. The tool is pre-1.0; fixes land on `main`
and in the next tagged release.
