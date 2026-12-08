"""Context analysis with a local LLM (Bonsai-8B): bind secrets to their meaning.

Two backends: MLX (Apple Silicon, model_path is a directory) and llama.cpp
(any platform, model_path is a .gguf file). The backend is picked by the path.

The CNN says "this string looks like a secret". The LLM reads the surrounding text and
answers the questions the CNN cannot: whose credential is it, what kind, and where does
it belong (host, service, connection string). It also drops placeholders and env lookups
that fooled the byte model.
"""
import json
import re

SYSTEM = """You are a credential extraction engine. You receive a fragment of a file and a list of \
strings a scanner flagged as likely secrets. Extract every real credential mentioned in the fragment.

Rules:
- A credential is a password, API key, token, private key or connection string that is actually usable.
- Ignore placeholders ("password", "changeme", "xxxx", "your-key"), environment variable references \
(os.environ, ${VAR}, $VAR), password policies, and mere mentions of the word "password".
- In a connection string like scheme://user:password@host:port/path, split it: "username" is the user, \
"secret" is ONLY the password between ':' and '@', "destination" is the full connection string. \
Never include the scheme, host or path in "secret".
- "kind" describes the secret itself: a password is "password" even when it sits inside a URL.
- "destination" is what the credential unlocks: a host, IP address, URL, service or network \
(wifi/SSID) name. Use the most specific address mentioned (e.g. "185.22.136.41", "db-primary:5432"). \
null only if none is given.
- "username" is the login the secret belongs to; never a hostname. null if there is none.
- If one secret serves several destinations, output one element per destination.
- A wifi/network name (SSID) is a destination, never a secret and never a username.
- If the text mentions a login without any password (e.g. key-based ssh), still report it with \
"secret": null.
- Copy "secret" EXACTLY as it appears in the text, character for character.
- Answer with a JSON array only, no prose, no markdown fences. Each element:
  {"username": ..., "secret": ..., "kind": "password|api_key|token|private_key|generic", \
"destination": ..., "description": "<=10 words"}

Example. Fragment: "Переезд: база теперь на 10.1.2.3, заходить под admin, пароль Sup3r!x9"
Answer: [{"username": "admin", "secret": "Sup3r!x9", "kind": "password", \
"destination": "10.1.2.3", "description": "database admin password"}]

If there are no real credentials, answer []."""

USER_TMPL = """File fragment:
<fragment>
{fragment}
</fragment>

Scanner-flagged strings: {hints}

Extract the credentials as JSON."""


class ContextAnalyzer:
    def __init__(self, model_path, max_tokens=900, on_stats=None):
        """on_stats(last_tok_s, avg_tok_s) fires after every generation (for progress UIs)."""
        self.model_path = model_path
        self.max_tokens = max_tokens
        self.backend = "llama" if str(model_path).endswith(".gguf") else "mlx"
        self.on_stats = on_stats
        self.tokens = 0
        self.gen_seconds = 0.0
        self._model = self._tok = self._llama = None

    def _ensure(self):
        if self.backend == "llama":
            if self._llama is None:
                from llama_cpp import Llama
                self._llama = Llama(model_path=self.model_path, n_ctx=8192, verbose=False)
        elif self._model is None:
            from mlx_lm import load
            self._model, self._tok = load(self.model_path)

    def _record(self, n_tokens, seconds):
        if n_tokens and seconds > 0:
            self.tokens += n_tokens
            self.gen_seconds += seconds
            if self.on_stats:
                self.on_stats(n_tokens / seconds, self.tokens / self.gen_seconds)

    def _generate(self, msgs):
        import time
        if self.backend == "llama":
            # llama-cpp-python has no chat_template_kwargs, so build the qwen3 ChatML
            # prompt by hand and pre-close the think block (== enable_thinking: false)
            prompt = "".join(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>\n" for m in msgs)
            prompt += "<|im_start|>assistant\n<think>\n\n</think>\n\n"
            t0 = time.perf_counter()
            r = self._llama.create_completion(prompt, max_tokens=self.max_tokens,
                                              temperature=0.0, stop=["<|im_end|>"])
            self._record(r.get("usage", {}).get("completion_tokens", 0), time.perf_counter() - t0)
            return r["choices"][0]["text"]
        from mlx_lm import generate
        prompt = self._tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True,
                                               enable_thinking=False)
        t0 = time.perf_counter()
        out = generate(self._model, self._tok, prompt=prompt, max_tokens=self.max_tokens, verbose=False)
        try:
            n = len(self._tok.encode(out))
        except Exception:
            n = 0
        self._record(n, time.perf_counter() - t0)
        return out

    def analyze(self, fragment, hints=()):
        """Return a list of credential dicts found in fragment. Never raises on bad LLM output."""
        self._ensure()
        hints = [h if len(h) <= 60 else h[:57] + "..." for h in hints[:40]]
        msgs = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": USER_TMPL.format(fragment=fragment, hints=json.dumps(hints))}]
        return _parse_entries(self._generate(msgs))


_THINK = re.compile(r"<think>.*?</think>", re.S)
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def _parse_entries(raw):
    text = _THINK.sub("", raw)
    m = _FENCE.search(text)
    if m:
        text = m.group(1)
    start = text.find("[")
    if start < 0:
        return []
    # tolerate trailing prose: try successively shorter prefixes ending at ']'
    end = len(text)
    while True:
        end = text.rfind("]", start, end)
        if end < 0:
            return []
        try:
            data = json.loads(text[start:end + 1])
            break
        except json.JSONDecodeError:
            continue
    if not isinstance(data, list):
        return []
    out = []
    for e in data:
        if not isinstance(e, dict):
            continue
        secret = e.get("secret")
        if secret is not None and not isinstance(secret, str):
            continue
        if not secret and not e.get("username"):
            continue
        out.append({
            "username": _clean(e.get("username")),
            "secret": secret,
            "kind": e.get("kind") if e.get("kind") in
                    ("password", "api_key", "token", "private_key", "generic") else "generic",
            "destination": _clean(e.get("destination")),
            "description": _clean(e.get("description")),
        })
    return out


def _clean(v):
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v if v and v.lower() not in ("null", "none", "unknown", "n/a", "-") else None


def fix_username(username, fragment):
    """The model sometimes retypes the login with a typo; snap it to the closest token of the text."""
    if not username or username in fragment:
        return username
    import difflib
    tokens = set(re.findall(r"[^\s\"'`,;:<>(){}\[\]]+", fragment))
    close = difflib.get_close_matches(username, tokens, n=1, cutoff=0.8)
    return close[0] if close else username
