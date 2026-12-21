"""Context analysis with a local LLM (Bonsai-8B): bind secrets to their meaning.

Two backends: MLX (Apple Silicon, model_path is a directory) and llama.cpp
(any platform, model_path is a .gguf file). The backend is picked by the path.

The CNN says "this string looks like a secret". The LLM reads the surrounding text and
answers the questions the CNN cannot: whose credential is it, what kind, and where does
it belong (host, service, connection string). It also drops placeholders and env lookups
that fooled the byte model.

Speed: the system prompt and the user-template preamble are identical for every call, so
their KV state is prefilled once and reused (MLX: a cached prefix copied per call;
llama.cpp: automatic longest-common-prefix KV reuse between calls). llama.cpp additionally
constrains output with a JSON grammar, so the answer is always parseable.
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
- "username" is the login the secret belongs to; never a hostname. null if there is none. \
A tag in square brackets at the start of a log line ([deploy], [INFO]) is a log label, not a username.
- An email address is a username, never a destination.
- A host from USER/HOST/ SERVER= style keys and URLs is a destination, never a username; a port \
number alone is not a destination.
- If one secret serves several destinations, output one element per destination.
- A wifi/network name (SSID) is a destination, never a secret and never a username.
- If the text mentions a login without any password (e.g. key-based ssh), still report it with \
"secret": null.
- Copy "secret" EXACTLY as it appears in the text, character for character. Every value in your \
answer (secret, username, destination) must come from THIS fragment, never from the examples below.
- Answer with a JSON array only, no prose, no markdown fences. Each element:
  {"username": ..., "secret": ..., "kind": "password|api_key|token|private_key|generic", \
"destination": ..., "description": "<=10 words"}

Examples.

Fragment: "Переезд: база теперь на 10.1.2.3, заходить под admin, пароль Sup3r!x9"
Answer: [{"username": "admin", "secret": "Sup3r!x9", "kind": "password", \
"destination": "10.1.2.3", "description": "database admin password"}]

Fragment: "MAIL_HOST=smtp.relay.local\nMAIL_USERNAME=noreply@shop.io\nMAIL_PASSWORD=M@il_2026!"
Answer: [{"username": "noreply@shop.io", "secret": "M@il_2026!", "kind": "password", \
"destination": "smtp.relay.local", "description": "SMTP account password"}]

Fragment: "DATABASE_URL=postgres://svc_sync:Tp#41xZ@db-01.corp.local:5432/warehouse"
Answer: [{"username": "svc_sync", "secret": "Tp#41xZ", "kind": "password", \
"destination": "postgres://svc_sync:Tp#41xZ@db-01.corp.local:5432/warehouse", \
"description": "postgres connection string"}]

Fragment: "захожу по ключу: ssh deploy@203.0.113.7, пароль не нужен"
Answer: [{"username": "deploy", "secret": null, "kind": "generic", \
"destination": "203.0.113.7", "description": "ssh login, key-based auth"}]

Fragment: "password = os.environ['DB_PASS']  # changeme, сменить при деплое"
Answer: []

Fragment: "[тикет #22] Клиент: пароль тут такой — Exch@nge_1c_2026. Подключаемся к \
mx-relay.corp.lan, резервный вход через 172.16.0.14 под тем же пользователем mail_exch и тем же паролем."
Answer: [{"username": "mail_exch", "secret": "Exch@nge_1c_2026", "kind": "password", \
"destination": "mx-relay.corp.lan", "description": "exchange integration password"}, \
{"username": "mail_exch", "secret": "Exch@nge_1c_2026", "kind": "password", \
"destination": "172.16.0.14", "description": "same password, backup entry point"}]

Fragment: "1. Панель управления на https://10.77.0.5/ui. Заходить под root, пароль: Sw1tch#Core_7.\n\
2. Коммутатор ядра, пользователь core_admin. Пароль тот же, что у панели."
Answer: [{"username": "root", "secret": "Sw1tch#Core_7", "kind": "password", \
"destination": "10.77.0.5", "description": "management panel root password"}, \
{"username": "core_admin", "secret": "Sw1tch#Core_7", "kind": "password", \
"destination": null, "description": "switch password, same as panel"}]

If there are no real credentials, answer []."""

USER_TMPL = """File fragment:
<fragment>
{fragment}
</fragment>

Scanner-flagged strings: {hints}

Extract the credentials as JSON."""

DB_SYSTEM = """You select master-password or passphrase candidates for one specific password database. \
Input contains the database name and evidence snippets copied from other files.

Rules:
- Copy each selected password character for character from the evidence text. Never invent, complete or shorten a password.
- Select only strings the text links to THIS database: near its file name, path, a KeePass/master-password mention, \
or in a note explaining this database's password. A password explicitly said to belong to another service is not a candidate, \
unless the text explicitly says that password is reused for this database.
- Ignore placeholders, environment variable names and mere words like "password" or "пароль".
- Answer with a JSON array of strings only, no prose, no markdown fences. At most 10 strings. If no candidate is linked, return []."""

DB_USER_TMPL = """<evidence>
{fragment}
</evidence>

Return the master-password candidates for this database as a JSON array of strings."""

_DB_SHOTS = [
    ("Database: vault.kdbx\nFile: ops/README.txt\nМастер-пароль от vault.kdbx: M@ster_77! Пароль от вики WikiPass_999, к базе отношения не имеет.",
     '["M@ster_77!"]'),
    ("Database: /loot/backup.kdbx\nFile: chat.txt\nИван: пароль от вики WikiPass_999.\nМария: для backup.kdbx используй другой мастер\nМария: Pr0d_Backup#2026",
     '["Pr0d_Backup#2026"]'),
    ("Database: closed.kdbx\nFile: notes.txt\nПароль от вики WikiPass_999. Мастер-пароль от closed.kdbx нигде не записан.",
     '[]'),
]


def _messages(fragment, hints):
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": USER_TMPL.format(fragment=fragment, hints=json.dumps(hints))}]

_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "username": {"type": ["string", "null"]},
            "secret": {"type": ["string", "null"]},
            "kind": {"type": "string",
                     "enum": ["password", "api_key", "token", "private_key", "generic"]},
            "destination": {"type": ["string", "null"]},
            "description": {"type": "string"},
        },
        "required": ["username", "secret", "kind", "destination", "description"],
    },
}

_DB_SCHEMA = {"type": "array", "items": {"type": "string"}}


def _messages_for(profile, fragment, hints=()):
    if profile == "db":
        msgs = [{"role": "system", "content": DB_SYSTEM}]
        for shot_u, shot_a in _DB_SHOTS:
            msgs.append({"role": "user", "content": DB_USER_TMPL.format(fragment=shot_u)})
            msgs.append({"role": "assistant", "content": shot_a})
        msgs.append({"role": "user", "content": DB_USER_TMPL.format(fragment=fragment)})
        return msgs
    return _messages(fragment, hints)


class ContextAnalyzer:
    def __init__(self, model_path, max_tokens=900, on_stats=None):
        """on_stats(last_tok_s, avg_tok_s) fires after every generation (for progress UIs).

        model_path: a .gguf file (llama.cpp), an MLX model directory, or either one with
        a LoRA adapter appended: "<mlx dir>::<adapter dir>" (train/finetune_llm.py) or
        "<model.gguf>::<adapter.gguf>" (convert_lora_to_gguf.py).
        """
        self.model_path = model_path
        self.max_tokens = max_tokens
        self.backend = "llama" if str(model_path).partition("::")[0].endswith(".gguf") else "mlx"
        self.on_stats = on_stats
        self.tokens = 0
        self.gen_seconds = 0.0
        self._model = self._tok = self._llama = None
        self._prefixes = {}

    def _ensure(self):
        if self.backend == "llama":
            if self._llama is None:
                from llama_cpp import Llama
                path, _, adapter = str(self.model_path).partition("::")
                self._llama = Llama(model_path=path, lora_path=adapter or None,
                                    n_ctx=8192, verbose=False)
        elif self._model is None:
            from mlx_lm import load
            path, _, adapter = str(self.model_path).partition("::")
            self._model, self._tok = load(path, adapter_path=adapter or None)
            self._build_prefix("credentials")

    def _build_prefix(self, profile="credentials"):
        """Cache the static system prompt per task profile so each call only prefills its fragment."""
        import mlx.core as mx
        from mlx_lm.models.cache import make_prompt_cache
        if profile in self._prefixes:
            return
        marker = "\x00"
        rendered = self._tok.apply_chat_template(
            _messages_for(profile, marker, []),
            tokenize=False, add_generation_prompt=True, enable_thinking=False)
        pre, _ = rendered.split(marker, 1)
        prefix_tokens = self._encode(pre)
        prefix_cache = make_prompt_cache(self._model)
        self._model(mx.array([prefix_tokens]), cache=prefix_cache)
        mx.eval([s for c in prefix_cache for s in c.state])
        self._prefixes[profile] = (prefix_tokens, prefix_cache)

    def _encode(self, s):
        add_special = self._tok.bos_token is None or not s.startswith(self._tok.bos_token)
        return self._tok.encode(s, add_special_tokens=add_special)

    def _record(self, n_tokens, seconds):
        if n_tokens and seconds > 0:
            self.tokens += n_tokens
            self.gen_seconds += seconds
            if self.on_stats:
                self.on_stats(n_tokens / seconds, self.tokens / self.gen_seconds)

    def _generate(self, msgs, max_tokens, profile="credentials"):
        import time
        if self.backend == "llama":
            # llama-cpp-python has no chat_template_kwargs, so build the qwen3 ChatML
            # prompt by hand and pre-close the think block (== enable_thinking: false)
            prompt = "".join(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>\n" for m in msgs)
            prompt += "<|im_start|>assistant\n<think>\n\n</think>\n\n"
            t0 = time.perf_counter()
            r = self._llama.create_completion(
                prompt, max_tokens=max_tokens, temperature=0.0, stop=["<|im_end|>"],
                grammar=_grammar(_DB_SCHEMA if profile == "db" else _SCHEMA))
            self._record(r.get("usage", {}).get("completion_tokens", 0), time.perf_counter() - t0)
            return r["choices"][0]["text"]
        import copy
        import mlx.core as mx
        from mlx_lm import stream_generate
        from mlx_lm.models.cache import trim_prompt_cache
        self._build_prefix(profile)
        prefix_tokens, prefix_cache = self._prefixes[profile]
        prompt = self._tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True,
                                               enable_thinking=False)
        tokens = self._encode(prompt)
        # reuse the prefilled prefix; if tokenization at the seam differs, keep only
        # the common part of the cached prefix and re-encode the rest
        common = 0
        for a, b in zip(tokens, prefix_tokens):
            if a != b:
                break
            common += 1
        cache = copy.deepcopy(prefix_cache)
        if common < len(prefix_tokens):
            trim_prompt_cache(cache, len(prefix_tokens) - common)
        t0 = time.perf_counter()
        text, n = [], 0
        for resp in stream_generate(self._model, self._tok, prompt=mx.array(tokens[common:]),
                                    max_tokens=max_tokens, prompt_cache=cache):
            text.append(resp.text)
            n = resp.generation_tokens
        self._record(n, time.perf_counter() - t0)
        return "".join(text)

    def analyze(self, fragment, hints=()):
        """Return a list of credential dicts found in fragment. Never raises on bad LLM output."""
        self._ensure()
        hints = [h if len(h) <= 60 else h[:57] + "..." for h in hints[:40]]
        # short answers for short hint lists: a JSON entry is ~60 tokens
        max_tokens = min(self.max_tokens, 160 + 100 * min(len(hints) + 1, 8))
        msgs = _messages_for("credentials", fragment, hints)
        # grammar guarantees the prefix on llama.cpp; elsewhere anchor the answer to the
        # JSON array by prefilling '[' — small models otherwise echo few-shot values
        prefix = "" if self.backend == "llama" else "["
        return _parse_entries(prefix + self._generate(msgs, max_tokens))

    def analyze_db_context(self, fragment):
        """Return verbatim candidate master-password strings selected from context."""
        self._ensure()
        msgs = _messages_for("db", fragment)
        raw = self._generate(msgs, min(700, max(200, self.max_tokens)), profile="db")
        passwords = []
        for pw in _decode_json_array(raw):
            if isinstance(pw, str) and 0 < len(pw) <= 512 and pw not in passwords and len(passwords) < 25:
                passwords.append(pw)
        return passwords


_grammar_cache = {}


def _grammar(schema=_SCHEMA):
    """JSON-schema grammar for llama.cpp: output is always a parseable array. None on failure."""
    key = json.dumps(schema, sort_keys=True)
    if key not in _grammar_cache:
        try:
            from llama_cpp.llama_grammar import LlamaGrammar
            _grammar_cache[key] = LlamaGrammar.from_json_schema(json.dumps(schema))
        except Exception:
            _grammar_cache[key] = None
    return _grammar_cache[key]


_THINK = re.compile(r"<think>.*?</think>", re.S)
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)
_OBJ = re.compile(r"\{[^{}]*\}")


def _decode_json_array(raw):
    text = _THINK.sub("", raw)
    m = _FENCE.search(text)
    if m:
        text = m.group(1)
    data = None
    start = text.find("[")
    if start >= 0:
        try:
            parsed, _ = json.JSONDecoder().raw_decode(text[start:])
            if isinstance(parsed, list):
                data = parsed
        except json.JSONDecodeError:
            pass
        end = len(text)
        while data is None:
            end = text.rfind("]", start, end)
            if end < 0:
                break
            try:
                data = json.loads(text[start:end + 1])
                break
            except json.JSONDecodeError:
                continue
    if data is None:
        # truncated or malformed array: salvage the complete objects one by one
        data = []
        for om in _OBJ.finditer(text):
            try:
                e = json.loads(om.group(0))
            except json.JSONDecodeError:
                continue
            if isinstance(e, dict):
                data.append(e)
    if not isinstance(data, list):
        return []
    if data and all(isinstance(x, list) for x in data):
        data = [e for sub in data for e in sub]  # a doubled '[' from the answer anchor
    return data


def _parse_entries(raw):
    data = _decode_json_array(raw)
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


def fix_destination(dest, fragment):
    """Snap a retyped destination to the closest host-like token of the text (a host, an
    IP, host:port or a connection string); None when nothing matches — hallucinated."""
    if " " not in dest and dest in fragment:
        return dest
    import difflib
    tokens = {t for t in re.findall(r"[^\s\"'`,;<>(){}\[\]]+", fragment)
              if re.search(r"[a-z0-9]\.[a-z]{2,}", t, re.I) or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(:\d+)?", t)}
    close = difflib.get_close_matches(dest, tokens, n=1, cutoff=0.8)
    return close[0] if close else None
