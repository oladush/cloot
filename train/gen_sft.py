"""Synthetic SFT data for the context-extraction LLM (Bonsai-1.7B LoRA).

Every sample mirrors the runtime I/O of cloot.llm.ContextAnalyzer exactly:
(fragment, scanner hints) -> JSON array of {username, secret, kind, destination, description}.
Fragments imitate the gate windows the pipeline sends: short snippets of notes, configs,
logs, transcripts — mostly Russian, with the trap patterns the model must reject
(placeholders, env references, password policies) and the binding patterns it must learn
(email logins, "same password as above", one secret -> several destinations, wifi SSIDs).

Values are randomised per sample; nothing is copied from testdata/corpus.
"""
import json
import random
import string

from gen_data import HOSTS, NAMES, SERVICES, rand_password, rand_token

SSIDS = ["CorpGuest", "Office_WiFi", "GuestNet", "CorpGuest_2F", "OpenSpace_5G", "PartnerLAN"]
EMAIL_DOMAINS = ["shop.example.com", "corp.example.com", "example.org", "mail.example.net"]
DESCR = {
    "password": ["account password", "service password", "database password", "login password",
                 "shared password", "temporary password", "root password", "admin password"],
    "api_key": ["API key", "service API key", "integration API key"],
    "token": ["access token", "auth token", "API token"],
    "generic": ["ssh login, key-based auth", "login without password"],
}


def _e(username, secret, kind, destination, description=None):
    return {"username": username, "secret": secret, "kind": kind,
            "destination": destination,
            "description": description or random.choice(DESCR.get(kind, DESCR["password"]))}


def _ip(r):
    return ".".join(str(r.randint(1, 254)) for _ in range(4))


def _host(r):
    return r.choice(HOSTS + [_ip(r), f"{r.choice(['db', 'gw', 'relay', 'vault'])}-{r.randint(1, 9)}.corp.local"])


def _email(r, user=None):
    return f"{user or r.choice(['noreply', 'alerts', 'billing', 'info', 'no-reply'])}@{r.choice(EMAIL_DOMAINS)}"


# ---------------------------------------------------------------- positive docs

def env_doc(r):
    """KEY=VALUE blocks, several services in one fragment; emails as usernames."""
    lines, ans, hints = [], [], []
    for svc in r.sample(["DB", "MAIL", "CACHE", "API"], k=r.randint(1, 3)):
        host, pwd = _host(r), rand_password(r)
        user = _email(r) if svc == "MAIL" or r.random() < 0.3 else r.choice(NAMES)
        lines.append(f"{svc}_HOST={host}")
        lines.append(f"{svc}_USERNAME={user}")
        lines.append(f"{svc}_PASSWORD={pwd}")
        if r.random() < 0.3:
            lines.append(f"{svc}_PORT={r.choice([5432, 6379, 25, 8443])}")
        ans.append(_e(user, pwd, "password", host))
        hints.append(pwd)
    return "\n".join(lines), hints, ans


def ru_prose_doc(r):
    """Russian notes / chats: password near or a line away from the keyword."""
    user, host, svc, pwd = r.choice(NAMES), _host(r), r.choice(SERVICES), rand_password(r)
    t = r.randrange(7)
    if t == 0:
        frag = (f"Заметки к релизу\n\n{svc} переехал на {host}.\n"
                f"Заходить под {user}, пароль пока {pwd} — потом поменяю.")
    elif t == 1:
        frag = (f"[10:2{r.randint(0,9)}] Иван: {svc} теперь на {host}\n"
                f"[10:3{r.randint(0,9)}] Ольга: а учётка?\n"
                f"[10:3{r.randint(0,9)}] Иван: логин {user}, пароль {pwd}")
    elif t == 2:
        frag = f"Пароль от {svc} у всех общий: {pwd}, логин {user}. Хост — {host}."
    elif t == 3:
        ssid = r.choice(SSIDS)
        frag = f"для wifi пароль {pwd}\nсеть называется {ssid}, без логина"
        return frag, [pwd], [_e(None, pwd, "password", ssid, "wifi password")]
    elif t == 4:
        frag = f"креды на {host}: {user} / {pwd}"
    elif t == 5:
        frag = (f"Логин: {user}\nПароль: {pwd}\nПодключаться к {host}")
    else:
        frag = f"[deploy] подключаюсь к {host} как {user}, пароль {pwd}, проверяю миграцию"
    return frag, [pwd], [_e(user, pwd, "password", host)]


def transcript_doc(r):
    """A password dictated in a support-call transcript; often a backup destination too."""
    user, pwd = f"{r.choice(['mail', 'exch', 'crm', 'erp'])}_{r.choice(['sync', 'int', 'svc'])}", rand_password(r)
    host, ip = f"{r.choice(['mx', 'exch', 'app'])}-{r.choice(['srv', 'relay'])}.corp.lan", _ip(r)
    frag = (f"[Расшифровка звонка, тикет #{r.randint(1000, 99999)}]\n"
            f"Оператор: Какой пользователь в конфиге?\nКлиент: тут написано {user}.\n"
            f"Оператор: А пароль?\nКлиент: тут абракадабра... То есть {pwd}.\n"
            f"Оператор: К какому серверу подключаетесь?\nКлиент: он у нас один — {host}.")
    ans = [_e(user, pwd, "password", host, "password dictated in a call")]
    if r.random() < 0.5:
        frag += (f"\nКлиент: и ещё резервный вход через {ip}, под тем же пользователем "
                 f"{user} и с тем же паролем.")
        ans.append(_e(user, pwd, "password", ip, "same password, backup entry point"))
    return frag, [pwd] if r.random() < 0.7 else [], ans


def reuse_doc(r):
    """The same password explicitly reused for a second account («тот же, что...»)."""
    pwd, host = rand_password(r), _ip(r)
    u1, u2 = "root", r.choice(["netadmin", "core_admin", "sw_ops", "backup_op"])
    frag = (f"1. Панель на https://{host}/ui. Заходить под {u1}, пароль: {pwd}.\n"
            f"2. {r.choice(['Коммутатор ядра', 'Резервный шлюз', 'СХД'])} — пользователь {u2}. "
            f"Пароль тот же, что у {'панели' if r.random() < 0.5 else 'первого'}.")
    return frag, [pwd], [_e(u1, pwd, "password", host), _e(u2, pwd, "password", None)]


def connstring_doc(r):
    scheme = r.choice(["postgres", "mysql", "mongodb", "redis", "amqp", "https", "ftp"])
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    port = r.choice([5432, 3306, 27017, 6379, 5672, 8443, 21])
    url = f"{scheme}://{user}:{pwd}@{host}:{port}/{r.choice(['app', 'warehouse', 'vhost_prod', 'reports'])}"
    frag = r.choice([f"DATABASE_URL={url}", f"connection: {url}",
                     f"# строка подключения\nCONN={url}"])
    return frag, [pwd], [_e(user, pwd, "password", url, f"{scheme} connection string")]


def pgpass_doc(r):
    lines, ans, hints = [], [], []
    for _ in range(r.randint(1, 3)):
        host, db = _host(r), r.choice(["finance", "shop", "audit", "*"])
        user, pwd = r.choice(NAMES), rand_password(r)
        lines.append(f"{host}:{r.choice([5432, 5433])}:{db}:{user}:{pwd}")
        ans.append(_e(user, pwd, "password", host, f"pgpass entry, database {db}"))
        hints.append(pwd)
    head = "# формат: hostname:port:database:username:password\n" if r.random() < 0.5 else ""
    return head + "\n".join(lines), hints, ans


def bash_doc(r):
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    t = r.randrange(6)
    if t == 0:
        frag = f"mount -t cifs //{host}/shared /mnt/data -o username={user},password={pwd}"
    elif t == 1:
        frag = f"mysql -h {host} -u {user} -p'{pwd}' analytics"
    elif t == 2:
        frag = f"curl -sk -u {user}:{pwd} https://{host}:9443/api/status"
    elif t == 3:
        frag = f"docker login {host} -u {user} -p {pwd}"
    elif t == 4:
        frag = f"mysql -h {host} -u {user} -p{pwd} analytics"  # glued -p form
    else:
        frag = f"sshpass -p {pwd} ssh {user}@{host} uptime"
    return frag, [pwd if t != 4 else f"-p{pwd}"], [_e(user, pwd, "password", host, "password in shell command")]


def _bash_line(r):
    """One shell-history line; returns (line, entry-or-None, hint-or-None)."""
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    t = r.randrange(8)
    if t == 0:
        return (f"mount -t cifs //{host}/shared /mnt/{r.choice(['data', 'shared', 'backup'])} "
                f"-o username={user},password={pwd}",
                _e(user, pwd, "password", host, "cifs mount password"), pwd)
    if t == 1:
        return (f"mysql -h {host} -u {user} -p{pwd} {r.choice(['analytics', 'shop', 'billing'])}",
                _e(user, pwd, "password", host, "mysql password in command"), f"-p{pwd}")
    if t == 2:
        return (f"curl -sk -u {user}:{pwd} https://{host}:9443/api/{r.choice(['status', 'health', 'v1/info'])}",
                _e(user, pwd, "password", f"https://{host}:9443", "API basic auth in curl"), pwd)
    if t == 3:
        return (f"docker login {host} -u {user} -p {pwd}",
                _e(user, pwd, "password", host, "registry login password"), pwd)
    if t == 4:
        url = f"ftp://{user}:{pwd}@{host}/pub/{r.choice(['iso', 'backup', 'dist'])}.tar.gz"
        return (f"wget -q {url}", _e(user, pwd, "password", url, "ftp download credentials"), pwd)
    if t == 5:
        return (f"sshpass -p {pwd} ssh {user}@{host} uptime",
                _e(user, pwd, "password", host, "ssh password via sshpass"), pwd)
    if t == 6:  # no password: key-based ssh login
        return (f"ssh-copy-id -i ~/.ssh/id_ed25519.pub {user}@{host}",
                _e(user, None, "generic", host, "ssh login, key-based auth"), None)
    return (f"export AWS_SESSION_TOKEN={rand_token(r)}", None, None)  # noise line


def bash_multi_doc(r):
    """A shell-history fragment with several unrelated commands: each credential must be
    bound to its own line (neighbouring hosts/URLs are distractors)."""
    lines, ans, hints = [], [], []
    for _ in range(r.randint(2, 5)):
        line, entry, hint = _bash_line(r)
        lines.append(line)
        if entry:
            ans.append(entry)
        if hint:
            hints.append(hint)
    if not ans:  # guarantee at least one credential
        line, entry, hint = _bash_line(r)
        lines.insert(0, f"history | tail -{r.randint(5, 20)}")
        lines.insert(1, line)
        ans.append(entry)
        hints.append(hint)
    return "\n".join(lines), hints, ans


def letter_doc(r):
    """An onboarding letter: VPN creds, the same password reused for mail (email username,
    no address), and a wifi password with an unrelated URL nearby (SSID is the destination)."""
    user = f"{r.choice(['a.ivanov', 'p.smirnov', 'e.kozlova', 'i.petrov', 'd.volkov'])}"
    host, pwd = f"vpn-gw{r.randint(1, 4)}.corp.example.com", rand_password(r)
    wpwd, ssid = rand_password(r), r.choice(SSIDS)
    mail = f"{user}@{r.choice(EMAIL_DOMAINS)}"
    frag = (f"Добро пожаловать в команду!\n\nДоступ к VPN:\nШлюз: {host}\n"
            f"Твой логин: {user}\nПароль пока временный — {pwd}\n\n"
            f"Пароль от почты ({mail}) пока тот же, что от VPN.\n\n"
            f"Wi-Fi в офисе называется {ssid}, пароль общий: {wpwd} — там без логина.\n"
            f"Портал с документами: https://hr.corp.example.com")
    ans = [_e(user, pwd, "password", host, "VPN password"),
           _e(mail, pwd, "password", None, "same password reused for mail"),
           _e(None, wpwd, "password", ssid, "office wifi password")]
    return frag, [pwd, wpwd], ans


def adoconn_doc(r):
    """ADO.NET-style connection strings: Server=...;User Id=...;Password=...;"""
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    db = r.choice(["portal", "crm", "billing", "inventory"])
    cs = f"Server={host};Database={db};User Id={user};Password={pwd};"
    wrap = r.randrange(3)
    if wrap == 0:
        frag = f'<add name="{db.title()}Db" connectionString="{cs}" />'
    elif wrap == 1:
        frag = f'  "ConnectionStrings": {{\n    "{db.title()}Db": "{cs}"\n  }},'
    else:
        frag = f"# строка подключения к {db}\n{cs}"
    return frag, [pwd], [_e(user, pwd, "password", host, f"{db} database connection string")]


def xml_doc(r):
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    label = r.choice(["gitlab-deploy-key", "docker-registry", "backup-cred", "deploy-key"])
    frag = (f"<credential>\n  <id>{label}</id>\n"
            f"  <description>{r.choice(['Deploy user for', 'push в', 'backup account for'])} "
            f"{host}</description>\n  <username>{user}</username>\n"
            f"  <password>{pwd}</password>\n</credential>")
    # the <id> is a label, the destination is the host from the description
    return frag, [pwd], [_e(user, pwd, "password", host, "credential from XML config")]


def log_doc(r):
    user, pwd, host = r.choice(NAMES), rand_password(r), _host(r)
    tag = r.choice(["deploy", "sync", "backup", "INFO"])
    frag = (f"2026-12-{r.randint(10, 28)} {r.randint(10, 23)}:{r.randint(10, 59)}:03 "
            f"[{tag}] connecting to {host} as {user} with password {pwd}\n"
            f"[{tag}] session {r.randint(1700000000, 1799999999)} opened")
    return frag, [pwd], [_e(user, pwd, "password", host, "password in log line")]


def token_doc(r):
    tok, svc = rand_token(r), r.choice(SERVICES)
    if r.random() < 0.5:
        frag = f"токен API для {svc}: {tok}"
        kind = "token"
    else:
        frag = f"# ключ от {svc}\napi_key = {tok}"
        kind = "api_key"
    return frag, [tok], [_e(None, tok, kind, None)]


def ssh_doc(r):
    user, host = r.choice(NAMES), _host(r)
    frag = r.choice([f"захожу по ключу: ssh {user}@{host}, пароль не нужен",
                     f"ssh-copy-id -i ~/.ssh/id_ed25519.pub {user}@{host}",
                     f"доступ настроен, хожу так: ssh {user}@{host}"])
    return frag, [], [_e(user, None, "generic", host, "ssh login, key-based auth")]


# ---------------------------------------------------------------- negative docs

def negative_doc(r):
    user, host = r.choice(NAMES), _host(r)
    t = r.randrange(7)
    if t == 0:
        frag = "password = os.environ['DB_PASSWORD']\n# пароль берём из переменной окружения"
    elif t == 1:
        frag = f"password = changeme\nhost = {host}\n# поменять перед деплоем!"
    elif t == 2:
        frag = "вспомнил: у нас password policy, min 12 chars для всех сервисных учёток"
    elif t == 3:
        frag = "пароль: ваш_пароль\nлогин: ваш_логин\n# пример из документации"
    elif t == 4:
        frag = f"Пароль от {r.choice(SERVICES)} лежит в менеджере паролей, у {user} есть доступ."
    elif t == 5:
        frag = (f"INFO heartbeat ok uuid={rand_token(r)} worker=u-{r.randint(1000, 99999)}\n"
                f"INFO checkpoint {r.randint(1700000000, 1799999999)} committed")
    else:
        frag = f"{user}@{host} сменил пароль в прошлом квартале, новый в сейфе"
    return frag, [rand_token(r)] if r.random() < 0.3 else [], []


GENS = [(env_doc, 12), (ru_prose_doc, 14), (transcript_doc, 9), (reuse_doc, 7),
        (connstring_doc, 8), (pgpass_doc, 5), (bash_doc, 6), (bash_multi_doc, 10),
        (letter_doc, 6), (adoconn_doc, 7), (xml_doc, 5),
        (log_doc, 6), (token_doc, 4), (ssh_doc, 3), (negative_doc, 14)]


def sample(r):
    gens, weights = zip(*GENS)
    doc = r.choices(gens, weights)[0]
    frag, hints, ans = doc(r)
    # decoy hints: the CNN sometimes flags noise alongside real secrets
    if ans and r.random() < 0.25:
        hints = hints + [rand_token(r)]
        r.shuffle(hints)
    return frag, hints, ans


def generate(n, seed):
    r = random.Random(seed)
    out = []
    for _ in range(n):
        frag, hints, ans = sample(r)
        out.append({"fragment": frag, "hints": hints, "answer": ans})
    return out


if __name__ == "__main__":
    import sys
    for s in generate(int(sys.argv[1]) if len(sys.argv) > 1 else 3, seed=1):
        print(json.dumps(s, ensure_ascii=False, indent=1))
