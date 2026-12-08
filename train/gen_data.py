"""Synthetic training documents for fine-tuning the secret CNN on Russian context.

Every document is (text, [(start, end, kind)]) — text with exact secret spans. Positives teach
"password in Russian prose", negatives teach the traps: password policies, placeholders,
env references and prose that merely talks about passwords. An English mix guards against
catastrophic forgetting of what the original model already knows.
"""
import random
import string

WORDS_RU = ["сервер", "база", "стейджинг", "прод", "доступ", "учётка", "команда", "миграция",
            "отчёт", "сеть", "офис", "релиз", "тикет", "деплой", "логи", "бэкап", "почта",
            "вики", "портал", "шлюз", "мониторинг", "кластер", "туннель", "стенд"]
WORDS_EN = ["server", "database", "staging", "prod", "access", "account", "team", "migration",
            "report", "network", "office", "release", "ticket", "deploy", "logs", "backup"]
NAMES = ["deploy", "admin", "svc-backup", "report_bot", "ivan", "olga", "monitor-ro", "root",
         "billing_svc", "analyst", "ops_jump", "wiki_reader", "inv_sync", "backupuser", "petr"]
HOSTS = ["10.0.0.5", "192.168.99.5", "185.22.136.41", "db-replica.corp.local", "wiki.corp.example.com",
         "ftp.finance.example.com", "jump-eu.example.net", "10.24.7.15", "cache-01.internal",
         "ad.corp.example.com", "grafana.infra.local", "db-metrics.internal"]
SERVICES = ["VPN", "вики", "джамп-хост", "MySQL", "postgres", "redis", "LDAP", "почта", "графана",
            "VPN", "wiki", "jump host", "Grafana", "Jenkins", "репозиторий", "биллинг"]
LEET = str.maketrans("aeioso", "431805")

BASE_WORDS = ["Kava", "Replic", "Backup", "Sekret", "Leto", "Zima", "Moskva", "Sobaka", "Kotik",
              "Rabota", "Otpusk", "Sync", "Gateway", "Report", "Portal", "Marker", "Viking"]


def rand_password(r):
    style = r.random()
    w = r.choice(BASE_WORDS)
    if style < 0.35:  # Word + sep + digits + symbol, optionally leet
        w = w.translate(LEET) if r.random() < 0.4 else w
        return w + r.choice(["@", "#", "!", "_", "$", ""]) + str(r.randint(1, 9999)) + r.choice(["!", "#", "", "$"])
    if style < 0.6:  # two words with separator
        return w + r.choice(["_", "-", "@", "."]) + r.choice(BASE_WORDS).lower() + str(r.randint(10, 99))
    if style < 0.8:  # random mixed
        n = r.randint(10, 18)
        return "".join(r.choice(string.ascii_letters + string.digits + "!@#$%^&*_-+=") for _ in range(n))
    return w + str(r.randint(2000, 2030)) + r.choice(["!", ""])


def rand_token(r):
    style = r.random()
    if style < 0.3:
        return "".join(r.choice("0123456789abcdef") for _ in range(r.choice([32, 40, 64])))
    if style < 0.55:
        return "%08x-%04x-%04x-%04x-%012x" % tuple(r.getrandbits(b) for b in (32, 16, 16, 16, 48))
    if style < 0.8:
        return "".join(r.choice(string.ascii_letters + string.digits) for _ in range(r.randint(24, 40)))
    return "AKIA" + "".join(r.choice(string.ascii_uppercase + string.digits) for _ in range(16))


class Doc:
    """Accumulates lines and exact secret spans."""

    def __init__(self):
        self.parts, self.spans, self.pos = [], [], 0

    def add(self, text):
        self.parts.append(text)
        self.pos += len(text)

    def secret(self, value):
        self.spans.append((self.pos, self.pos + len(value), self.kind))
        self.add(value)

    def nl(self):
        self.add("\n")

    def text(self):
        return "".join(self.parts)


def _ru_password_doc(r):
    """Russian prose around a password."""
    d = Doc(); d.kind = "password"
    user, host, svc, pwd = r.choice(NAMES), r.choice(HOSTS), r.choice(SERVICES), rand_password(r)
    t = r.randrange(10)
    if t == 0:
        d.add(f"Заметки на неделю (черновик)\n\nНовый сервер теперь живёт на {host}.\n")
        d.add(f"Заходить под пользователем {user}. Пароль пока временный — ")
        d.secret(pwd); d.add(", потом поменяю.\n")
    elif t == 1:
        d.add(f"Пароль от {svc} у всех общий: ")
        d.secret(pwd); d.add(f", логин {user}.\nХост — {host}, порт стандартный.\n")
    elif t == 2:
        d.add(f"[{r.randint(9, 18):02d}:{r.randint(10, 59)}] Иван: {svc} переехал на {host}\n")
        d.add(f"[{r.randint(9, 18):02d}:{r.randint(10, 59)}] Ольга: а учётка?\n")
        d.add(f"[{r.randint(9, 18):02d}:{r.randint(10, 59)}] Иван: логин {user}, пароль ")
        d.secret(pwd); d.nl()
    elif t == 3:
        d.add(f"; {r.choice(['боевой сервер', 'реплика', 'тестовый стенд'])}\n")
        d.add(f"host = {host}\nuser = {user}\npassword = ")
        d.secret(pwd); d.nl()
    elif t == 4:
        d.add(f"# Пароль от {svc}: ")
        d.secret(pwd); d.add(" — хранить в менеджере паролей!\n\nclient\ndev tun\n")
        d.add(f"remote {host} 1194\n")
    elif t == 5:
        d.add(f"mysql -u {user} -p'")
        d.secret(pwd); d.add(f"' -h {host} {r.choice(['inventory_db', 'shop', 'billing'])}\n")
    elif t == 6:
        d.add(f"Логин: {user}\nПароль: ")
        d.secret(pwd); d.add(f"\nПодключаться к {host}\n")
    elif t == 7:
        d.add(f"для wifi гостевого пароль ")
        d.secret(pwd); d.add(f"!\nсеть называется {r.choice(['CorpGuest', 'Office_WiFi', 'GuestNet'])}\n")
    elif t == 8:
        d.add(f"креды на {host}: {user} / ")
        d.secret(pwd); d.nl()
    else:
        d.add(f"[deploy] подключаюсь к {host} как {user}, пароль ")
        d.secret(pwd); d.add(", проверяю миграцию\n")
    return d


def _ru_token_doc(r):
    d = Doc(); d.kind = r.choice(["api_key", "token"])
    tok, svc = rand_token(r), r.choice(SERVICES)
    if r.random() < 0.5:
        d.add(f"токен API для {svc}: ")
        d.secret(tok); d.nl()
    else:
        d.add(f"# ключ от {svc}\napi_key = ")
        d.secret(tok); d.nl()
    return d


def _en_password_doc(r):
    d = Doc(); d.kind = "password"
    user, host, pwd = r.choice(NAMES), r.choice(HOSTS), rand_password(r)
    t = r.randrange(5)
    if t == 0:
        d.add(f"New {r.choice(WORDS_EN)} server is at {host}.\nLog in as {user}, password: ")
        d.secret(pwd); d.nl()
    elif t == 1:
        d.add(f"DB_HOST={host}\nDB_USERNAME={user}\nDB_PASSWORD=")
        d.secret(pwd); d.nl()
    elif t == 2:
        d.add('password = "')
        d.secret(pwd); d.add('"\n')
    elif t == 3:
        d.add(f"the {r.choice(SERVICES)} password is ")
        d.secret(pwd); d.add(", please rotate it next week\n")
    else:
        d.add(f"# temporary creds\nuser: {user}\npass: ")
        d.secret(pwd); d.nl()
    return d


def _ru_negative_doc(r):
    """Russian text that talks about passwords without containing one, plus placeholders."""
    d = Doc(); d.kind = "none"
    user, host = r.choice(NAMES), r.choice(HOSTS)
    t = r.randrange(8)
    if t == 0:
        d.add("вспомнил, что у нас password policy: min 12 chars для всех сервисных учёток.\n")
        d.add("Надо будет привести старые пароли к политике.\n")
    elif t == 1:
        d.add(f"Пароль от {r.choice(SERVICES)} лежит в менеджере паролей, у {user} есть доступ.\n")
    elif t == 2:
        d.add(f"password = os.environ['DB_PASSWORD']\n# пароль берём из переменной окружения\n")
    elif t == 3:
        d.add(f"пароль: ваш_пароль\nлогин: ваш_логин\n# пример из документации\n")
    elif t == 4:
        d.add(f"password = changeme\nhost = {host}\n# поменять перед деплоем!\n")
    elif t == 5:
        d.add(f"Сервер {host} доступен, учётка {user} активна, пароль не менялся с прошлого квартала.\n")
    elif t == 6:
        d.add(f"стоматолог 15:30. Купить молоко. Созвон по {r.choice(WORDS_RU)} в четверг.\n")
    else:
        d.add(f"Версия 2.{r.randint(0, 9)}.{r.randint(0, 20)} от 0{r.randint(1, 9)}.1{r.randint(0, 9)}.2026\n")
        d.add(f"Пароли хранятся в виде хэшей, смена каждые {r.choice([30, 60, 90])} дней.\n")
    return d


def _en_negative_doc(r):
    d = Doc(); d.kind = "none"
    t = r.randrange(4)
    if t == 0:
        d.add("password = os.environ['API_SECRET']\n")
    elif t == 1:
        d.add(f"password policy: rotate every {r.choice([30, 90])} days, min length 12\n")
    elif t == 2:
        d.add(f"see the {r.choice(WORDS_EN)} docs at https://docs.example.com/{r.choice(WORDS_EN)}\n")
    else:
        d.add(f"version {r.randint(1, 5)}.{r.randint(0, 20)}.{r.randint(0, 9)}, build {r.randint(100, 999)}\n")
    return d


def _log_negative_doc(r):
    """Log noise that looks secret-ish to a byte model: unix timestamps, session/trace ids, UUIDs."""
    d = Doc(); d.kind = "none"
    ts = str(r.randint(1700000000, 1799999999))
    uid = f"u-{r.randint(10000, 99999)}"
    trace = "".join(r.choice("0123456789abcdef") for _ in range(12))
    uuid = "%08x-%04x-%04x-%04x-%012x" % tuple(r.getrandbits(b) for b in (32, 16, 16, 16, 48))
    t = r.randrange(6)
    if t == 0:
        d.add(f"[2026-12-{r.randint(10, 28)} {r.randint(10, 23)}:{r.randint(10, 59)}:03] ")
        d.add(f"session {ts} closed for {uid}, trace {trace}, latency {r.randint(3, 900)} ms\n")
    elif t == 1:
        d.add(f"INFO heartbeat ok uuid={uuid} worker={uid}\n")
        d.add(f"INFO checkpoint {ts} committed\n")
    elif t == 2:
        d.add(f"запрос {trace} выполнен за {r.randint(3, 900)} мс, соединение {uid}\n")
        d.add(f"пользователь {uid} вышел, сессия {ts}\n")
    elif t == 3:
        d.add(f"DEBUG retry {r.randint(1, 5)}/5 after {r.randint(1, 30)}s, id {ts}\n")
    elif t == 4:  # key=value log fields: the assignment extractor picks these up as candidates
        d.add(f"2026-12-{r.randint(10, 28)}T0{r.randint(1, 9)}:1{r.randint(0, 9)}:0{r.randint(0, 9)}Z INFO  "
              f"[auth] token issued sub={uid} exp={ts} jti={trace}\n")
        d.add(f"DEBUG [scheduler] job=cleanup start trace={uuid}\n")
    else:
        d.add(f"DEBUG transferred chunk {r.randint(1, 48)}/48 bytes={r.randint(1000, 9999999)} "
              f"crc={''.join(r.choice('0123456789abcdef') for _ in range(8))}\n")
        d.add(f"DEBUG [db.pool] connection released id={trace[:4]}...{trace[-2:]} lifetime={r.randint(2, 60)}s\n")
    return d


def generate(n_docs, seed):
    r = random.Random(seed)
    docs = []
    for _ in range(n_docs):
        x = r.random()
        if x < 0.40:
            docs.append(_ru_password_doc(r))
        elif x < 0.48:
            docs.append(_ru_token_doc(r))
        elif x < 0.66:
            docs.append(_en_password_doc(r))
        elif x < 0.82:
            docs.append(_ru_negative_doc(r))
        elif x < 0.92:
            docs.append(_log_negative_doc(r))
        else:
            docs.append(_en_negative_doc(r))
    return [(d.text(), d.spans) for d in docs]
