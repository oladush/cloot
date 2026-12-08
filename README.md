# cloot

**c**reds + **loot**. Извлекает учётные данные из файлов, **понимая контекст**: не просто
«строка похожа на пароль», а кто логин, что секрет и куда он подходит (хост, сервис,
строка подключения).

Гибридный пайплайн:

1. **CNN** ([bardsai/password-detector](https://huggingface.co/bardsai/password-detector),
   байтовая, ONNX int8, 0.7 МБ), **дообученная на русском контексте** (см. `train/`) —
   быстро находит и оценивает секретоподобные строки.
2. **LLM** ([Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit), 1-бит,
   локально: MLX на Apple Silicon, [llama.cpp](https://github.com/abetlen/llama-cpp-python)
   + GGUF на Linux/CPU) — читает файл и связывает секреты в структурированные находки:
   `username / secret / destination / kind`. Отсекает плейсхолдеры и `os.environ`-ссылки,
   справляется с русской прозой, где CNN слепнет.
3. **Детерминированный разбор** — строки подключения (`scheme://user:pass@host`, включая `@`
   внутри пароля), `ssh user@host` без пароля, `remote`-хосты OpenVPN-профилей парсятся кодом,
   а не моделью.
4. **Валидация** — каждое значение от LLM проверяется: секрет обязан дословно встречаться
   в файле, логин «прилипает» к ближайшему токену текста, выдуманные destination отбрасываются,
   оборванные хвосты паролей (`GuestNet2026` → `GuestNet2026!`) достраиваются через CNN.

## Установка

```bash
pip install -r requirements.txt

# модели — ассетами релиза models-v1 (нужен gh: https://cli.github.com):
gh release download models-v1 --dir /tmp/cloot-models
tar -xzf /tmp/cloot-models/cloot-onnx.tar.gz                                    # CNN-детекторы (обязательно)
mkdir -p models/bonsai-1.7b
mv /tmp/cloot-models/Bonsai-1.7B-Q1_0.gguf models/bonsai-1.7b/                  # LLM, дефолт на Linux/CPU
tar -xzf /tmp/cloot-models/cloot-bonsai-1.7b-mlx.tar.gz                         # LLM, дефолт на macOS (MLX, быстрый)
tar -xzf /tmp/cloot-models/cloot-bonsai-8b-mlx.tar.gz                           # macOS, качественный вариант (47/52 vs 41/52)
mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/ 2>/dev/null || \
  { mkdir -p models/bonsai-8b && mv /tmp/cloot-models/Bonsai-8B.gguf models/bonsai-8b/; }  # опционально: качественный CPU-вариант
```

Без `gh` те же файлы доступны по прямым ссылкам:
`https://github.com/oladush/cloot/releases/download/models-v1/<имя_файла>`
(бэкенд LLM выбирается по пути: каталог = MLX, `.gguf` = llama.cpp; см. `--llm-model`).
Альтернатива релизу — скачать веса напрямую с HuggingFace (`bardsai/password-detector`,
`prism-ml/Bonsai-8B-mlx-1bit`, `prism-ml/Bonsai-1.7B-mlx-1bit`, `prism-ml/Bonsai-1.7B-gguf`,
`prism-ml/Bonsai-8B-gguf`).

## Использование

```bash
# сканирование файлов/директорий
python -m cloot scan path/to/loot/

# JSONL-вывод, маскировка значений, без LLM (только CNN, очень быстро)
python -m cloot scan loot/ --json
python -m cloot scan loot/ --mask
python -m cloot scan big_repo/ --no-llm

# LLM по умолчанию читает только окна вокруг CNN-находок (CNN — префильтр).
# Полный проход LLM по всем чанкам (recall-first, ~10x медленнее):
python -m cloot scan loot/ --sweep
# добавить в выдачу CNN-находки, которые LLM не подтвердила (source=cnn):
python -m cloot scan loot/ --keep-cnn

# оценка качества по корпусу с ground_truth.json
python -m cloot eval testdata/corpus
# то же в машиночитаемом виде (один JSON-документ: пофайловые результаты + сводка)
python -m cloot eval testdata/corpus --json
```

Пример вывода:

```
testdata/corpus/config.ini:10  [cnn+llm 1.00]  password
    user: inv_sync   secret: R3plic@!Sync_77   dest: db-replica.corp.local
    MySQL password for replica host
```

Коды выхода `scan`: `1` — найдено, `0` — чисто. Полезные флаги: `--threshold`,
`--model`, `--prefilter`, `--llm-model` (см. `--help`). Активные модели печатаются
в шапке при запуске.

## Конфигурация

Модели и порог можно зафиксировать в конфиге, чтобы не передавать флаги каждый раз.
Приоритет: **флаг CLI > переменная окружения > конфиг > дефолт**.

- конфиг: `./cloot.toml` или `~/.config/cloot/config.toml` (пример — `cloot.toml.example`);
- переменные окружения: `CLOOT_MODEL`, `CLOOT_PREFILTER`, `CLOOT_LLM_MODEL`, `CLOOT_THRESHOLD`.

```toml
# cloot.toml
llm_model = "models/bonsai-8b/Bonsai-8B.gguf"   # качественный вариант вместо дефолтного 1.7B
threshold = 0.5
```

## Качество (testdata/corpus, 23 эталонные записи)

| метрика | результат |
|---|---|
| пароли найдены | 23/23 |
| логины верны | 23/23 |
| destination верен | 22/23 |
| лишние находки | 0 |

Полный прогон корпуса (12 файлов) с LLM — ~35 с на Apple Silicon; `--no-llm` — доли секунды.

## Дообучение CNN на русский (`train/`)

Оригинальная модель обучалась на en/pl/de/es/fr и ставила паролям в русской прозе ~0.0001.
Модель байтовая, токенизатора нет, поэтому достаточно дообучить на синтетике:

```bash
pip install torch onnx
python3 train/finetune.py --size all --docs 12000 --epochs 4   # -> models/onnx/ru/{tiny,default,large}/
```

`train/gen_data.py` генерирует документы с точными спанами секретов: русские позитивы
(заметки, чаты, конфиги с русскими комментариями), негативы-ловушки (password policy,
плейсхолдеры, env-ссылки, логи с timestamp/uuid/jti) и английскую подмесь против забывания.
Дообучение идёт из чекпоинтов `models/onnx/*/model.pt` (LR 1e-4, лучшая эпоха по min(F1_ru, F1_en)),
экспорт — fp32 ONNX + dynamic int8, формат идентичен оригиналу.

Результат (val F1@0.5, синтетика): ru 0.43 → 1.00, en 0.99 → 1.00. На корпусе: русские
файлы (`notes.txt`, `chat_export.txt`, `client.ovpn`) теперь находятся самой CNN
(`cnn+llm 1.00` вместо `llm 0.00`), ложных срабатываний на логах нет. Дефолтные модели
в CLI — дообученные (`models/onnx/ru/`); оригиналы остались в `models/onnx/{tiny,default,large}/`
и включаются флагами `--model` / `--prefilter`.

## Внешние бенчмарки и корпуса (для валидации)

Собственный `testdata/corpus` — синтетика; для проверки на внешних данных:

- **[Samsung/CredData](https://github.com/Samsung/CredData)** — файлы из open-source проектов
  с ручной разметкой «true/false credential». Де-факто стандарт: на нём бенчмаркаются
  [CredSweeper](https://github.com/Samsung/CredSweeper) и
  [gitleaks](https://github.com/zricethezav/creddata_helpers/blob/main/benchmark.py).
  Для сравнения с cloot нужен адаптер: их разметка — «строка содержит кред»,
  наша — `username/password/destination`, сравниваться корректно по recall секретов.
- **[CredDetX](https://github.com/cobuild-tech/CredDetX)** — span-level бенчмарк
  (датасет на HuggingFace, есть скорер и бейзлайны). Формат ближе всего к нашей задаче.
- **[OWASP/wrongsecrets](https://github.com/OWASP/wrongsecrets)** — намеренно уязвимый
  репозиторий с секретами, спрятанными по кодовой базе (git-история, бинарники, CI) —
  для end-to-end прогона `cloot scan` по дереву.
- Фикстуры сканеров: [gitleaks testdata](https://github.com/gitleaks/gitleaks),
  trufflehog — много мелких файлов с фейковыми токенами известных форматов
  (AWS/GitHub/Slack), закрывают типы секретов, которых нет в нашем корпусе.
- [canarytokens.org](https://canarytokens.org) — генерация уникальных фейковых токенов
  для рассадки в собственных тестовых файлах.

Реальные дампы утечек (Collection #1, RockYou и т.п.) не используем: там настоящие
чужие креды и нет разметки.

## Ограничения

- LLM-стадия: на Apple Silicon — Bonsai-1.7B через MLX, на Linux/CPU — Bonsai-1.7B через llama.cpp
  (дефолты можно переопределить флагом `--llm-model` или `cloot.toml`). Без LLM работает `--no-llm` (только CNN, без контекста).
- Выбор LLM — скорость против качества (тестовый корпус, 52 эталонные пары):
  [Bonsai-1.7B MLX](https://huggingface.co/prism-ml/Bonsai-1.7B-mlx-1bit) (дефолт на macOS) — 23 с, 41/52;
  [Bonsai-8B MLX](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit) — 74 с, 47/52;
  [Bonsai-1.7B gguf](https://huggingface.co/prism-ml/Bonsai-1.7B-gguf) (дефолт на Linux/CPU) — 59 с, 42/52;
  [Bonsai-8B gguf](https://huggingface.co/prism-ml/Bonsai-8B-gguf) — 203 с, 47/52.
  Просадка 1.7B — в основном привязка destination. Переключение: `--llm-model` или `cloot.toml`.
  Vanilla Qwen3-1.7B без thinking для этой задачи не подходит (22/52).
- Файлы больше 2 МБ пропускаются; бинарные файлы пропускаются.
- LLM читает только окна ±600 символов вокруг CNN-находок (CNN — префильтр). Секрет, который
  CNN оценила ниже 0.05, до LLM не доходит; `--sweep` отключает гейтинг (recall-first, медленно).
- Один и тот же пароль у двух разных логинов с совпадающим префиксом может слиться в одну находку
  (эвристика дедупликации).

## Благодарности

CNN-модели и идея кандидатного скоринга — [bardsai/password-detector](https://huggingface.co/bardsai/password-detector) (Apache-2.0).
LLM — [Prism ML Bonsai-8B](https://huggingface.co/prism-ml/Bonsai-8B-mlx-1bit).
