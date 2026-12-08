# Бенчмарк на CredData

Валидация cloot на внешней разметке [Samsung/CredData](https://github.com/Samsung/CredData)
(см. «Внешние бенчмарки» в корневом README). Данные и клоны репозиториев в гит не идут
(см. `.gitignore`).

## Воспроизведение

```bash
pip install pybase62                       # зависимость download_data.py из CredData
git clone --depth 1 https://github.com/Samsung/CredData benchmarks/CredData

# сабсет: 8 репозиториев со средним числом размеченных секретов (24..118 на репо)
cd benchmarks/CredData
python3 - <<'EOF'
import json, binascii
CHOSEN = {'8ba59c91','a0cd6261','e0b41e26','7f0408de','5aefaef8','638eb0c6','288eaba8','9bc5ca9e'}
snap = json.load(open('snapshot.json'))
sub = {k: v for k, v in snap.items()
       if f"{binascii.crc32(binascii.unhexlify(k)):08x}" in CHOSEN}
json.dump(sub, open('snapshot.subset.json', 'w'), indent=1)
EOF
cp snapshot.json snapshot.full.json && cp snapshot.subset.json snapshot.json
python3 download_data.py --data_dir data --jobs 4   # ошибка в конце про obfuscate — не страшно,
cp snapshot.full.json snapshot.json                 # это необязательный шаг обфускации

# скоринг (из корня репозитория)
python3 benchmarks/score_creddata.py            # CNN + regex, быстро
python3 benchmarks/score_creddata.py --llm      # полный пайплайн, медленно на CPU
python3 benchmarks/score_creddata.py --json     # машиночитаемо, с примерами промахов
```

## Метрики

Ground truth CredData: строки с `GroundTruth=T` и смещениями `ValueStart/ValueEnd`
внутри строки — точный спан секрета. Наш скорер считает:

- **exact** — находка с совпадающим значением (допускается удлинённый хвост, напр. `!`);
- **line** — любая находка на размеченной строке;
- **extra** — находки на неразмеченных строках (не обязательно ошибки: CredData
  размечает только подозрительные строки).

## Первый результат (145 файлов, 441 секрет)

| метрика | CNN + regex | + LLM (Bonsai-1.7B) |
|---|---|---|
| exact recall | 0.741 | 0.549 |
| line recall | 0.868 | 0.338 |
| extra-находки | 1552 | 184 |
| время | ~15 с | ~75 мин (CPU) |

Выводы:

- Типичные промахи CNN — словарные тестовые пароли (`testpassword`, `password`),
  которые она отфильтровывает как плейсхолдеры; в CredData они размечены как true.
- LLM-режим работает строгим фильтром: находки строятся только из ответа LLM,
  неподтверждённые CNN-хиты теряются (`pipeline.py`). Отсюда высокая точность
  (extra падает в 8 раз) и низкий recall против разметки CredData — конфликт
  философий разметки, а не регрессия. Для сравнения с gitleaks/CredSweeper
  корректный режим — CNN-only.
- Кандидат на улучшение: флаг `--keep-cnn`, сохраняющий неподтверждённые
  LLM CNN-находки с пометкой `unconfirmed`.
