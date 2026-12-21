"""Offline MLX comparison on synthetic inventory notes. Run from repository root."""
import json
from statistics import median
from time import perf_counter

CASES = [
    ("На складе 12 ламп.", "ламп", 12),
    ("Received 4 notebooks today.", "notebooks", 4),
    ("Ящик 15: 6 молотков.", "молотков", 6),
    ("Shelf 3 holds 24 mugs.", "mugs", 24),
    ("На полке остались карандаши.", "карандаши", None),
    ("In stock: towels.", "towels", None),
    ("Вчера было 10, сейчас 7 стульев.", "стульев", 7),
    ("Pens sold out. Current stock: 0 pens.", "pens", 0),
]
TASK = ("Return only JSON with item (copy the current product noun exactly) "
        "and count (current quantity as integer, null if unknown).")
EXAMPLE = '\nExample: Box 9 contains 2 toys. -> {"item":"toys","count":2}'


BILINGUAL = (EXAMPLE + '\nНа складе 5 книг. -> {"item":"книг","count":5}'
             + '\nIn stock: boxes. -> {"item":"boxes","count":null}'
             + '\nБыло 8, осталось 3 чашки. -> {"item":"чашки","count":3}')


def score(text, case):
    try:
        value = json.loads(text)
    except ValueError:
        return False, False
    _, item, count = case
    exact = (value == {"item": item, "count": count}
             and type(value["count"]) is type(count))
    return True, exact


def main():
    import mlx.core as mx
    import mlx_lm

    start = perf_counter()
    model, tokenizer = mlx_lm.load("models/bonsai-1.7b/mlx")
    mx.synchronize()
    print(json.dumps(dict(mlx_lm=mlx_lm.__version__, load_s=perf_counter() - start)))

    for example in ("", EXAMPLE, BILINGUAL):
        prompts = []
        for note, *_ in CASES:
            message = dict(role="user", content=TASK + example + "\nNote: " + note)
            prompt = tokenizer.apply_chat_template([message], tokenize=False,
                                                   add_generation_prompt=True)
            prompts.append(tokenizer.encode(prompt, add_special_tokens=False))

        for size in (1, 4):
            def run():
                outputs = []
                tokens = 0
                start = perf_counter()
                for i in range(0, len(prompts), size):
                    result = mlx_lm.batch_generate(
                        model, tokenizer, prompts[i:i + size], max_tokens=48)
                    outputs.extend(result.texts)
                    tokens += result.stats.generation_tokens
                mx.synchronize()
                elapsed = perf_counter() - start
                scores = [score(t, c) for t, c in zip(outputs, CASES, strict=True)]
                return elapsed, tokens, scores

            run()  # warm up each shape
            mx.reset_peak_memory()
            trials = [run() for _ in range(3)]
            seconds = median(t[0] for t in trials)
            print(json.dumps(dict(
                examples=example.count("->"), batch=size, cases=len(CASES),
                valid=[sum(v for v, _ in s) for _, _, s in trials],
                exact=[sum(e for _, e in s) for _, _, s in trials],
                median_s=round(seconds, 3), notes_s=round(len(CASES) / seconds, 2),
                tokens_s=round(median(n / t for t, n, _ in trials), 1),
                peak_mlx_mib=round(mx.get_peak_memory() / 2**20))), flush=True)


if __name__ == "__main__":
    main()
