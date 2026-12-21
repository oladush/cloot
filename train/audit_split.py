"""Count duplicate fragments in the reconstructed synthetic split, without printing text."""
import json


def audit(samples):
    split = max(1, int(len(samples) * 0.05))
    fragments = [sample["fragment"].strip() for sample in samples]
    validation, training = fragments[:split], fragments[split:]
    seen = set(training)
    overlap = [fragment in seen for fragment in validation]
    return dict(training=len(training), unique_training=len(seen),
                validation=len(validation), overlap=sum(overlap),
                unique_unseen=len(set(validation) - seen))


if __name__ == "__main__":
    import gen_sft

    for size in (1500, 2000):
        print(json.dumps(dict(samples=size, seed=0, **audit(gen_sft.generate(size, seed=0)))))
