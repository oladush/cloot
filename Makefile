# Task runner for the repo workflows (models, eval, training, benchmarks).
# Packaging and installation live in pyproject.toml — see docs/installation.md.

# data dir: $CLOOT_HOME as-is, else the XDG data dir (mirrors cloot/cli.py)
DATA := $(or $(CLOOT_HOME),$(if $(XDG_DATA_HOME),$(XDG_DATA_HOME)/cloot,$(HOME)/.local/share/cloot))
DL   := /tmp/cloot-models

# platform -> default LLM asset (mirrors the markers in pyproject.toml)
ifeq ($(shell uname -s)-$(shell uname -m),Darwin-arm64)
LLM_ASSET   := cloot-bonsai-1.7b-mlx.tar.gz
LORA_ASSET  := cloot-bonsai-1.7b-lora-mlx.tar.gz
LLM8B_ASSET := cloot-bonsai-8b-mlx.tar.gz
else
LLM_ASSET   := Bonsai-1.7B-Q1_0.gguf
LORA_ASSET  := Bonsai-1.7B-cloot-lora-f16.gguf
LLM8B_ASSET := Bonsai-8B.gguf
endif

.PHONY: help models models-8b eval test train bench build clean

help: ## list targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

models: ## download the CNN models + the default LLM and its LoRA adapter
	gh release download models-v1 --repo oladush/cloot -p cloot-onnx.tar.gz -p $(LLM_ASSET) -p $(LORA_ASSET) --dir $(DL) --clobber
	mkdir -p $(DATA)
	tar -xzf $(DL)/cloot-onnx.tar.gz -C $(DATA)
	@if [ "$(suffix $(LLM_ASSET))" = ".gguf" ]; then \
		mkdir -p $(DATA)/models/bonsai-1.7b && mv $(DL)/$(LLM_ASSET) $(DATA)/models/bonsai-1.7b/; \
	else \
		tar -xzf $(DL)/$(LLM_ASSET) -C $(DATA); \
	fi
	@if [ "$(suffix $(LORA_ASSET))" = ".gguf" ]; then \
		mkdir -p $(DATA)/models/bonsai-1.7b/lora && mv $(DL)/$(LORA_ASSET) $(DATA)/models/bonsai-1.7b/lora/; \
	else \
		tar -xzf $(DL)/$(LORA_ASSET) -C $(DATA); \
	fi
	@echo "models -> $(DATA)"

models-8b: ## download the quality 8B LLM (optional)
	gh release download models-v1 --repo oladush/cloot -p $(LLM8B_ASSET) --dir $(DL) --clobber
	mkdir -p $(DATA)
	@if [ "$(suffix $(LLM8B_ASSET))" = ".gguf" ]; then \
		mkdir -p $(DATA)/models/bonsai-8b && mv $(DL)/$(LLM8B_ASSET) $(DATA)/models/bonsai-8b/; \
	else \
		tar -xzf $(DL)/$(LLM8B_ASSET) -C $(DATA); \
	fi

eval: ## evaluate against the test corpus (full pipeline)
	python3 -m cloot eval testdata/corpus

test: ## run unit tests (KeePass tests skip unless the keepass extra is installed)
	python3 -m unittest discover -s tests -v

train: ## fine-tune the CNN for Russian -> models/onnx/ru/
	python3 train/finetune.py --size all --docs 12000 --epochs 4

bench: ## CredData benchmark (needs the data set up first — see benchmarks/README.md)
	python3 benchmarks/score_creddata.py

build: ## build sdist + wheel into dist/
	python3 -m build

clean: ## remove build artifacts and caches
	rm -rf dist/ build/ *.egg-info .pytest_cache
	find cloot train benchmarks -type d -name __pycache__ -prune -exec rm -rf {} +

.PHONY: check-clean
check-clean: ## compare clean-file alerts with the recorded MLX baseline
	mkdir -p benchmarks/results
	python3 -m benchmarks.clean_files --extended > benchmarks/results/clean-current.jsonl
	python3 -m benchmarks.check_clean benchmarks/results/clean-current.jsonl
