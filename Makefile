BINARY := pitiao
PREFIX ?= $(HOME)/.local/bin

.PHONY: help build test test-go test-py test-guardrails check install clean pitiao

help: ## Show available offline targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | grep -v '(Hidden)' | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

build: ## Build static PiTiao Go binary
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) .

test-go: ## Run Go vet and race-enabled unit tests
	go vet ./...
	go test -count=1 -v -race ./...

test-py: ## Syntax-check and run Python client protocol tests (no __pycache__ pollution)
	python3 -B -c "import ast, pathlib; [ast.parse(pathlib.Path(p).read_text(encoding='utf-8'), filename=p) for p in ('scripts/remote-ssh-agent', 'scripts/remote-gpg-sign', 'scripts/approve-repo')]"
	python3 -B scripts/test_clients.py -v

test-guardrails: ## Run sanitization, binary allowlist, SVG XML, and docs link checks
	python3 -B scripts/test_repo_guardrails.py -v

test: test-go test-py test-guardrails ## Run all offline tests

check: test build ## Full 3-minute offline verification gate (no secrets or hardware needed)

install: build ## Install pitiao binary and client scripts to PREFIX (~/.local/bin)
	install -d $(PREFIX)
	install -m 755 $(BINARY) $(PREFIX)/$(BINARY)
	install -m 755 scripts/remote-ssh-agent scripts/remote-gpg-sign scripts/approve-repo $(PREFIX)/

clean: ## Remove local build artifacts and Python caches
	rm -f $(BINARY) coverage.out
	rm -rf scripts/__pycache__ __pycache__

pitiao: ## (Hidden) Issue an honorary non-binding approval slip
	@printf '\033[1;31m┌──────────────────────────────────────────────────────┐\033[0m\n'
	@printf '\033[1;31m│  【批 条 · PiTiao】  APPROVED FOR READING CODE ONLY   │\033[0m\n'
	@printf '\033[1;31m├──────────────────────────────────────────────────────┤\033[0m\n'
	@printf '\033[0;37m│  钥匙？没有。缓存？清了。想签字？去 Telegram 找老板。  │\033[0m\n'
	@printf '\033[0;37m│  No keys here. Cache wiped. Knock on Telegram first. │\033[0m\n'
	@printf '\033[1;31m└──────────────────────────────────────────────────────┘\033[0m\n'
