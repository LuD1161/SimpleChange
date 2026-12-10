# One-command entry points. CI runs the same gates through the shared
# go-module-ci workflow; `make check` runs them locally.

GOLANGCI_LINT ?= golangci-lint
SIMPLE_EVENTS_BIN ?=

.PHONY: check fmt vet lint test generate-check harness bench

check: fmt vet lint test generate-check

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

test:
	go test -race -count=1 -cover ./...

generate-check:
	go generate ./...
	git diff --exit-code -- docs

# Scores the timeline against SimpleEvents' planted ground truth and appends
# one line to out/timeline-score.jsonl. Needs a simple-events binary with
# score-timeline: make harness SIMPLE_EVENTS_BIN=/path/to/simple-events
harness:
	SIMPLE_EVENTS_BIN=$(SIMPLE_EVENTS_BIN) go test -count=1 -v -run TestTimelineTruth ./internal/harness

# Ingest throughput with telemetry on and off (AGENTS.md: prove the overhead).
bench:
	go test -run '^$$' -bench BenchmarkIngest -benchtime 3s -count 6 ./internal/ingest
