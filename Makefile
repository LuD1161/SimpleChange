# One-command entry points. CI runs the same gates; `make check` runs them
# locally.

GOLANGCI_LINT ?= golangci-lint
SIMPLE_EVENTS_BIN ?=

.PHONY: check fmt vet lint test e2e generate-check web web-check harness harness-attribution harness-crosscheck harness-sweep harness-all bench

check: fmt vet lint test generate-check

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	go vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

test:
	go test -race -count=1 -cover ./...

# The end-to-end test (e2e-tests/): fake AWS API -> backfill -> attribution ->
# API, with the built binary. Needs SIMPLE_CHANGE_TEST_DATABASE_URL (docs/postgres.md).
e2e:
	SIMPLE_CHANGE_E2E_REQUIRED=1 go test -race -count=1 -v ./e2e-tests

generate-check:
	go generate ./...
	git diff --exit-code -- docs

# The web UI (web/, ADR-0018): builds it into internal/server/webui/dist,
# which the binary embeds and which is checked in, so `go install` needs no
# bun. Run after changing anything under web/, and commit the build.
web:
	cd web && bun install --frozen-lockfile && bun run build

# What CI checks for the web UI: lint, the API/schema contract, and a build
# equal to the checked-in one.
web-check: web
	cd web && bun run lint && bun run check-schemas
	go test -count=1 -run 'TestV2MatchesSchemas|TestWebApp' ./internal/server
	git diff --exit-code -- internal/server/webui/dist

# Scores the timeline against SimpleEvents' planted ground truth and appends
# one line to out/timeline-score.jsonl. Needs a simple-events binary with
# score-timeline: make harness SIMPLE_EVENTS_BIN=/path/to/simple-events
# (a relative path is made absolute here, since go test runs in the package).
# Without SIMPLE_CHANGE_DATABASE_URL each ingest writes the default store, a
# SQLite file in its own state directory. SIMPLE_CHANGE_DATABASE_URL=jsonl
# selects the JSONL snapshot; another URL (a migrated database; on Postgres
# the runtime role is enough, and sqlite:///abs/path.db selects a SQLite
# file) makes the harness targets ingest into and score from that store,
# each ingest under an org of its own. The score lines say store_backend.
harness:
	SIMPLE_EVENTS_BIN=$(if $(SIMPLE_EVENTS_BIN),$(abspath $(SIMPLE_EVENTS_BIN))) go test -count=1 -v -run TestTimelineTruth ./internal/harness

# Scores attribution against SimpleEvents' labels (per-rule precision, recall
# per truth kind, unattributed rate, ClickOps and planned-in-code) and
# appends one line to out/attribution-score.jsonl.
harness-attribution:
	SIMPLE_EVENTS_BIN=$(if $(SIMPLE_EVENTS_BIN),$(abspath $(SIMPLE_EVENTS_BIN))) go test -count=1 -v -run TestAttributionTruth ./internal/harness

# Compares, call by call, the change effect SimpleEvents declares in its
# provider schemas (`change:`) with SimpleChange's rule for the call, and
# fails on any difference in subject type, verb, path or op. The schemas are
# read from the build's source: SIMPLE_EVENTS_SRC_DIR, else the module
# version a `go install`ed binary records (found with `go mod download`).
# Appends one record to out/truth-crosscheck.jsonl.
harness-crosscheck:
	SIMPLE_EVENTS_BIN=$(if $(SIMPLE_EVENTS_BIN),$(abspath $(SIMPLE_EVENTS_BIN))) go test -count=1 -v -run '^TestDeclaredChangeEffects$$' ./internal/harness

# Matches every scored AWS truth row with SimpleChange's row for the same
# event and entity, compares verb, paths and ops, prints the per-call table
# and fails on any difference. Appends one record to out/truth-sweep.jsonl.
harness-sweep:
	SIMPLE_EVENTS_BIN=$(if $(SIMPLE_EVENTS_BIN),$(abspath $(SIMPLE_EVENTS_BIN))) go test -count=1 -v -run '^TestTruthSweep$$' ./internal/harness

# The harness on every SimpleEvents build it must pass on (the releases in
# SIMPLE_EVENTS_REFS, built from SIMPLE_EVENTS_SRC, plus SIMPLE_EVENTS_BINS).
# See scripts/harness-all.sh.
harness-all:
	bash scripts/harness-all.sh

# Ingest, attribution and Terraform state lookup throughput with telemetry on and off (AGENTS.md: prove the overhead).
bench:
	go test -run '^$$' -bench BenchmarkIngest -benchtime 3s -count 6 ./internal/ingest
	go test -run '^$$' -bench BenchmarkAttribute -benchtime 3s -count 6 ./internal/attrib
	go test -run '^$$' -bench BenchmarkLookup -benchtime 1s -count 6 ./internal/tfstate
	go test -run '^$$' -bench BenchmarkSaveCursor -benchtime 2s -count 6 ./internal/pgstore # skipped without SIMPLE_CHANGE_TEST_DATABASE_URL
