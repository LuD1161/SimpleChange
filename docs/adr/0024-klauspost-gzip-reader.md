# ADR 0024: Evaluate a faster gzip reader

- Status: accepted; owner approved the dependency on 2027-01-02
- Date: 2027-01-02

## Context

Round-7 feedback measured gzip and record splitting on 110 CloudTrail files. The gzip-only sample reported 0.74 s with the standard library and 0.31 s with `klauspost/compress/gzip`; total ingest CPU changed from about 4.1 s to 3.8 s in the test build. That is an observed sample, not a general production result.

A separate comparison uses a deterministic synthetic fixture and checks that both readers return identical bytes. The exact command, fixture, machine, and raw output are in [gzip-reader-eval.txt](../benchmarks/gzip-reader-eval.txt); the benchmark is in `internal/source/gzip_test.go`. Its median was 45.80 ms for the standard reader and 30.29 ms for klauspost, including the same SHA-256 output check. This test is not an end-to-end ingest benchmark.

## Options

1. Keep `compress/gzip`. It adds no dependency and is the smallest maintenance surface.
2. Use `github.com/klauspost/compress/gzip`. It may reduce CPU in gzip-heavy ingest, at the cost of a direct dependency and its update and license review.

## Decision

Use `github.com/klauspost/compress/gzip` in `internal/source/source.go`. Owner approval was recorded in the 7.6 task thread before the dependency was added. The dependency is Apache-2.0 licensed, matching the project license. Keep the standard-library comparison benchmark and output-equality test so future upgrades can be checked. Run `go mod tidy` and the full project gates.
