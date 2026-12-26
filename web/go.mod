// This file keeps the Go tools out of web/: some npm packages in
// node_modules ship .go files, which `go vet ./...` and `go test ./...` from
// the repository root would otherwise try to build. web/ holds no Go code.
module github.com/LuD1161/SimpleChange/web

go 1.25
