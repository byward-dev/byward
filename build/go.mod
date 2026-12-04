// build/ holds generated files and the test lanes' npm trees, some of which ship Go files.
// This go.mod makes build/ a module of its own, so the repository's ./... (go vet, go test,
// golangci-lint, govulncheck, go-licenses) never reaches them (#780).
module byward.invalid/build
