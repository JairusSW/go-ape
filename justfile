set shell := ["sh", "-cu"]

# Show available recipes
default:
    @just --list

# Build the go-ape CLI binary
build out="go-ape":
    go build -o {{out}} ./cmd/go-ape

# Build and install the local go-ape CLI into ~/.go-ape/bin (plus PATH & host fast-loader)
install-local *args:
    go run ./cmd/go-ape install {{args}}

# Run go vet across the repo and corpora
vet:
    go vet ./...
    cd corpora && go vet ./...

# Run unit & integration tests with race detector
test *args:
    go test -race -v {{args}} ./...

# Run the full 343-program APE corpora test suite (build, verify, execute)
corpora *args:
    cd corpora && go test -v -timeout 30m {{args}} .

# Run a filtered subset of corpora programs (regex, e.g. just corpora-filter concurrency/)
corpora-filter pattern:
    cd corpora && CORPORA_FILTER='{{pattern}}' go test -v -timeout 30m .

# List all corpus programs and total count
corpora-list:
    @find corpora -name main.go | sed 's|^corpora/||;s|/main.go$||' | sort
    @echo "---"
    @echo "Total: $(find corpora -name main.go | wc -l | tr -d ' ') programs"

# Rebuild all 21 embedded native C fast-loaders (requires clang, lld, lld-link, lipo, codesign)
loaders:
    make -C loader clean all
    ls -lh ape/loaders/

# Format all Go source files
fmt:
    gofmt -w .

# Run full local CI (vet + test + corpora)
ci: vet test corpora

# Remove temporary build outputs
clean:
    rm -f go-ape go-ape.exe *.com
    make -C loader clean
