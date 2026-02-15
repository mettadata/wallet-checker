# wallet-checker justfile

# Default recipe: list available commands
default:
    @just --list

# Build the project
build:
    cargo build

# Build release binary
release:
    cargo build --release

# Run all tests
test:
    cargo test

# Run tests with output
test-verbose:
    cargo test -- --nocapture

# Check for compiler warnings
check:
    cargo clippy -- -W warnings

# Format code
fmt:
    cargo fmt

# Run a scan using the standard BIP-39 test mnemonic (all-zero entropy)
test-scan:
    echo "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" | cargo run -- scan --stdin

# Run a scan on specific chains using the test mnemonic
test-scan-chains chains:
    echo "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" | cargo run -- scan --stdin --chains {{chains}}

# Run a scan with JSON output using the test mnemonic
test-scan-json:
    echo "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" | cargo run -- scan --stdin --json

# View scan history
history:
    cargo run -- history

# Show details of a specific scan
show scan_id:
    cargo run -- show {{scan_id}}

test-results:
  

# Display detailed results from the latest scan (or a specific scan)
results scan_id="":
    @if [ -z "{{scan_id}}" ]; then cargo run -- results; else cargo run -- results {{scan_id}}; fi

# Display results as JSON
results-json scan_id="":
    @if [ -z "{{scan_id}}" ]; then cargo run -- results --json; else cargo run -- results {{scan_id}} --json; fi

# Run test coverage (requires cargo-tarpaulin)
coverage:
    cargo tarpaulin --skip-clean
