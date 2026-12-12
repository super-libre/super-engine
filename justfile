# Windows runs each recipe with cmd.exe, so `just` needs no POSIX shell
# there. Every recipe is a plain cargo command, which reads the same to both.
set windows-shell := ["cmd.exe", "/c"]

# Clippy over the whole workspace, every feature on, then the daemon with
# only `subprocess`, which proves that build needs no `wasm`
check *args:
    cargo clippy --all-features --workspace {{ args }} -- -W clippy::pedantic -D warnings -D unused_must_use
    cargo clippy -p super-engine-daemon --no-default-features --features subprocess -- -W clippy::pedantic -D warnings -D unused_must_use

# Check formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Apply rustfmt to the whole workspace
fmt:
    cargo fmt --all

# Run the test suite, every feature on. Usage: just test [--verbose]
test *args:
    cargo test --workspace --all-features {{ args }}

# Run doctests
doctest *args:
    cargo test --workspace --all-features --doc {{ args }}

# Full local CI gate: format, lint, tests. `test` runs the doctests too.
ci: fmt-check check test

# Remove build artifacts
clean:
    cargo clean
