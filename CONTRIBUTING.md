# Contributing

## Review rule

- **Two-agent review per commit.** Each task ends in exactly one commit. Before that commit lands:
  - two fresh reviewer agents read the staged diff independently: a **security reviewer** (crypto misuse, secret handling, trust boundaries, dependency changes) and a **correctness reviewer** (logic, tests, error handling, spec conformance);
  - both must approve, and every finding is fixed and re-reviewed;
  - safety findings beat UX findings;
  - the commit message ends with `Reviewed-by: security-review-agent` and `Reviewed-by: correctness-review-agent`, then the session attribution trailers.

## Build and test

The toolchain is pinned in `rust-toolchain.toml`. These checks run in CI
and must pass before a commit:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo build --release --locked -p mpass
cargo deny --all-features check   # install once: cargo install cargo-deny --locked --version 0.22.3
```

Build with `cargo build --workspace`. The terminal client binary is `mpass`.
The `test-util` feature weakens security parameters for tests; never enable it
in a production build. Release builds with it fail to compile.

## Dependencies

Permissive licenses only (see `deny.toml`). Never copy code from Proton (GPL-3).
Declare versions in `[workspace.dependencies]` and commit `Cargo.lock`.
