# Contributing

## Review rule

- **Two-agent review per commit.** This holds for documents as well as code. Before a commit lands:
  - two fresh reviewer agents read the staged diff independently: a **security reviewer** (crypto misuse, secret handling, trust boundaries, dependency changes) and a **correctness reviewer** (logic, tests, error handling, spec conformance);
  - both must approve, and every finding is fixed and re-reviewed;
  - safety findings beat UX findings;
  - the commit message ends with `Reviewed-by: security-review-agent` and `Reviewed-by: correctness-review-agent`, then the session attribution trailers.

## Build and test

You need Rust through `rustup`, which reads the version from
`rust-toolchain.toml`, and a C compiler, because SQLite is built from source.
These checks run in CI and must pass before a commit:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo build --release --locked -p mpass
cargo deny --all-features check   # install once: cargo install cargo-deny --locked --version 0.22.3
```

CI also runs the tests that need a clipboard (`cargo test -p mpass --test e2e --
--ignored`), on X11 and on Wayland, and those that need root to lock memory; see
`.github/workflows/ci.yml`.

Build with `cargo build --workspace`. The terminal client binary is `mpass`.
The `test-util` feature is for tests only: it lets secrets be compared in a way that
is not constant in time. Never enable it in a production build. Release builds with it fail to compile.

## Dependencies

Permissive licenses only (see `deny.toml`). The project itself is
GPL-3.0-only, and so is whatever you contribute. Never copy code from Proton: this is
our own implementation, and theirs has other copyright holders.
Declare versions in `[workspace.dependencies]` and commit `Cargo.lock`.
