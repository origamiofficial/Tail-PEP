# Testing

## Rust tests
```bash
cargo test --locked
cargo test --locked --release
```
Unit tests in `src/`, integration tests in `tests/config_tests.rs` and `tests/e2e_cli.rs`. Coverage areas include config parsing and validation, guards, SNI classification, splice relay, rules planning, health, telemetry and CLI.

## Lint gates
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
bash scripts/check-sanitize.sh
bash scripts/version-bump.sh --self-test
shellcheck -s sh docker/entrypoint.sh
shellcheck scripts/*.sh
```
Hadolint runs in CI on the Dockerfile with error threshold.

## Container tests, all architectures
CI builds each platform locally, no push, then runs:
```bash
bash scripts/test-container.sh tail-pep:test-<slug> <platform> [expected-version]
```
Platforms: linux/386, linux/amd64, linux/arm/v6, linux/arm/v7, linux/arm64, linux/ppc64le, linux/riscv64, linux/s390x. Non-amd64 runs under QEMU. Checks version, check-config, rules dry-run setup and teardown, health dry-run, required binaries and files, no bash, invalid config rejection.

## Real-world test, amd64
```bash
bash scripts/test-realworld.sh tail-pep:test-realworld [expected-version]
```
Dummy `tailscale0` with tailnet address, host-network container with NET_ADMIN and NET_RAW, metrics endpoint, TS_PEP, TS_PEP_QUIC and TS_PEP_DNS chains, listeners on tailnet address only, restart duplicate-jump check with exact `-j TS_PEP` count, graceful stop fail-open chain removal.

## Release gate
Release workflow repeats CI, builds all 8 architectures, runs container tests per architecture and real-world test on amd64 before any push. After publish it verifies identical digest and 8 platforms on GHCR and Docker Hub, pulls published `VERSION` and `vVERSION` tags from both registries, retests them, and only then creates the GitHub Release. A failed test means no publish.

## Known gaps
Exhaustive network namespace data-plane suite for TCP split peer IP, bulk integrity, half-close, RST, idle, caps, QUIC and DNS is planned and not yet shipped. Current real-world test proves startup, rules, metrics, restart and fail-open on a dummy interface.
