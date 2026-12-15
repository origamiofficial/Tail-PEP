# Development

## Stack
Rust edition 2024, rust-version 1.85, package `tailscale-splitter`. Dependencies: tokio, socket2, rustix, libc, ipnet, rustls. Release profile opt-level 3, fat LTO, codegen-units 1, panic abort, strip.

## Local checks
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo test --locked --release
bash scripts/version-bump.sh --self-test
bash scripts/check-sanitize.sh
sh -n docker/entrypoint.sh
shellcheck -s sh docker/entrypoint.sh
shellcheck scripts/version-bump.sh scripts/test-container.sh scripts/test-realworld.sh
```

## Docker build
```bash
docker buildx build --platform linux/386,linux/amd64,linux/arm/v6,linux/arm/v7,linux/arm64,linux/ppc64le,linux/riscv64,linux/s390x .
```
Dockerfile uses cargo-chef and cargo-zigbuild on the build platform, static musl targets, s390x build-std path, Alpine 3.25.0 runtime. Verify binary has no INTERP segment, Dockerfile already fails the build if dynamically linked.

## Workflows
- `.github/workflows/ci.yml`: push and pull request to main, reusable workflow_call, ubuntu-latest only. Jobs rust, lint, container matrix all 8 platforms, realworld amd64, gate.
- `.github/workflows/release.yml`: test-gated publish. Full CI first, version compute, per-arch build and container tests before push, real-world test on amd64, push by digest to GHCR, merge manifest to GHCR and Docker Hub with tags VERSION, vVERSION and latest, verify 8 platforms and identical digest, pull and retest published images, create GitHub Release.
- Versioning: X unbounded, Y and Z single digit, no release in 24 hours increments Y and resets Z, release within 24 hours increments Z as hotfix, overflow cascades. Script `scripts/version-bump.sh`.
- No sha image tags. Only test-passed images publish.

## Rules for changes
- No personal identifiers, hostnames, tailnet addresses or private paths in public files. Sanitize check must pass.
- Keep fail-open behaviour, guards, and no hostname logging.
- Shell is POSIX sh in entrypoint, bash in scripts. Shellcheck clean.
- Update docs and config example together when behaviour changes.
