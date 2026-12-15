# Contributing

Thanks for helping make distant exit nodes fast.

## Before you start
- Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
- Tail-PEP needs root, host networking and firewall rules to run for real. Test on a host you control.
- No personal identifiers, private hostnames, tailnet addresses or private paths in code, tests, docs or issues. Sanitize check enforces this.

## Development flow
1. Fork and branch from main.
2. Make the smallest change that fully solves the problem.
3. Add or update tests for behaviour changes.
4. Update docs and `config.env.example` together when behaviour or config changes.
5. Run the full local gate:
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
bash scripts/check-sanitize.sh
bash scripts/version-bump.sh --self-test
shellcheck -s sh docker/entrypoint.sh
shellcheck scripts/version-bump.sh scripts/test-container.sh scripts/test-realworld.sh
```
6. Open a pull request to main. CI runs rust, lint, container tests on all 8 architectures, and the real-world test on ubuntu-latest.

## Design rules
- Fail-open always. A failure must degrade to normal forwarding, never black-hole traffic.
- No TLS interception, no payload logging, no SNI hostname logging.
- Telemetry binds tailnet address only.
- Strict config parsing, never evaluate config as shell, fixed argv for iptables, no shell command construction from config values.
- Keep the image small, static musl, Alpine runtime, no bash in runtime.
- All 8 architectures must keep building: 386, amd64, arm/v6, arm/v7, arm64, ppc64le, riscv64, s390x.

## Releases
Maintainers only. Releases are automatic and test-gated, version tags only, no sha tags, published to GHCR and Docker Hub with identical digest. Do not hand-edit version numbers in pull requests unless asked, release workflow computes the version.

## Issues
Include platform, architecture, Docker or systemd path, logs with private addresses removed, whether Tailscale path is direct or DERP, and steps to reproduce. Speed reports need direct versus relay status, first test after idle is not representative.
