# Tail-PEP

[![CI](https://github.com/origamiofficial/Tail-PEP/actions/workflows/ci.yml/badge.svg)](https://github.com/origamiofficial/Tail-PEP/actions/workflows/ci.yml)
[![Release](https://github.com/origamiofficial/Tail-PEP/actions/workflows/release.yml/badge.svg)](https://github.com/origamiofficial/Tail-PEP/actions/workflows/release.yml)
[![Docker Pulls](https://img.shields.io/docker/pulls/rlabinc/tail-pep)](https://hub.docker.com/r/rlabinc/tail-pep)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#license)

Make distant Tailscale exit nodes fast for streaming and downloads.

Tail-PEP is a TCP Performance Enhancing Proxy (PEP) written in Rust. It splits TCP connections at a Tailscale exit node and uses BBR congestion control with `splice` zero-copy forwarding to keep throughput high over high-latency, lossy links.

> Disclaimer: Tail-PEP is an independent open-source project. It is not affiliated with, endorsed by, or sponsored by Tailscale Inc. or Netflix, Inc.

## Why it exists

Normally, a Tailscale exit node forwards packets at Layer 3. That works fine nearby, but over a long, lossy path, standard loss-based TCP congestion control collapses: a small amount of packet loss at high round-trip time causes the sender to slash its window, and throughput falls far below what the link can actually carry. Streaming and large downloads suffer the most.

Tail-PEP breaks that long loop into two shorter, better-behaved segments so your exit node can deliver the speed the underlying connection is capable of.

### Measured example (single setup, not a guarantee)

| Metric | Direct Tailscale exit node | With Tail-PEP |
| --- | --- | --- |
| Netflix stream (TV) | about 3 Mbps | 47-55 Mbps |
| Parallel download aggregate | n/a | up to about 92 Mbps |
| Memory footprint | n/a | about 5 MB |

Your results will depend on distance, link quality, hardware, and whether your Tailscale path is direct or relayed.

## Quickstart (Docker Compose)

Tail-PEP runs on the same host as your Tailscale exit node, with host networking and the `NET_ADMIN` and `NET_RAW` capabilities. The container filesystem is read-only. Published as a multi-arch image for `linux/amd64`, `linux/arm64`, `linux/arm/v7`, `linux/arm/v6`, `linux/386`, `linux/ppc64le`, `linux/riscv64`, and `linux/s390x`. All 8 Alpine 3.25 architectures.

```bash
curl -O https://raw.githubusercontent.com/origamiofficial/Tail-PEP/main/compose.yaml
docker compose pull
docker compose up -d
docker compose logs -f tail-pep
```

That is it. Tail-PEP is zero-config by default: it waits for `tailscale0`, auto-detects its IPv4 address, renders its config, installs its rules, and starts splitting eligible TCP traffic.

## Docker run

```bash
docker run -d \
  --name tail-pep \
  --restart unless-stopped \
  --network host \
  --read-only \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --cap-add NET_RAW \
  --security-opt no-new-privileges:true \
  --tmpfs /run/tail-pep:rw,nosuid,nodev,size=16m,mode=0755 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --stop-timeout 30 \
  ghcr.io/origamiofficial/tail-pep:latest
```

Also on Docker Hub with the identical multi-arch manifest:

```bash
docker pull docker.io/rlabinc/tail-pep:latest
```

## Configuration

Zero-config is the default. To customize, extract the example config from the image, edit it, and mount it at `/etc/tail-pep/config.env`:

```bash
docker run --rm --entrypoint cat ghcr.io/origamiofficial/tail-pep:latest \
  /etc/tail-pep/config.env.example > ./config.env
```

Then uncomment the `volumes:` section in `compose.yaml` and recreate the container. Create `./config.env` as a regular file first, or Docker will create a directory in its place.

Common settings can also be overridden with environment variables, for example `TAIL_PEP_BIND_IPV4` to pin the bind address instead of auto-detecting it, `TAIL_PEP_NETFLIX_SCOPING_ENABLED`, `TAIL_PEP_QUIC_BLOCK_ENABLED`, `TAIL_PEP_DNS_REDIRECT_ENABLED`, and `TAIL_PEP_LOG_LEVEL`. See `config.env.example` for the full list and defaults.

## systemd alternative

Docker is the recommended path, but Tail-PEP can also run directly on the host under systemd. The Rust binary is named `tailscale-splitter` in source and build outputs; inside the Docker image it is renamed to `tail-pep`. Unit files live in `systemd/` and deployment files in `deploy/`.

```bash
cargo build --release
sudo systemctl enable --now tailscale-splitter
sudo systemctl status tailscale-splitter
```

Running under systemd requires the same privileges as the container: root and host networking, since Tail-PEP installs firewall rules.

## How it works

1. Without Tail-PEP, one end-to-end TCP connection spans the entire high-RTT, lossy path, and loss-based congestion control collapses throughput.
2. Tail-PEP terminates eligible TCP connections (ports 80 and 443) at the exit node. The client leg, which crosses the difficult long-distance link, is paced with BBR congestion control. The origin leg to the destination server is short and clean.
3. Data moves between the two legs with the Linux `splice` system call, avoiding copies through userspace buffers. This keeps CPU use and memory low.
4. QUIC over UDP 443 is blocked so clients fall back to TCP over TLS, which the splitter can optimize.
5. DNS queries are redirected so name resolution follows the intended path.
6. Fail-open teardown: if Tail-PEP stops, its rules are removed and traffic reverts to normal exit node forwarding. A failure degrades performance; it does not black-hole your connection.

Netflix scoping is off by default. Netflix serves much of its content from ISP-embedded caches outside Netflix's own ASN, so ASN-based scoping would miss a large share of real streaming traffic. Splitting all eligible TCP 80/443 traffic is simpler and more reliable.

## Security and privacy

- Tail-PEP requires root-equivalent access, host networking, and `NET_ADMIN` plus `NET_RAW`. It installs firewall rules on the exit node host. Only run it on a host you control and trust.
- The Docker image runs with a read-only filesystem, all capabilities dropped except the two above, and no-new-privileges.
- TLS SNI is inspected only to count connections by service. Hostnames are never logged.
- Telemetry binds to the tailnet address only. Nothing is sent to third parties.
- No TLS interception. Tail-PEP splits TCP; it does not terminate TLS or decrypt traffic.

## Limitations

- TCP only. UDP traffic is not accelerated, and QUIC on UDP 443 is blocked to force TCP fallback.
- Breaks end-to-end TCP semantics. Acknowledgments no longer mean the final destination received the data. This is inherent to any PEP.
- Root and host networking required. There is no unprivileged mode.
- DERP relay cap: if Tailscale falls back to a DERP relay, throughput is capped at roughly 15 Mbps regardless of Tail-PEP.
- Upload is not improved much. The optimization targets download-heavy streaming and transfers.
- IPv6 is off by default.

## Troubleshooting

### Speeds stuck around 15 Mbps

This is the classic sign of a DERP relay connection. Check your Tailscale path:

```bash
tailscale status
tailscale ping <exit-node-name>
```

Look for a direct connection rather than `via DERP`. If you are relayed, work on NAT traversal: UDP port forwarding, UPnP or NAT-PMP, symmetric NAT or CGNAT checks, and firewall rules for Tailscale UDP traffic. Once the path is direct, Tail-PEP can do its job. The first test after a reboot or long idle may run over DERP while the direct path establishes, so judge speed from the second test.

### No improvement at all

- Confirm the exit node is selected on your client and traffic flows through it.
- Check the container is healthy: `docker compose ps` and `docker compose logs -f tail-pep`.
- Verify the host kernel offers BBR: `sysctl net.ipv4.tcp_available_congestion_control`. Tail-PEP warns and continues without it, with less benefit.
- Make sure no other firewall manager flushes Tail-PEP rules after startup.

### A service broke after enabling Tail-PEP

Some applications dislike QUIC being blocked or TCP being split. Stop Tail-PEP to confirm; fail-open teardown restores normal forwarding:

```bash
docker compose down
```

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
./scripts/check-sanitize.sh
docker buildx build --platform linux/386,linux/amd64,linux/arm/v6,linux/arm/v7,linux/arm64,linux/ppc64le,linux/riscv64,linux/s390x .
```

## Documentation

- [Getting started](docs/GETTING-STARTED.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Configuration](docs/CONFIGURATION.md)
- [Deployment](docs/DEPLOYMENT.md)
- [Development](docs/DEVELOPMENT.md)
- [Testing](docs/TESTING.md)
- [Contributing](CONTRIBUTING.md)

Image tags are the release version, for example `v0.2.1` and `0.2.1`, plus `latest`. No sha tags are published.

## License

MIT. See [LICENSE](LICENSE) for the full text.
