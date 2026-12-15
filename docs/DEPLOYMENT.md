# Deployment

## Docker, recommended
Use `compose.yaml` from the repo. Service `tail-pep`, image `ghcr.io/origamiofficial/tail-pep:latest`, host networking, restart unless-stopped, read-only, cap_drop ALL, cap_add NET_ADMIN and NET_RAW, no-new-privileges, tmpfs `/run/tail-pep` and `/tmp`, stop grace 30s, json-file log rotation, limits 1 CPU, 256M memory, 128 pids.

Docker Hub mirror with identical digest: `docker.io/rlabinc/tail-pep:latest`. Pin a release for reproducibility, for example `v0.2.1` or `0.2.1`. No sha tags are published.

Supported platforms, all 8 Alpine 3.25 architectures: linux/386, linux/amd64, linux/arm/v6, linux/arm/v7, linux/arm64, linux/ppc64le, linux/riscv64, linux/s390x. Runtime is Alpine 3.25.0 with iptables, iptables-legacy, iproute2 and ca-certificates, no bash. Binary is static musl, renamed `tail-pep` in the image.

## Docker run
See README for the full `docker run` command with the same hardening flags. Do not use bridge networking, Tail-PEP must see host `tailscale0` and install host rules. Rootless and user namespace remap will not work for this use.

## systemd native
Binary name in source builds is `tailscale-splitter`. Units in `systemd/`: `tailscale-splitter.service`, `tailscale-splitter-health.service`, `tailscale-splitter-health.timer`, plus sysusers and tmpfiles files. Deployment config in `deploy/splitter.conf`, CIDR list in `deploy/netflix-cidrs.txt`.
```bash
cargo build --release
sudo systemctl enable --now tailscale-splitter
sudo systemctl status tailscale-splitter
```
Native install needs root, host networking, iptables, and careful file placement and permissions. Docker is the supported easy path.

## Upgrades and rollback
```bash
docker compose pull
docker compose up -d
```
Rollback by pinning the previous release tag in compose, then `docker compose up -d`. Fail-open teardown on stop removes rules, so a bad upgrade degrades to normal forwarding once stopped.

## Operations
- Logs: `docker compose logs -f tail-pep`, debug log to stdout by default.
- Health: container HEALTHCHECK runs entrypoint health every 30s.
- Metrics: tailnet address port 12346 path `/metrics`, never public.
- Firewall managers that flush rules will break Tail-PEP. Exclude TS_PEP chains or reapply after flush.
