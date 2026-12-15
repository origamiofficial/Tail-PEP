# Getting started

## Requirements
- A Linux host already acting as a Tailscale exit node, with `tailscale0` up.
- Docker with Compose, or systemd for the native path.
- Permission to run a host-network container with `NET_ADMIN` and `NET_RAW`.
- Kernel BBR available for full benefit. Check: `sysctl net.ipv4.tcp_available_congestion_control`. Tail-PEP warns and continues without BBR.
- A direct Tailscale path for full speed. DERP relay caps throughput near 15 Mbps regardless of Tail-PEP.

## Docker Compose, recommended
```bash
curl -O https://raw.githubusercontent.com/origamiofficial/Tail-PEP/main/compose.yaml
docker compose pull
docker compose up -d
docker compose logs -f tail-pep
docker compose ps
```
Zero-config default: entrypoint waits for `tailscale0`, auto-detects its IPv4, renders config, installs rules, starts splitting TCP 80 and 443.

Images, identical multi-arch manifest on both registries:
- `ghcr.io/origamiofficial/tail-pep:latest`
- `docker.io/rlabinc/tail-pep:latest`
- Release tags for example `v0.2.1` and `0.2.1`, plus `latest`. No sha tags.
- Architectures: linux/386, linux/amd64, linux/arm/v6, linux/arm/v7, linux/arm64, linux/ppc64le, linux/riscv64, linux/s390x.

## Verify
Select the exit node on a client, then test streaming or a large download twice. First test after reboot or long idle may run over DERP while direct path establishes. Judge from the second test.
```bash
tailscale status
tailscale ping <exit-node-name>
docker compose logs tail-pep
```

## Stop and fail-open
```bash
docker compose down
```
Rules are removed and normal exit node forwarding resumes.

## Next
Configuration in [CONFIGURATION.md](CONFIGURATION.md), deployment options in [DEPLOYMENT.md](DEPLOYMENT.md), troubleshooting in the README.
