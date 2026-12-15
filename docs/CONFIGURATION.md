# Configuration

Zero-config is the default in Docker. Customize only when needed.

## Custom config file
```bash
docker run --rm --entrypoint cat ghcr.io/origamiofficial/tail-pep:latest /etc/tail-pep/config.env.example > ./config.env
```
Edit `./config.env`, create it as a regular file first, then uncomment in `compose.yaml`:
```yaml
volumes:
  - ./config.env:/etc/tail-pep/config.env:ro
```
Recreate: `docker compose up -d --force-recreate`.

Format is strict `KEY=VALUE`, one per line. Unknown keys, duplicates, quoted values, inline comments and shell metacharacters are rejected by `check-config`. Config is never evaluated as shell.

## Environment overrides
Entrypoint overrides include `TAIL_PEP_BIND_IPV4`, `TAIL_PEP_TELEMETRY_BIND_IPV4`, `TAIL_PEP_BIND_PORT`, `TAIL_PEP_IPV6_ENABLED`, `TAIL_PEP_NETFLIX_SCOPING_ENABLED`, `TAIL_PEP_QUIC_BLOCK_ENABLED`, `TAIL_PEP_DNS_REDIRECT_ENABLED`, `TAIL_PEP_DNS_RESOLVER_IPV4`, `TAIL_PEP_LOG_LEVEL`, `TAIL_PEP_DEBUG_LOG_PATH`, `TAIL_PEP_TELEMETRY_ENABLED`, `TAIL_PEP_SOURCE_ALLOWLIST`, `TAIL_PEP_TAILSCALE_INTERFACE`, `TAIL_PEP_WAIT_TIMEOUT_SEC`, `TAIL_PEP_IPTABLES_BACKEND` with values auto, nft or legacy.

## Key defaults from config.env.example
| Key | Default | Meaning |
| --- | --- | --- |
| TAILSCALE_INTERFACE | tailscale0 | Interface to detect and redirect from |
| BIND_PORT | 12345 | Splitter listener port |
| ALLOWED_DEST_PORTS | 80,443 | Destination ports eligible for splitting |
| DEST_REQUIRE_PUBLIC_GLOBAL | true | Reject non-public destinations |
| NETFLIX_SCOPING_ENABLED | false | Split all eligible TCP, recommended |
| QUIC_BLOCK_ENABLED | true | Drop UDP 443, force TCP fallback |
| DNS_REDIRECT_ENABLED | true | Redirect DNS with MagicDNS exemption |
| CONNECT_TIMEOUT_SEC | 10 | Origin connect timeout |
| FIRST_DATA_TIMEOUT_SEC | 30 | First data timeout |
| IDLE_TIMEOUT_SEC | 900 | Idle connection timeout |
| MAX_CONNECTIONS_GLOBAL | 512 | Global cap |
| MAX_CONNECTIONS_PER_SOURCE | 128 | Per-source cap |
| TCP_CONGESTION_ALGO | bbr | Client leg congestion control |
| BBR_REQUIRE_STARTUP_PROBE | false | Warn and continue if BBR missing |
| TCP_USER_TIMEOUT_MS | 0 | Disabled, shipped tuning at zero |
| CLIENT_MAX_PACING_RATE_BYTES_PER_SEC | 0 | Disabled |
| TCP_NOTSENT_LOWAT_BYTES | 0 | Disabled |
| SPLICE_ENABLED | true | Zero-copy data path |
| DEBUG_LOG_PATH | stdout | Container friendly logging |
| TELEMETRY_ENABLED | true | Metrics endpoint |
| TELEMETRY_PORT | 12346 | Metrics port, tailnet bind only |
| FAIL_MODE | fail-open | Remove rules on failure |
| IPTABLES_CHAIN_NAME | TS_PEP | Base chain name |

Full list and comments are in `config.env.example` in the repo and at `/etc/tail-pep/config.env.example` in the image.

## Validate
```bash
docker run --rm ghcr.io/origamiofficial/tail-pep:latest check-config
docker run --rm ghcr.io/origamiofficial/tail-pep:latest rules dry-run setup
docker run --rm ghcr.io/origamiofficial/tail-pep:latest health --dry-run
docker run --rm ghcr.io/origamiofficial/tail-pep:latest version
```
