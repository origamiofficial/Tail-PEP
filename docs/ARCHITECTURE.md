# Architecture

Tail-PEP is a transparent TCP Performance Enhancing Proxy for a Tailscale exit node. It runs on the exit node host, not on clients.

## Data path
1. Client traffic arrives on `tailscale0` for a public destination on TCP 80 or 443.
2. iptables `TS_PEP` chain in nat PREROUTING redirects it to the splitter listener, default port 12345 on the tailnet IPv4 address.
3. The splitter reads the original destination with `SO_ORIGINAL_DST`, applies source and destination guards, then opens a second TCP connection to the origin.
4. Client leg uses BBR when available. Origin leg is short and local to the exit node.
5. Bytes move with Linux `splice` zero-copy where possible, with copy fallback in `src/relay.rs` and `src/splice_relay.rs`.
6. Half-close, reset, idle timeout, first-data timeout, connection caps and accept rate limits are enforced per connection.

## Supporting rules
- `TS_PEP_QUIC`: drops UDP 443 so browsers fall back to TCP TLS.
- `TS_PEP_DNS`: redirects DNS, with MagicDNS exemption handled in rules planning.
- Netflix scoping is off by default. ISP embedded caches sit outside Netflix ASN space, so scoping would miss real streaming traffic.
- Fail-open: health checks and shutdown teardown remove rules, traffic returns to normal exit node forwarding.

## Code map
- `src/main.rs`: CLI, serve, rules, health, check-config, version, asn-refresh, failover.
- `src/proxy.rs`: accept loop and connection handling.
- `src/guard.rs`: source, destination, port, cap and rate guards.
- `src/rules.rs`: iptables and ip6tables plans, setup, teardown, status, dry-run.
- `src/sni.rs`: TLS SNI classification counting only, hostnames never logged.
- `src/telemetry.rs`: Prometheus style metrics on tailnet address, default port 12346, path `/metrics`.
- `src/health.rs`: listener, rules and BBR checks, fail-open teardown.
- `src/config/`: strict KEY=VALUE parser, types and validation. Config is never evaluated as shell.
- `docker/entrypoint.sh`: waits for tailscale0, detects CGNAT IPv4, renders runtime config, selects iptables nft or legacy backend, checks config, pre-cleans rules, sets up rules, serves, tears down on TERM or crash.

## Security model
Host networking, root in container, `NET_ADMIN` and `NET_RAW` only, all other capabilities dropped, read-only filesystem, no-new-privileges, tmpfs runtime dirs. No TLS interception, no payload logging, no SNI hostname logging, telemetry binds tailnet address only.
