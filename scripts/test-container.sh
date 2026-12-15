#!/usr/bin/env bash
# Usage: test-container.sh IMAGE [PLATFORM] [EXPECTED_VERSION]
set -euo pipefail
IMAGE="${1:?image required}"
PLATFORM="${2:-linux/amd64}"
EXPECTED="${3:-}"
run() { docker run --rm --platform "$PLATFORM" --entrypoint /usr/local/bin/tail-pep "$IMAGE" "$@"; }
echo "== container $IMAGE $PLATFORM =="
version_out=$(run version)
echo "$version_out"
if [[ -n "$EXPECTED" ]]; then
  [[ "$version_out" == *"$EXPECTED"* ]] || { echo "version mismatch: expected $EXPECTED" >&2; exit 1; }
fi
run --config /etc/tail-pep/config.env.example check-config
run --config /etc/tail-pep/config.env.example rules dry-run setup >/dev/null
run --config /etc/tail-pep/config.env.example rules dry-run teardown >/dev/null
run --config /etc/tail-pep/config.env.example health --dry-run >/dev/null
docker run --rm --platform "$PLATFORM" --entrypoint /bin/sh "$IMAGE" -c '
  set -eu
  test -x /usr/local/bin/tail-pep
  test -x /usr/local/bin/entrypoint.sh
  test -f /etc/tail-pep/config.env.example
  test -f /etc/tail-pep/netflix-cidrs.txt.default
  test ! -e /bin/bash
  command -v iptables-nft >/dev/null
  command -v ip6tables-nft >/dev/null
  command -v iptables-legacy >/dev/null
  command -v ip6tables-legacy >/dev/null
  command -v ip >/dev/null
  command -v ca-certificates >/dev/null 2>&1 || test -f /etc/ssl/certs/ca-certificates.crt
'
# Invalid config must fail closed at check-config, never start serving.
if docker run --rm --platform "$PLATFORM" --entrypoint /bin/sh "$IMAGE" -c 'printf "BIND_IPV4=not-an-ip\n" > /tmp/bad.env; /usr/local/bin/tail-pep --config /tmp/bad.env check-config' >/dev/null 2>&1; then
  echo "invalid config was accepted" >&2; exit 1
fi
echo "container tests passed: $IMAGE $PLATFORM"
