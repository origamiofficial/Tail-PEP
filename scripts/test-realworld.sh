#!/usr/bin/env bash
# Real-world exit-node simulation on a Linux runner/host with sudo.
# Usage: test-realworld.sh IMAGE [EXPECTED_VERSION]
set -euo pipefail
IMAGE="${1:?image required}"
EXPECTED="${2:-}"
NAME="tail-pep-realworld-test"
IFACE="${TAIL_PEP_TEST_IFACE:-tailscale0}"
ADDR="${TAIL_PEP_TEST_ADDR:-100.64.0.1}"
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  sudo ip link del "$IFACE" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
sudo modprobe dummy 2>/dev/null || true
sudo ip link add "$IFACE" type dummy
sudo ip addr add "${ADDR}/32" dev "$IFACE"
sudo ip link set "$IFACE" up
docker run -d --name "$NAME" --network host --read-only \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
  --security-opt no-new-privileges:true \
  --tmpfs /run/tail-pep:rw,nosuid,nodev,size=16m,mode=0755 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  "$IMAGE" >/dev/null
for _ in $(seq 1 60); do
  if curl -fsS "http://${ADDR}:12346/metrics" >/tmp/tail-pep-metrics.txt 2>/dev/null; then break; fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || echo false)" != "true" ]]; then
    docker logs "$NAME" >&2 || true; echo "container exited early" >&2; exit 1
  fi
  sleep 1
done
curl -fsS "http://${ADDR}:12346/metrics" >/tmp/tail-pep-metrics.txt
grep -qi 'tail\|splitter\|accepted\|bytes' /tmp/tail-pep-metrics.txt
docker logs "$NAME" 2>&1 | tee /tmp/tail-pep-realworld.log >/dev/null
grep -q "detected $IFACE IPv4: $ADDR" /tmp/tail-pep-realworld.log
# Rules must exist while serving: NAT redirect, QUIC block, DNS redirect chains.
sudo iptables -t nat -S | grep -qi 'TS_PEP'
sudo iptables -t filter -S | grep -qi 'TS_PEP_QUIC'
sudo iptables -t nat -S | grep -qi 'TS_PEP_DNS'
# Proxy and telemetry listeners must be bound on the tailnet address only.
ss -ltn | grep -q "${ADDR}:12345"
ss -ltn | grep -q "${ADDR}:12346"
if [[ -n "$EXPECTED" ]]; then
  docker exec "$NAME" /usr/local/bin/tail-pep version | grep -q "$EXPECTED"
fi
# Restart survival: rules must not duplicate.
docker restart "$NAME" >/dev/null
for _ in $(seq 1 60); do curl -fsS "http://${ADDR}:12346/metrics" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "http://${ADDR}:12346/metrics" >/dev/null
jump_count=$(sudo iptables -t nat -S PREROUTING | grep -cE '(^|[[:space:]])-j TS_PEP([[:space:]]|$)' || true)
[[ "$jump_count" -eq 1 ]] || { echo "expected 1 -j TS_PEP jump after restart, got: $jump_count" >&2; exit 1; }
# Graceful stop must fail open: chains removed.
docker stop -t 30 "$NAME" >/dev/null
sleep 2
if sudo iptables -t nat -S 2>/dev/null | grep -qi '^-N TS_PEP'; then
  echo "TS_PEP chain remained after stop, fail-open broken" >&2; exit 1
fi
echo "real-world tests passed: $IMAGE"
