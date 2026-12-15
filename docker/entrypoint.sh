#!/bin/sh
set -eu
TAIL_PEP_BIN="${TAIL_PEP_BIN:-/usr/local/bin/tail-pep}"
RUN_DIR="${TAIL_PEP_RUN_DIR:-/run/tail-pep}"
BIN_DIR="${RUN_DIR}/bin"
RUNTIME_CONFIG="${RUN_DIR}/config.env"
USER_CONFIG="${TAIL_PEP_USER_CONFIG:-/etc/tail-pep/config.env}"
WAIT_TIMEOUT_SEC="${TAIL_PEP_WAIT_TIMEOUT_SEC:-60}"
IPTABLES_BACKEND_PREF="${TAIL_PEP_IPTABLES_BACKEND:-auto}"
BBR_PROC_PATH="${TAIL_PEP_BBR_PROC_PATH:-/proc/sys/net/ipv4/tcp_available_congestion_control}"
PLACEHOLDER_IPV4="100.64.0.1"
STOP_SIGNAL=""; SERVE_PID=""; RULES_ACTIVE=0; TEARDOWN_DONE=0; DETECTED_IPV4=""; SOURCE_CONFIG=""
log_msg() { _l=$1; shift; printf '%s [tail-pep-entrypoint] [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf unknown-time)" "$_l" "$*"; }
log_info() { log_msg INFO "$@"; }
log_warn() { log_msg WARN "$@"; }
log_err() { log_msg ERROR "$@"; }
on_signal() { STOP_SIGNAL=$1; }
is_cgnat_ipv4() {
    case "$1" in *[!0-9.]*|""|*..*|.*|*.) return 1;; esac
    _o1=${1%%.*}; _r=${1#*.}; [ "$_r" != "$1" ] || return 1
    _o2=${_r%%.*}; _r2=${_r#*.}; [ "$_r2" != "$_r" ] || return 1
    _o3=${_r2%%.*}; _o4=${_r2#*.}; [ "$_o4" != "$_r2" ] || return 1
    case "$_o4" in *.*) return 1;; esac
    for _o in "$_o1" "$_o2" "$_o3" "$_o4"; do
        case "$_o" in ""|0[0-9]*) return 1;; esac
        [ "$_o" -le 255 ] || return 1
    done
    [ "$_o1" -eq 100 ] && [ "$_o2" -ge 64 ] && [ "$_o2" -le 127 ]
}
detect_ipv4() {
    _ip=$(ip -4 addr show dev "$1" 2>/dev/null | awk '$1=="inet"{split($2,p,"/");print p[1];exit}' || true)
    if [ -n "$_ip" ] && is_cgnat_ipv4 "$_ip"; then printf '%s\n' "$_ip"; return 0; fi
    return 1
}
wait_for_ipv4() {
    _e=0; log_info "waiting up to $2s for IPv4 in 100.64.0.0/10 on $1"
    while :; do
        [ -z "$STOP_SIGNAL" ] || return 130
        if _d=$(detect_ipv4 "$1"); then DETECTED_IPV4=$_d; log_info "detected $1 IPv4: $DETECTED_IPV4"; return 0; fi
        [ "$_e" -lt "$2" ] || { log_err "timed out waiting for $1"; return 1; }
        sleep 1 & _p=$!; wait "$_p" 2>/dev/null || true; _e=$((_e+1))
    done
}
get_key() { CFG_KEY="$2" awk 'BEGIN{k=ENVIRON["CFG_KEY"]"=";n=length(k)} substr($0,1,n)==k{v=substr($0,n+1);f=1} END{if(f)print v}' "$1"; }
set_key() {
    _sck_tmp="$1.tmp.$$"
    CFG_KEY="$2" CFG_VAL="$3" awk 'BEGIN{k=ENVIRON["CFG_KEY"]"=";v=ENVIRON["CFG_VAL"];n=length(k)} substr($0,1,n)==k{if(!r){print k v;r=1}next} {print} END{if(!r)print k v}' "$1" > "$_sck_tmp" && mv -f "$_sck_tmp" "$1"
}
override() { if [ "$3" = set ]; then set_key "$1" "$2" "$4"; fi; }
resolve_source() {
    if [ -f "$USER_CONFIG" ]; then SOURCE_CONFIG=$USER_CONFIG; return 0; fi
    for _c in "${TAIL_PEP_EXAMPLE_CONFIG:-}" /etc/tail-pep/config.env.example; do
        if [ -n "$_c" ] && [ -f "$_c" ]; then SOURCE_CONFIG=$_c; return 0; fi
    done
    log_err "no config found"; return 1
}
ensure_cidr() {
    _target=$(get_key "$1" NETFLIX_CIDR_FILE)
    [ -n "$_target" ] || { _target=/etc/tail-pep/netflix-cidrs.txt; set_key "$1" NETFLIX_CIDR_FILE "$_target"; }
    [ -f "$_target" ] && return 0
    for _c in "${TAIL_PEP_DEFAULT_CIDR_FILE:-}" /etc/tail-pep/netflix-cidrs.txt.default; do
        if [ -n "$_c" ] && [ -f "$_c" ]; then
            if mkdir -p "$(dirname "$_target")" 2>/dev/null && cp "$_c" "$_target" 2>/dev/null; then return 0; fi
            cp "$_c" "$RUN_DIR/netflix-cidrs.txt"; set_key "$1" NETFLIX_CIDR_FILE "$RUN_DIR/netflix-cidrs.txt"; return 0
        fi
    done
    log_warn "CIDR file $_target missing, no bundled default"
}
render_config() {
    _t="$RUNTIME_CONFIG.render.$$"; cp "$SOURCE_CONFIG" "$_t"
    override "$_t" BIND_PORT "${TAIL_PEP_BIND_PORT+set}" "${TAIL_PEP_BIND_PORT:-}"
    override "$_t" IPV6_ENABLED "${TAIL_PEP_IPV6_ENABLED+set}" "${TAIL_PEP_IPV6_ENABLED:-}"
    override "$_t" NETFLIX_SCOPING_ENABLED "${TAIL_PEP_NETFLIX_SCOPING_ENABLED+set}" "${TAIL_PEP_NETFLIX_SCOPING_ENABLED:-}"
    override "$_t" QUIC_BLOCK_ENABLED "${TAIL_PEP_QUIC_BLOCK_ENABLED+set}" "${TAIL_PEP_QUIC_BLOCK_ENABLED:-}"
    override "$_t" DNS_REDIRECT_ENABLED "${TAIL_PEP_DNS_REDIRECT_ENABLED+set}" "${TAIL_PEP_DNS_REDIRECT_ENABLED:-}"
    override "$_t" DNS_RESOLVER_IPV4 "${TAIL_PEP_DNS_RESOLVER_IPV4+set}" "${TAIL_PEP_DNS_RESOLVER_IPV4:-}"
    override "$_t" LOG_LEVEL "${TAIL_PEP_LOG_LEVEL+set}" "${TAIL_PEP_LOG_LEVEL:-}"
    override "$_t" DEBUG_LOG_PATH "${TAIL_PEP_DEBUG_LOG_PATH+set}" "${TAIL_PEP_DEBUG_LOG_PATH:-}"
    override "$_t" TELEMETRY_ENABLED "${TAIL_PEP_TELEMETRY_ENABLED+set}" "${TAIL_PEP_TELEMETRY_ENABLED:-}"
    override "$_t" SOURCE_ALLOWLIST "${TAIL_PEP_SOURCE_ALLOWLIST+set}" "${TAIL_PEP_SOURCE_ALLOWLIST:-}"
    _bind=$(get_key "$_t" BIND_IPV4); _telem=$(get_key "$_t" TELEMETRY_BIND_IPV4); _eff=$_bind
    if [ -n "${TAIL_PEP_BIND_IPV4:-}" ]; then _eff=$TAIL_PEP_BIND_IPV4; set_key "$_t" BIND_IPV4 "$_eff"
    elif [ -z "$_bind" ] || [ "$_bind" = "$PLACEHOLDER_IPV4" ]; then _eff=$DETECTED_IPV4; set_key "$_t" BIND_IPV4 "$_eff"; fi
    if [ -n "${TAIL_PEP_TELEMETRY_BIND_IPV4:-}" ]; then set_key "$_t" TELEMETRY_BIND_IPV4 "$TAIL_PEP_TELEMETRY_BIND_IPV4"
    elif [ -z "$_telem" ] || [ "$_telem" = "$PLACEHOLDER_IPV4" ]; then set_key "$_t" TELEMETRY_BIND_IPV4 "$_eff"; fi
    _health=$(get_key "$_t" HEALTH_STATE_FILE)
    case "$_health" in ""|/var/log/tail-pep/*) _health="$RUN_DIR/health.state"; set_key "$_t" HEALTH_STATE_FILE "$_health";; esac
    mkdir -p "$(dirname "$_health")"
    _dbg=$(get_key "$_t" DEBUG_LOG_PATH)
    case "$_dbg" in "") set_key "$_t" DEBUG_LOG_PATH stdout;; /var/log/tail-pep/*) set_key "$_t" DEBUG_LOG_PATH "$RUN_DIR/$(basename "$_dbg")";; esac
    _rules=$(get_key "$_t" RULES_SCRIPT_PATH)
    if [ -z "$_rules" ] || [ ! -x "$_rules" ]; then set_key "$_t" RULES_SCRIPT_PATH "$TAIL_PEP_BIN"; fi
    ensure_cidr "$_t"
    chmod 0640 "$_t" 2>/dev/null || true; mv -f "$_t" "$RUNTIME_CONFIG"
    log_info "rendered runtime config at $RUNTIME_CONFIG"
}
find_bin() {
    _f=$(command -v "$1" 2>/dev/null || true)
    case "$_f" in "$BIN_DIR"/*) _f="";; esac
    if [ -n "$_f" ] && [ -x "$_f" ]; then printf '%s\n' "$_f"; return 0; fi
    for _d in /usr/sbin /sbin /usr/bin /bin; do [ -x "$_d/$1" ] && { printf '%s\n' "$_d/$1"; return 0; }; done
    return 1
}
probe() {
    [ -n "$1" ] && [ -x "$1" ] || { printf 'fail 0 0\n'; return 0; }
    _f=$("$1" -w 2 -t filter -S 2>/dev/null) || { printf 'fail 0 0\n'; return 0; }
    _n=$("$1" -w 2 -t nat -S 2>/dev/null) || { printf 'fail 0 0\n'; return 0; }
    printf '%s\n%s\n' "$_f" "$_n" | awk '/^-N ts-/||/^-A [^ ]+ .*ts-/{ts=1} /^-N /||/^-A /{c++} END{printf "ok %d %d\n",ts,c}'
}
select_backend() {
    _nft=$(find_bin iptables-nft || true); _leg=$(find_bin iptables-legacy || true)
    case "$IPTABLES_BACKEND_PREF" in
        nft) _chosen=nft;; legacy) _chosen=legacy;;
        auto)
            _np=$(probe "$_nft"); _lp=$(probe "$_leg")
            log_info "iptables probe nft=($_np) legacy=($_lp)"
            _ns=${_np%% *}; _nr=${_np#* }; _nts=${_nr%% *}; _nc=${_nr#* }
            _ls=${_lp%% *}; _lr=${_lp#* }; _lts=${_lr%% *}; _lc=${_lr#* }
            if [ "$_ns" = ok ] && [ "$_ls" != ok ]; then _chosen=nft
            elif [ "$_ls" = ok ] && [ "$_ns" != ok ]; then _chosen=legacy
            elif [ "$_ns" = ok ] && [ "$_ls" = ok ]; then
                if [ "$_lts" -eq 1 ] && [ "$_nts" -eq 0 ]; then _chosen=legacy
                elif [ "$_lc" -gt "$_nc" ]; then _chosen=legacy
                else _chosen=nft; fi
            else log_err "no working iptables backend; check host network and NET_ADMIN"; return 1; fi;;
        *) log_err "invalid TAIL_PEP_IPTABLES_BACKEND"; return 1;;
    esac
    mkdir -p "$BIN_DIR"
    ln -sf "$(find_bin "iptables-$_chosen")" "$BIN_DIR/iptables"
    _ip6=$(find_bin "ip6tables-$_chosen" || true)
    [ -n "$_ip6" ] && ln -sf "$_ip6" "$BIN_DIR/ip6tables"
    PATH="$BIN_DIR:$PATH"; export PATH
    log_info "selected iptables backend: $_chosen"
}
check_bbr() {
    _a=$(cat "$BBR_PROC_PATH" 2>/dev/null || true)
    case " $_a " in *" bbr "*) log_info "tcp_bbr available";; *) log_warn "tcp_bbr unavailable (available: ${_a:-none}); continuing";; esac
}
teardown() {
    [ "$TEARDOWN_DONE" -eq 0 ] || return 0; TEARDOWN_DONE=1
    [ "$RULES_ACTIVE" -eq 1 ] || return 0
    log_info "fail-open rules teardown"
    "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" rules teardown || log_warn "teardown non-zero"
    RULES_ACTIVE=0
}
stop_serve() {
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null || true
    ( sleep "$2"; kill -KILL "$1" 2>/dev/null || true ) & _k=$!
    _rc=0; wait "$1" 2>/dev/null || _rc=$?
    kill "$_k" 2>/dev/null || true; wait "$_k" 2>/dev/null || true
    return "$_rc"
}
run_lifecycle() {
    [ -x "$TAIL_PEP_BIN" ] || { log_err "binary not executable"; exit 1; }
    trap 'on_signal TERM' TERM; trap 'on_signal INT' INT
    mkdir -p "$RUN_DIR" "$BIN_DIR"; resolve_source
    _iface=${TAIL_PEP_TAILSCALE_INTERFACE:-$(get_key "$SOURCE_CONFIG" TAILSCALE_INTERFACE)}
    [ -n "$_iface" ] || _iface=tailscale0
    _rc=0; wait_for_ipv4 "$_iface" "$WAIT_TIMEOUT_SEC" || _rc=$?
    [ "$_rc" -eq 0 ] || exit "$_rc"
    render_config; select_backend; check_bbr
    "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" check-config
    [ -z "$STOP_SIGNAL" ] || exit 0
    "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" rules teardown || log_warn "pre-clean teardown non-zero"
    RULES_ACTIVE=1
    if ! "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" rules setup; then teardown; exit 1; fi
    _drain=$(get_key "$RUNTIME_CONFIG" SHUTDOWN_DRAIN_SEC)
    case "$_drain" in ""|*[!0-9]*) _drain=10;; esac
    log_info "starting tail-pep serve"
    "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" serve & SERVE_PID=$!
    _serve_rc=0
    while [ -z "$STOP_SIGNAL" ]; do
        _rc=0; wait "$SERVE_PID" || _rc=$?
        [ -n "$STOP_SIGNAL" ] && break
        _serve_rc=$_rc; SERVE_PID=""; break
    done
    trap '' TERM INT
    if [ -n "$STOP_SIGNAL" ]; then
        teardown; _rc=0; stop_serve "$SERVE_PID" $((_drain+5)) || _rc=$?; exit "$_rc"
    fi
    log_err "serve exited code=$_serve_rc; fail-open teardown"; teardown; exit "$_serve_rc"
}
main() {
    if [ "$#" -eq 0 ] || [ "$1" = serve ]; then run_lifecycle; fi
    case "$1" in
        version|--version|-V|help|--help|-h) exec "$TAIL_PEP_BIN" "$@";;
        health|check-config|rules|asn-refresh|failover)
            [ -d "$BIN_DIR" ] && PATH="$BIN_DIR:$PATH" && export PATH
            if [ -f "$RUNTIME_CONFIG" ]; then exec "$TAIL_PEP_BIN" --config "$RUNTIME_CONFIG" "$@"; fi
            exec "$TAIL_PEP_BIN" "$@";;
        *) exec "$@";;
    esac
}
main "$@"
