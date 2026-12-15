#![allow(dead_code)]
use crate::config::{
    parser::ParsedConfig,
    types::{Config, FailMode, FailoverMode, LogLevel},
};
use crate::error::AppError;
use ipnet::{Ipv4Net, Ipv6Net};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub line: usize,
}
impl<'a> Ctx<'a> {
    pub(crate) fn err(self, msg: impl fmt::Display) -> AppError {
        AppError::Config(format!(
            "{}:{}: {}: {msg}",
            self.source, self.line, self.key
        ))
    }
}
pub(crate) fn parse_bool(c: Ctx<'_>, v: &str) -> Result<bool, AppError> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(c.err(format_args!("expected true/false, got '{v}'"))),
    }
}
pub(crate) fn parse_u64(c: Ctx<'_>, v: &str, min: u64, max: u64) -> Result<u64, AppError> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(c.err(format_args!("expected unsigned integer, got '{v}'")));
    }
    let n: u64 = v
        .parse()
        .map_err(|_| c.err(format_args!("integer overflow '{v}'")))?;
    if !(min..=max).contains(&n) {
        return Err(c.err(format_args!("{n} outside {min}..={max}")));
    }
    Ok(n)
}
pub(crate) fn parse_u32(c: Ctx<'_>, v: &str, min: u32, max: u32) -> Result<u32, AppError> {
    u32::try_from(parse_u64(c, v, u64::from(min), u64::from(max))?).map_err(|_| c.err("u32 range"))
}
pub(crate) fn parse_u16(c: Ctx<'_>, v: &str, min: u16, max: u16) -> Result<u16, AppError> {
    u16::try_from(parse_u64(c, v, u64::from(min), u64::from(max))?).map_err(|_| c.err("u16 range"))
}
pub(crate) fn parse_ratio(c: Ctx<'_>, v: &str) -> Result<f64, AppError> {
    let r: f64 = v
        .parse()
        .map_err(|_| c.err(format_args!("invalid float '{v}'")))?;
    if !r.is_finite() || r <= 0.0 || r >= 1.0 {
        return Err(c.err(format_args!("ratio {v} not in (0,1)")));
    }
    Ok(r)
}
pub(crate) fn parse_octal_mode(c: Ctx<'_>, v: &str) -> Result<u32, AppError> {
    if !(3..=4).contains(&v.len()) || !v.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(c.err(format_args!("expected 3-4 digit octal mode, got '{v}'")));
    }
    let m = u32::from_str_radix(v, 8).map_err(|_| c.err("invalid octal mode"))?;
    if m > 0o777 {
        return Err(c.err(format_args!("octal mode '{v}' exceeds 0777")));
    }
    Ok(m)
}
pub(crate) fn parse_ipv4(c: Ctx<'_>, v: &str) -> Result<Ipv4Addr, AppError> {
    let ip: Ipv4Addr = v
        .parse()
        .map_err(|_| c.err(format_args!("invalid IPv4 '{v}'")))?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(c.err(format_args!("disallowed IPv4 '{ip}'")));
    }
    Ok(ip)
}
pub(crate) fn parse_ipv6(c: Ctx<'_>, v: &str) -> Result<Ipv6Addr, AppError> {
    let ip: Ipv6Addr = v
        .parse()
        .map_err(|_| c.err(format_args!("invalid IPv6 '{v}'")))?;
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(c.err(format_args!("disallowed IPv6 '{ip}'")));
    }
    Ok(ip)
}
pub(crate) fn parse_opt_ipv4(c: Ctx<'_>, v: &str) -> Result<Option<Ipv4Addr>, AppError> {
    if v.is_empty() {
        Ok(None)
    } else {
        parse_ipv4(c, v).map(Some)
    }
}
pub(crate) fn parse_opt_ipv6(c: Ctx<'_>, v: &str) -> Result<Option<Ipv6Addr>, AppError> {
    if v.is_empty() {
        Ok(None)
    } else {
        parse_ipv6(c, v).map(Some)
    }
}
pub(crate) fn parse_ip(c: Ctx<'_>, v: &str) -> Result<IpAddr, AppError> {
    match v.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => parse_ipv4(c, v).map(IpAddr::V4),
        Ok(IpAddr::V6(_)) => parse_ipv6(c, v).map(IpAddr::V6),
        Err(_) => Err(c.err(format_args!("invalid IP '{v}'"))),
    }
}
pub(crate) fn parse_opt_ip(c: Ctx<'_>, v: &str) -> Result<Option<IpAddr>, AppError> {
    if v.is_empty() {
        Ok(None)
    } else {
        parse_ip(c, v).map(Some)
    }
}
pub(crate) fn parse_cidr_v4(c: Ctx<'_>, v: &str) -> Result<Ipv4Net, AppError> {
    let n: Ipv4Net = v
        .parse()
        .map_err(|_| c.err(format_args!("invalid IPv4 CIDR '{v}'")))?;
    if n != n.trunc() {
        return Err(c.err(format_args!("non-canonical IPv4 CIDR '{v}'")));
    }
    Ok(n)
}
pub(crate) fn parse_cidr_v6(c: Ctx<'_>, v: &str) -> Result<Ipv6Net, AppError> {
    let n: Ipv6Net = v
        .parse()
        .map_err(|_| c.err(format_args!("invalid IPv6 CIDR '{v}'")))?;
    if n != n.trunc() {
        return Err(c.err(format_args!("non-canonical IPv6 CIDR '{v}'")));
    }
    Ok(n)
}
pub(crate) fn parse_ip_list(c: Ctx<'_>, v: &str) -> Result<Vec<IpAddr>, AppError> {
    if v.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in v.split(',') {
        let ip = parse_ip(c, item)?;
        if out.contains(&ip) {
            return Err(c.err(format_args!("duplicate IP '{ip}'")));
        }
        out.push(ip);
    }
    Ok(out)
}
pub(crate) fn parse_port_list(c: Ctx<'_>, v: &str) -> Result<Vec<u16>, AppError> {
    if v.is_empty() {
        return Err(c.err("port list must not be empty"));
    }
    let mut out = Vec::new();
    for item in v.split(',') {
        let p = parse_u16(c, item, 1, u16::MAX)?;
        if out.contains(&p) {
            return Err(c.err(format_args!("duplicate port {p}")));
        }
        out.push(p);
    }
    Ok(out)
}
pub(crate) fn parse_asn_list(c: Ctx<'_>, v: &str) -> Result<Vec<u32>, AppError> {
    if v.is_empty() {
        return Err(c.err("ASN list must not be empty"));
    }
    let mut out = Vec::new();
    for item in v.split(',') {
        let a = parse_u32(c, item, 1, u32::MAX)?;
        if out.contains(&a) {
            return Err(c.err(format_args!("duplicate ASN {a}")));
        }
        out.push(a);
    }
    Ok(out)
}
pub(crate) fn parse_limit_rate(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    let Some((num, unit)) = v.split_once('/') else {
        return Err(c.err(format_args!("invalid limit '{v}'")));
    };
    parse_u32(c, num, 1, 10_000)?;
    if !matches!(unit, "sec" | "second" | "min" | "minute" | "hour" | "day") {
        return Err(c.err(format_args!("invalid limit unit '{unit}'")));
    }
    Ok(v.to_owned())
}
pub(crate) fn parse_abs_path(c: Ctx<'_>, v: &str) -> Result<PathBuf, AppError> {
    if !v.starts_with('/')
        || Path::new(v)
            .components()
            .any(|p| matches!(p, Component::ParentDir))
    {
        return Err(c.err(format_args!("expected normalized absolute path, got '{v}'")));
    }
    Ok(PathBuf::from(v))
}
pub(crate) fn parse_debug_log_path(c: Ctx<'_>, v: &str) -> Result<PathBuf, AppError> {
    if crate::log::is_stdout_path(Path::new(v)) {
        return Ok(PathBuf::from(v));
    }
    parse_abs_path(c, v)
}
pub(crate) fn parse_log_level(c: Ctx<'_>, v: &str) -> Result<LogLevel, AppError> {
    match v {
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warning" => Ok(LogLevel::Warning),
        "error" => Ok(LogLevel::Error),
        _ => Err(c.err(format_args!("invalid log level '{v}'"))),
    }
}
pub(crate) fn parse_fail_mode(c: Ctx<'_>, v: &str) -> Result<FailMode, AppError> {
    match v {
        "fail-open" => Ok(FailMode::FailOpen),
        "fail-closed" => Ok(FailMode::FailClosed),
        _ => Err(c.err(format_args!("invalid fail mode '{v}'"))),
    }
}
pub(crate) fn parse_failover_mode(c: Ctx<'_>, v: &str) -> Result<FailoverMode, AppError> {
    match v {
        "standby" => Ok(FailoverMode::Standby),
        "primary" => Ok(FailoverMode::Primary),
        "secondary" => Ok(FailoverMode::Secondary),
        _ => Err(c.err(format_args!("invalid failover mode '{v}'"))),
    }
}
pub(crate) fn parse_chain_name(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    let b = v.as_bytes();
    if !(1..=23).contains(&b.len())
        || !b[0].is_ascii_alphabetic()
        || !b[1..]
            .iter()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'-'))
    {
        return Err(c.err(format_args!("invalid chain name '{v}' (1..=23 chars)")));
    }
    Ok(v.to_owned())
}
pub(crate) fn parse_iface(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    let b = v.as_bytes();
    if !(1..=15).contains(&b.len())
        || !b[0].is_ascii_alphanumeric()
        || !b[1..]
            .iter()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'.' | b'-'))
    {
        return Err(c.err(format_args!("invalid interface '{v}'")));
    }
    Ok(v.to_owned())
}
pub(crate) fn parse_log_prefix(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    if !(1..=28).contains(&v.len())
        || v.bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(c.err(format_args!("invalid log prefix '{v}' (1..=28 chars)")));
    }
    Ok(v.to_owned())
}
pub(crate) fn apply_first_half_key(
    c: Ctx<'_>,
    v: &str,
    cfg: &mut Config,
) -> Result<bool, AppError> {
    match c.key {
        "TAILSCALE_INTERFACE" => cfg.tailscale_interface = parse_iface(c, v)?,
        "BIND_IPV4" => cfg.bind_ipv4 = parse_ipv4(c, v)?,
        "BIND_PORT" => cfg.bind_port = parse_u16(c, v, 1, u16::MAX)?,
        "LISTEN_BACKLOG" => cfg.listen_backlog = parse_u32(c, v, 1, 65_535)?,
        "IPV6_ENABLED" => cfg.ipv6_enabled = parse_bool(c, v)?,
        "BIND_IPV6" => cfg.bind_ipv6 = parse_opt_ipv6(c, v)?,
        "BIND_IPV6_PREFIX" => cfg.bind_ipv6_prefix = parse_cidr_v6(c, v)?,
        "SOURCE_IPV4_CGNAT_CIDR" => cfg.source_ipv4_cgnat_cidr = parse_cidr_v4(c, v)?,
        "SOURCE_IPV6_TAILNET_CIDR" => cfg.source_ipv6_tailnet_cidr = parse_cidr_v6(c, v)?,
        "SOURCE_ALLOWLIST" => cfg.source_allowlist = parse_ip_list(c, v)?,
        "ALLOWED_DEST_PORTS" => cfg.allowed_dest_ports = parse_port_list(c, v)?,
        "DEST_REQUIRE_PUBLIC_GLOBAL" => cfg.dest_require_public_global = parse_bool(c, v)?,
        "NETFLIX_SCOPING_ENABLED" => cfg.netflix_scoping_enabled = parse_bool(c, v)?,
        "NETFLIX_CIDR_FILE" => cfg.netflix_cidr_file = parse_abs_path(c, v)?,
        "NETFLIX_BYPASS_LOG_ENABLED" => cfg.netflix_bypass_log_enabled = parse_bool(c, v)?,
        "NETFLIX_BYPASS_LOG_LIMIT" => cfg.netflix_bypass_log_limit = parse_limit_rate(c, v)?,
        "NETFLIX_BYPASS_LOG_BURST" => cfg.netflix_bypass_log_burst = parse_u32(c, v, 1, 10_000)?,
        "NETFLIX_BYPASS_LOG_PREFIX" => cfg.netflix_bypass_log_prefix = parse_log_prefix(c, v)?,
        "ASN_REFRESH_ASNS" => cfg.asn_refresh_asns = parse_asn_list(c, v)?,
        "QUIC_BLOCK_ENABLED" => cfg.quic_block_enabled = parse_bool(c, v)?,
        "QUIC_BLOCK_LOG_ENABLED" => cfg.quic_block_log_enabled = parse_bool(c, v)?,
        "QUIC_BLOCK_LOG_LIMIT" => cfg.quic_block_log_limit = parse_limit_rate(c, v)?,
        "QUIC_BLOCK_LOG_BURST" => cfg.quic_block_log_burst = parse_u32(c, v, 1, 10_000)?,
        "QUIC_BLOCK_LOG_PREFIX" => cfg.quic_block_log_prefix = parse_log_prefix(c, v)?,
        "DNS_REDIRECT_ENABLED" => cfg.dns_redirect_enabled = parse_bool(c, v)?,
        "DNS_RESOLVER_IPV4" => cfg.dns_resolver_ipv4 = parse_opt_ipv4(c, v)?,
        "DNS_RESOLVER_IPV6" => cfg.dns_resolver_ipv6 = parse_opt_ipv6(c, v)?,
        "DNS_FALLBACK_IPV4" => cfg.dns_fallback_ipv4 = parse_ipv4(c, v)?,
        "DNS_FALLBACK_IPV6" => cfg.dns_fallback_ipv6 = parse_ipv6(c, v)?,
        "DNS_EXEMPT_IPV4" => cfg.dns_exempt_ipv4 = parse_cidr_v4(c, v)?,
        "DNS_EXEMPT_IPV6" => cfg.dns_exempt_ipv6 = parse_cidr_v6(c, v)?,
        "CONNECT_TIMEOUT_SEC" => cfg.connect_timeout_sec = parse_u64(c, v, 1, 300)?,
        "FIRST_DATA_TIMEOUT_SEC" => cfg.first_data_timeout_sec = parse_u64(c, v, 1, 600)?,
        "IDLE_TIMEOUT_SEC" => cfg.idle_timeout_sec = parse_u64(c, v, 1, 86_400)?,
        "SHUTDOWN_DRAIN_SEC" => cfg.shutdown_drain_sec = parse_u64(c, v, 0, 300)?,
        "TCP_KEEPALIVE_ENABLED" => cfg.tcp_keepalive_enabled = parse_bool(c, v)?,
        "TCP_KEEPIDLE_SEC" => cfg.tcp_keepidle_sec = parse_u32(c, v, 1, 7_200)?,
        "TCP_KEEPINTVL_SEC" => cfg.tcp_keepintvl_sec = parse_u32(c, v, 1, 3_600)?,
        "TCP_KEEPCNT" => cfg.tcp_keepcnt = parse_u32(c, v, 1, 100)?,
        "TCP_USER_TIMEOUT_MS" => cfg.tcp_user_timeout_ms = parse_u32(c, v, 0, 3_600_000)?,
        _ => return Ok(false),
    }
    Ok(true)
}
pub(crate) fn apply_first_half(
    source: &str,
    parsed: &ParsedConfig,
    cfg: &mut Config,
) -> Result<usize, AppError> {
    let mut count = 0usize;
    for (key, pv) in &parsed.entries {
        if apply_first_half_key(
            Ctx {
                source,
                key,
                line: pv.line,
            },
            &pv.value,
            cfg,
        )? {
            count += 1;
        }
    }
    Ok(count)
}
pub(crate) fn parse_cc_algo(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    match v {
        "bbr" | "cubic" | "reno" => Ok(v.to_owned()),
        _ => Err(c.err(format_args!(
            "disallowed congestion algo '{v}' (bbr|cubic|reno)"
        ))),
    }
}
pub(crate) fn parse_telemetry_path(c: Ctx<'_>, v: &str) -> Result<String, AppError> {
    if !v.starts_with('/') || v.len() > 128 || v.contains("..") {
        return Err(c.err(format_args!("invalid telemetry path '{v}'")));
    }
    Ok(v.to_owned())
}
pub(crate) fn apply_second_half_key(
    c: Ctx<'_>,
    v: &str,
    cfg: &mut Config,
) -> Result<bool, AppError> {
    match c.key {
        "MAX_CONNECTIONS_GLOBAL" => cfg.max_connections_global = parse_u32(c, v, 1, 65_535)?,
        "MAX_CONNECTIONS_PER_SOURCE" => {
            cfg.max_connections_per_source = parse_u32(c, v, 1, 65_535)?
        }
        "ACCEPT_RATE_LIMIT_PER_SOURCE" => {
            cfg.accept_rate_limit_per_source = parse_u32(c, v, 1, 100_000)?
        }
        "ACCEPT_RATE_WINDOW_SEC" => cfg.accept_rate_window_sec = parse_u64(c, v, 1, 3_600)?,
        "ACCEPT_ERROR_BACKOFF_INITIAL_MS" => {
            cfg.accept_error_backoff_initial_ms = parse_u64(c, v, 1, 60_000)?
        }
        "ACCEPT_ERROR_BACKOFF_MAX_MS" => {
            cfg.accept_error_backoff_max_ms = parse_u64(c, v, 1, 300_000)?
        }
        "TCP_NODELAY_ENABLED" => cfg.tcp_nodelay_enabled = parse_bool(c, v)?,
        "TCP_CONGESTION_ALGO" => cfg.tcp_congestion_algo = parse_cc_algo(c, v)?,
        "BBR_REQUIRE_STARTUP_PROBE" => cfg.bbr_require_startup_probe = parse_bool(c, v)?,
        "BBR_TUNING_ENABLED" => cfg.bbr_tuning_enabled = parse_bool(c, v)?,
        "CLIENT_MAX_PACING_RATE_BYTES_PER_SEC" => {
            cfg.client_max_pacing_rate_bytes_per_sec = parse_u64(c, v, 0, 10_000_000_000)?
        }
        "ORIGIN_MAX_PACING_RATE_BYTES_PER_SEC" => {
            cfg.origin_max_pacing_rate_bytes_per_sec = parse_u64(c, v, 0, 10_000_000_000)?
        }
        "TCP_NOTSENT_LOWAT_BYTES" => cfg.tcp_notsent_lowat_bytes = parse_u32(c, v, 0, 16_777_216)?,
        "COPY_CHUNK_BYTES" => cfg.copy_chunk_bytes = parse_u32(c, v, 4_096, 4_194_304)?,
        "WRITE_DRAIN_THRESHOLD_BYTES" => {
            cfg.write_drain_threshold_bytes = parse_u32(c, v, 4_096, 16_777_216)?
        }
        "STREAM_READ_LIMIT_BYTES" => {
            cfg.stream_read_limit_bytes = parse_u32(c, v, 4_096, 16_777_216)?
        }
        "WRITE_BUFFER_HIGH_BYTES" => {
            cfg.write_buffer_high_bytes = parse_u32(c, v, 4_096, 33_554_432)?
        }
        "WRITE_BUFFER_LOW_BYTES" => {
            cfg.write_buffer_low_bytes = parse_u32(c, v, 1_024, 16_777_216)?
        }
        "SPLICE_ENABLED" => cfg.splice_enabled = parse_bool(c, v)?,
        "SPLICE_CHUNK_BYTES" => cfg.splice_chunk_bytes = parse_u32(c, v, 4_096, 4_194_304)?,
        "SPLICE_PIPE_SIZE_BYTES" => {
            cfg.splice_pipe_size_bytes = parse_u32(c, v, 4_096, 16_777_216)?
        }
        "LOG_LEVEL" => cfg.log_level = parse_log_level(c, v)?,
        "DEBUG_LOG_ENABLED" => cfg.debug_log_enabled = parse_bool(c, v)?,
        "DEBUG_LOG_PATH" => cfg.debug_log_path = parse_debug_log_path(c, v)?,
        "DEBUG_LOG_LEVEL" => cfg.debug_log_level = parse_log_level(c, v)?,
        "DEBUG_LOG_MAX_BYTES" => cfg.debug_log_max_bytes = parse_u64(c, v, 65_536, 1_073_741_824)?,
        "DEBUG_LOG_BACKUP_COUNT" => cfg.debug_log_backup_count = parse_u32(c, v, 0, 100)?,
        "DEBUG_LOG_MAX_AGE_DAYS" => cfg.debug_log_max_age_days = parse_u32(c, v, 0, 365)?,
        "DEBUG_LOG_MODE" => cfg.debug_log_mode = parse_octal_mode(c, v)?,
        "ERROR_LOG_RATE_LIMIT_PER_MIN" => {
            cfg.error_log_rate_limit_per_min = parse_u32(c, v, 1, 10_000)?
        }
        "SUMMARY_LOG_INTERVAL_SEC" => cfg.summary_log_interval_sec = parse_u64(c, v, 1, 86_400)?,
        "RESOURCE_METRICS_ENABLED" => cfg.resource_metrics_enabled = parse_bool(c, v)?,
        "TELEMETRY_ENABLED" => cfg.telemetry_enabled = parse_bool(c, v)?,
        "TELEMETRY_BIND_IPV4" => cfg.telemetry_bind_ipv4 = parse_ipv4(c, v)?,
        "TELEMETRY_PORT" => cfg.telemetry_port = parse_u16(c, v, 1, u16::MAX)?,
        "TELEMETRY_PATH" => cfg.telemetry_path = parse_telemetry_path(c, v)?,
        "WATCHDOG_ENABLED" => cfg.watchdog_enabled = parse_bool(c, v)?,
        "WATCHDOG_HEARTBEAT_RATIO" => cfg.watchdog_heartbeat_ratio = parse_ratio(c, v)?,
        "WATCHDOG_FALLBACK_INTERVAL_SEC" => {
            cfg.watchdog_fallback_interval_sec = parse_u64(c, v, 1, 3_600)?
        }
        "HEALTH_CHECK_TIMEOUT_SEC" => cfg.health_check_timeout_sec = parse_u64(c, v, 1, 60)?,
        "HEALTH_CHECK_INTERVAL_SEC" => cfg.health_check_interval_sec = parse_u64(c, v, 5, 3_600)?,
        "HEALTH_STATE_FILE" => cfg.health_state_file = parse_abs_path(c, v)?,
        "FAIL_MODE" => cfg.fail_mode = parse_fail_mode(c, v)?,
        "FAILOVER_ENABLED" => cfg.failover_enabled = parse_bool(c, v)?,
        "FAILOVER_MODE" => cfg.failover_mode = parse_failover_mode(c, v)?,
        "FAILOVER_PEER_HOST" => cfg.failover_peer_host = parse_opt_ip(c, v)?,
        "FAILOVER_PEER_PORT" => cfg.failover_peer_port = parse_u16(c, v, 1, u16::MAX)?,
        "FAILOVER_CHECK_INTERVAL_SEC" => {
            cfg.failover_check_interval_sec = parse_u64(c, v, 5, 3_600)?
        }
        "FAILOVER_FAILURE_THRESHOLD" => cfg.failover_failure_threshold = parse_u32(c, v, 1, 100)?,
        "FAILOVER_AUTO_TAKEOVER" => cfg.failover_auto_takeover = parse_bool(c, v)?,
        "IPTABLES_WAIT_SEC" => cfg.iptables_wait_sec = parse_u32(c, v, 1, 120)?,
        "IPTABLES_CHAIN_NAME" => cfg.iptables_chain_name = parse_chain_name(c, v)?,
        "RULES_SCRIPT_PATH" => cfg.rules_script_path = parse_abs_path(c, v)?,
        _ => return Ok(false),
    }
    Ok(true)
}
pub(crate) fn validate_cross_fields(source: &str, cfg: &Config) -> Result<(), AppError> {
    let err = |msg: &str| AppError::Config(format!("{source}:0: {msg}"));
    if cfg.max_connections_per_source > cfg.max_connections_global {
        return Err(err(
            "MAX_CONNECTIONS_PER_SOURCE exceeds MAX_CONNECTIONS_GLOBAL",
        ));
    }
    if cfg.write_buffer_low_bytes > cfg.write_buffer_high_bytes {
        return Err(err(
            "WRITE_BUFFER_LOW_BYTES exceeds WRITE_BUFFER_HIGH_BYTES",
        ));
    }
    if cfg.copy_chunk_bytes > cfg.write_drain_threshold_bytes {
        return Err(err("COPY_CHUNK_BYTES exceeds WRITE_DRAIN_THRESHOLD_BYTES"));
    }
    if cfg.splice_chunk_bytes > cfg.splice_pipe_size_bytes {
        return Err(err("SPLICE_CHUNK_BYTES exceeds SPLICE_PIPE_SIZE_BYTES"));
    }
    if cfg.accept_error_backoff_initial_ms > cfg.accept_error_backoff_max_ms {
        return Err(err(
            "ACCEPT_ERROR_BACKOFF_INITIAL_MS exceeds ACCEPT_ERROR_BACKOFF_MAX_MS",
        ));
    }
    if cfg.telemetry_enabled
        && cfg.telemetry_bind_ipv4 == cfg.bind_ipv4
        && cfg.telemetry_port == cfg.bind_port
    {
        return Err(err("TELEMETRY_PORT collides with BIND_PORT on same IPv4"));
    }
    if let Some(ip) = cfg.bind_ipv6
        && !cfg.bind_ipv6_prefix.contains(&ip)
    {
        return Err(err("BIND_IPV6 is outside BIND_IPV6_PREFIX"));
    }
    if cfg.health_check_timeout_sec >= cfg.health_check_interval_sec {
        return Err(err(
            "HEALTH_CHECK_TIMEOUT_SEC must be < HEALTH_CHECK_INTERVAL_SEC",
        ));
    }
    Ok(())
}
pub(crate) fn from_parsed_with_count(
    source: &str,
    parsed: &ParsedConfig,
) -> Result<(Config, usize), AppError> {
    let mut cfg = Config::default();
    let mut applied = 0usize;
    for (key, pv) in &parsed.entries {
        let c = Ctx {
            source,
            key,
            line: pv.line,
        };
        if apply_first_half_key(c, &pv.value, &mut cfg)?
            || apply_second_half_key(c, &pv.value, &mut cfg)?
        {
            applied += 1;
        } else {
            return Err(c.err("unhandled registered key"));
        }
    }
    validate_cross_fields(source, &cfg)?;
    Ok((cfg, applied))
}
impl Config {
    pub fn from_parsed(source: &str, parsed: &ParsedConfig) -> Result<Self, AppError> {
        from_parsed_with_count(source, parsed).map(|(cfg, _)| cfg)
    }
    pub fn load_file(path: &Path) -> Result<Self, AppError> {
        let parsed = crate::config::parser::parse_file(path)?;
        let source = path.display().to_string();
        Self::from_parsed(&source, &parsed)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parser::parse_str;
    fn cx() -> Ctx<'static> {
        Ctx {
            source: "s.conf",
            key: "K",
            line: 7,
        }
    }
    #[test]
    fn helper_parsers_cover_valid_and_invalid() {
        let c = cx();
        assert!(parse_bool(c, "true").unwrap() && !parse_bool(c, "false").unwrap());
        for bad in ["TRUE", "1", ""] {
            assert!(parse_bool(c, bad).is_err());
        }
        assert_eq!(parse_u16(c, "80", 1, 65535).unwrap(), 80);
        assert!(parse_u16(c, "0", 1, 65535).is_err() && parse_u32(c, "+1", 0, 9).is_err());
        assert!((parse_ratio(c, "0.5").unwrap() - 0.5).abs() < f64::EPSILON);
        for bad in ["0", "1", "-0.1", "NaN", "inf", ""] {
            assert!(parse_ratio(c, bad).is_err());
        }
        assert_eq!(parse_octal_mode(c, "0640").unwrap(), 0o640);
        for bad in ["0800", "1000", "64", "06400"] {
            assert!(parse_octal_mode(c, bad).is_err());
        }
        assert!(parse_ipv4(c, "0.0.0.0").is_err() && parse_ipv4(c, "224.0.0.1").is_err());
        assert!(parse_ipv6(c, "::").is_err() && parse_opt_ipv6(c, "").unwrap().is_none());
        assert!(
            parse_opt_ip(c, "").unwrap().is_none() && parse_opt_ip(c, "1.1.1.1").unwrap().is_some()
        );
        assert!(
            parse_cidr_v4(c, "100.64.0.0/10").is_ok() && parse_cidr_v4(c, "100.64.0.1/10").is_err()
        );
        assert!(
            parse_cidr_v6(c, "fd7a:115c:a1e0::/48").is_ok()
                && parse_cidr_v6(c, "fd7a:115c:a1e0::1/48").is_err()
        );
        assert!(
            parse_ip_list(c, "").unwrap().is_empty()
                && parse_ip_list(c, "1.1.1.1,1.1.1.1").is_err()
        );
        assert_eq!(parse_port_list(c, "80,443").unwrap(), vec![80, 443]);
        assert!(parse_port_list(c, "").is_err() && parse_port_list(c, "80,80").is_err());
        assert_eq!(parse_asn_list(c, "2906,40027").unwrap(), vec![2906, 40027]);
        assert!(parse_asn_list(c, "0").is_err() && parse_limit_rate(c, "10/min").is_ok());
        assert!(parse_limit_rate(c, "0/min").is_err() && parse_limit_rate(c, "10/week").is_err());
        assert!(parse_abs_path(c, "/etc/a").is_ok() && parse_abs_path(c, "rel").is_err());
        assert!(parse_abs_path(c, "/etc/../x").is_err() && parse_log_level(c, "warning").is_ok());
        assert!(
            parse_fail_mode(c, "fail-open").is_ok() && parse_failover_mode(c, "standby").is_ok()
        );
        assert!(
            parse_chain_name(c, "TS_PEP").is_ok() && parse_chain_name(c, &"A".repeat(24)).is_err()
        );
        assert!(parse_iface(c, "tailscale0").is_ok() && parse_iface(c, &"a".repeat(16)).is_err());
        assert!(
            parse_log_prefix(c, "TS_PEP_QUIC:").is_ok()
                && parse_log_prefix(c, &"A".repeat(29)).is_err()
        );
        let e = parse_bool(c, "YES").unwrap_err().to_string();
        assert!(e.contains("s.conf:7: K:"));
    }
    #[test]
    fn apply_first_half_updates_and_preserves_defaults() {
        let raw = "BIND_PORT=23456\nBIND_IPV6=\nSOURCE_ALLOWLIST=100.64.0.2,fd7a:115c:a1e0::2\n\
                   DNS_RESOLVER_IPV4=\nTCP_USER_TIMEOUT_MS=0\nLOG_LEVEL=info\n";
        let mut cfg = Config::default();
        let n = apply_first_half("x.conf", &parse_str("x.conf", raw).unwrap(), &mut cfg).unwrap();
        assert_eq!(
            (
                n,
                cfg.bind_port,
                cfg.tcp_user_timeout_ms,
                cfg.source_allowlist.len()
            ),
            (5, 23456, 0, 2)
        );
        assert_eq!(
            (cfg.bind_ipv4, cfg.idle_timeout_sec, cfg.bind_ipv6),
            (Ipv4Addr::new(100, 64, 0, 1), 900, None)
        );
        let bad = parse_str("x.conf", "# c\nBIND_IPV4=\n").unwrap();
        let err = apply_first_half("x.conf", &bad, &mut Config::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("x.conf:2: BIND_IPV4:"));
    }
    fn sample_value(name: &str, kind: crate::config::ValueKind) -> &'static str {
        use crate::config::ValueKind as K;
        match name {
            "TAILSCALE_INTERFACE" => "tailscale0",
            "BIND_PORT" | "FAILOVER_PEER_PORT" => "12345",
            "TELEMETRY_PORT" => "12346",
            "BIND_IPV6" => "fd7a:115c:a1e0::1",
            "NETFLIX_BYPASS_LOG_PREFIX" => "TS_PEP_BYPASS:",
            "QUIC_BLOCK_LOG_PREFIX" => "TS_PEP_QUIC:",
            "TCP_CONGESTION_ALGO" => "bbr",
            "TELEMETRY_PATH" => "/metrics",
            "IPTABLES_CHAIN_NAME" => "TS_PEP",
            "LOG_LEVEL" | "DEBUG_LOG_LEVEL" => "info",
            "FAIL_MODE" => "fail-open",
            "FAILOVER_MODE" => "standby",
            "TCP_USER_TIMEOUT_MS"
            | "TCP_NOTSENT_LOWAT_BYTES"
            | "CLIENT_MAX_PACING_RATE_BYTES_PER_SEC"
            | "ORIGIN_MAX_PACING_RATE_BYTES_PER_SEC" => "0",
            "COPY_CHUNK_BYTES" | "SPLICE_CHUNK_BYTES" => "65536",
            "WRITE_BUFFER_LOW_BYTES" => "131072",
            "WRITE_DRAIN_THRESHOLD_BYTES"
            | "STREAM_READ_LIMIT_BYTES"
            | "SPLICE_PIPE_SIZE_BYTES" => "262144",
            "WRITE_BUFFER_HIGH_BYTES" => "524288",
            "DEBUG_LOG_MAX_BYTES" => "1048576",
            "HEALTH_CHECK_TIMEOUT_SEC" => "3",
            _ => match kind {
                K::Bool => "true",
                K::U16 => "12345",
                K::U32 => "10",
                K::U64 => "30",
                K::F64 => "0.5",
                K::OctalMode => "0640",
                K::Ipv4 => "100.64.0.1",
                K::Ipv6 => "2606:4700:4700::1111",
                K::OptIpv4 | K::OptIpv6 | K::OptIp => "",
                K::CidrV4 => "100.64.0.0/10",
                K::CidrV6 => "fd7a:115c:a1e0::/48",
                K::IpList => "100.64.0.2",
                K::PortList => "80,443",
                K::AsnList => "2906,40027",
                K::Path => "/tmp/test.dat",
                K::LimitRate => "10/min",
                K::Enum | K::Str => unreachable!("unhandled sample key {name}"),
            },
        }
    }
    #[test]
    fn full_93_keys_apply_and_zero_disables_tuning() {
        let mut raw = String::new();
        for spec in crate::config::KEY_REGISTRY {
            raw.push_str(spec.name);
            raw.push('=');
            raw.push_str(sample_value(spec.name, spec.kind));
            raw.push('\n');
        }
        let parsed = parse_str("all.conf", &raw).unwrap();
        let (cfg, count) = from_parsed_with_count("all.conf", &parsed).unwrap();
        assert_eq!(count, 93);
        assert_eq!(count, crate::config::KEY_REGISTRY.len());
        assert_eq!(cfg.tcp_user_timeout_ms, 0);
        assert_eq!(cfg.client_max_pacing_rate_bytes_per_sec, 0);
        assert_eq!(cfg.origin_max_pacing_rate_bytes_per_sec, 0);
        assert_eq!(cfg.tcp_notsent_lowat_bytes, 0);
        assert_eq!(cfg.bind_ipv6, Some("fd7a:115c:a1e0::1".parse().unwrap()));
        assert_eq!(cfg.telemetry_path, "/metrics");
    }
    #[test]
    fn second_half_rules_and_cross_field_validation() {
        for algo in ["bbr", "cubic", "reno"] {
            let p = parse_str("c", &format!("TCP_CONGESTION_ALGO={algo}\n")).unwrap();
            assert_eq!(
                Config::from_parsed("c", &p).unwrap().tcp_congestion_algo,
                algo
            );
        }
        let bad_cases = [
            "TCP_CONGESTION_ALGO=vegas\n",
            "TELEMETRY_PATH=metrics\n",
            "TELEMETRY_PATH=/../secret\n",
            "IPTABLES_CHAIN_NAME=THIS_CHAIN_NAME_IS_WAY_TOO_LONG\n",
            "MAX_CONNECTIONS_GLOBAL=10\nMAX_CONNECTIONS_PER_SOURCE=11\n",
            "WRITE_BUFFER_LOW_BYTES=600000\nWRITE_BUFFER_HIGH_BYTES=500000\n",
            "COPY_CHUNK_BYTES=300000\nWRITE_DRAIN_THRESHOLD_BYTES=262144\n",
            "SPLICE_CHUNK_BYTES=300000\nSPLICE_PIPE_SIZE_BYTES=262144\n",
            "ACCEPT_ERROR_BACKOFF_INITIAL_MS=2000\nACCEPT_ERROR_BACKOFF_MAX_MS=1000\n",
            "BIND_IPV4=100.64.0.1\nBIND_PORT=12345\nTELEMETRY_BIND_IPV4=100.64.0.1\nTELEMETRY_PORT=12345\n",
            "BIND_IPV6=2001:db8::1\nBIND_IPV6_PREFIX=fd7a:115c:a1e0::/48\n",
            "HEALTH_CHECK_TIMEOUT_SEC=30\nHEALTH_CHECK_INTERVAL_SEC=30\n",
        ];
        for raw in bad_cases {
            let p = parse_str("bad.conf", raw).unwrap();
            assert!(
                Config::from_parsed("bad.conf", &p).is_err(),
                "should fail: {raw:?}"
            );
        }
        let ok_collision_off =
            parse_str("ok", "TELEMETRY_ENABLED=false\nTELEMETRY_PORT=12345\n").unwrap();
        assert!(Config::from_parsed("ok", &ok_collision_off).is_ok());
    }
    #[test]
    fn load_file_reads_valid_and_rejects_missing() {
        let path =
            std::env::temp_dir().join(format!("ts-splitter-3a2b-{}.conf", std::process::id()));
        std::fs::write(
            &path,
            "TCP_CONGESTION_ALGO=cubic\nCLIENT_MAX_PACING_RATE_BYTES_PER_SEC=0\n",
        )
        .unwrap();
        let cfg = Config::load_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            (
                cfg.tcp_congestion_algo.as_str(),
                cfg.client_max_pacing_rate_bytes_per_sec
            ),
            ("cubic", 0)
        );
        assert!(Config::load_file(Path::new("/nonexistent/ts-splitter-missing.conf")).is_err());
    }
    #[test]
    fn debug_log_path_allows_empty_stdout_and_absolute_only() {
        let c = cx();
        for ok in ["", "stdout", "STDOUT", "StdOut", "/var/log/splitter.log"] {
            assert_eq!(parse_debug_log_path(c, ok).unwrap(), PathBuf::from(ok));
        }
        for bad in [
            "debug.log",
            "logs/debug.log",
            "./debug.log",
            "/var/log/../debug.log",
            "stderr",
        ] {
            assert!(
                parse_debug_log_path(c, bad).is_err(),
                "should fail: {bad:?}"
            );
        }
        for (raw, expected) in [
            ("DEBUG_LOG_PATH=\n", ""),
            ("DEBUG_LOG_PATH=stdout\n", "stdout"),
            ("DEBUG_LOG_PATH=STDOUT\n", "STDOUT"),
            (
                "DEBUG_LOG_PATH=/var/log/splitter.log\n",
                "/var/log/splitter.log",
            ),
        ] {
            let p = parse_str("dbg.conf", raw).unwrap();
            assert_eq!(
                Config::from_parsed("dbg.conf", &p).unwrap().debug_log_path,
                Path::new(expected)
            );
        }
        for raw in [
            "DEBUG_LOG_PATH=relative/debug.log\n",
            "DEBUG_LOG_PATH=/var/log/../debug.log\n",
        ] {
            let p = parse_str("dbg.conf", raw).unwrap();
            assert!(
                Config::from_parsed("dbg.conf", &p).is_err(),
                "should fail: {raw:?}"
            );
        }
    }
}
