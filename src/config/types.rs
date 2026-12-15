#![allow(dead_code)]
use ipnet::{Ipv4Net, Ipv6Net};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    FailOpen,
    FailClosed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverMode {
    Standby,
    Primary,
    Secondary,
}
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub tailscale_interface: String,
    pub bind_ipv4: Ipv4Addr,
    pub bind_port: u16,
    pub listen_backlog: u32,
    pub ipv6_enabled: bool,
    pub bind_ipv6: Option<Ipv6Addr>,
    pub bind_ipv6_prefix: Ipv6Net,
    pub source_ipv4_cgnat_cidr: Ipv4Net,
    pub source_ipv6_tailnet_cidr: Ipv6Net,
    pub source_allowlist: Vec<IpAddr>,
    pub allowed_dest_ports: Vec<u16>,
    pub dest_require_public_global: bool,
    pub netflix_scoping_enabled: bool,
    pub netflix_cidr_file: PathBuf,
    pub netflix_bypass_log_enabled: bool,
    pub netflix_bypass_log_limit: String,
    pub netflix_bypass_log_burst: u32,
    pub netflix_bypass_log_prefix: String,
    pub asn_refresh_asns: Vec<u32>,
    pub quic_block_enabled: bool,
    pub quic_block_log_enabled: bool,
    pub quic_block_log_limit: String,
    pub quic_block_log_burst: u32,
    pub quic_block_log_prefix: String,
    pub dns_redirect_enabled: bool,
    pub dns_resolver_ipv4: Option<Ipv4Addr>,
    pub dns_resolver_ipv6: Option<Ipv6Addr>,
    pub dns_fallback_ipv4: Ipv4Addr,
    pub dns_fallback_ipv6: Ipv6Addr,
    pub dns_exempt_ipv4: Ipv4Net,
    pub dns_exempt_ipv6: Ipv6Net,
    pub connect_timeout_sec: u64,
    pub first_data_timeout_sec: u64,
    pub idle_timeout_sec: u64,
    pub shutdown_drain_sec: u64,
    pub tcp_keepalive_enabled: bool,
    pub tcp_keepidle_sec: u32,
    pub tcp_keepintvl_sec: u32,
    pub tcp_keepcnt: u32,
    pub tcp_user_timeout_ms: u32,
    pub max_connections_global: u32,
    pub max_connections_per_source: u32,
    pub accept_rate_limit_per_source: u32,
    pub accept_rate_window_sec: u64,
    pub accept_error_backoff_initial_ms: u64,
    pub accept_error_backoff_max_ms: u64,
    pub tcp_nodelay_enabled: bool,
    pub tcp_congestion_algo: String,
    pub bbr_require_startup_probe: bool,
    pub bbr_tuning_enabled: bool,
    pub client_max_pacing_rate_bytes_per_sec: u64,
    pub origin_max_pacing_rate_bytes_per_sec: u64,
    pub tcp_notsent_lowat_bytes: u32,
    pub copy_chunk_bytes: u32,
    pub write_drain_threshold_bytes: u32,
    pub stream_read_limit_bytes: u32,
    pub write_buffer_high_bytes: u32,
    pub write_buffer_low_bytes: u32,
    pub splice_enabled: bool,
    pub splice_chunk_bytes: u32,
    pub splice_pipe_size_bytes: u32,
    pub log_level: LogLevel,
    pub debug_log_enabled: bool,
    pub debug_log_path: PathBuf,
    pub debug_log_level: LogLevel,
    pub debug_log_max_bytes: u64,
    pub debug_log_backup_count: u32,
    pub debug_log_max_age_days: u32,
    pub debug_log_mode: u32,
    pub error_log_rate_limit_per_min: u32,
    pub summary_log_interval_sec: u64,
    pub resource_metrics_enabled: bool,
    pub telemetry_enabled: bool,
    pub telemetry_bind_ipv4: Ipv4Addr,
    pub telemetry_port: u16,
    pub telemetry_path: String,
    pub watchdog_enabled: bool,
    pub watchdog_heartbeat_ratio: f64,
    pub watchdog_fallback_interval_sec: u64,
    pub health_check_timeout_sec: u64,
    pub health_check_interval_sec: u64,
    pub health_state_file: PathBuf,
    pub fail_mode: FailMode,
    pub failover_enabled: bool,
    pub failover_mode: FailoverMode,
    pub failover_peer_host: Option<IpAddr>,
    pub failover_peer_port: u16,
    pub failover_check_interval_sec: u64,
    pub failover_failure_threshold: u32,
    pub failover_auto_takeover: bool,
    pub iptables_wait_sec: u32,
    pub iptables_chain_name: String,
    pub rules_script_path: PathBuf,
}
impl Default for Config {
    fn default() -> Self {
        let ula =
            Ipv6Net::new(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48).expect("ula");
        let base = "/etc/tail-pep";
        Self {
            tailscale_interface: "tailscale0".into(),
            bind_ipv4: Ipv4Addr::new(100, 64, 0, 1),
            bind_port: 12345,
            listen_backlog: 1024,
            ipv6_enabled: false,
            bind_ipv6: None,
            bind_ipv6_prefix: ula,
            source_ipv4_cgnat_cidr: Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("cgnat"),
            source_ipv6_tailnet_cidr: ula,
            source_allowlist: Vec::new(),
            allowed_dest_ports: vec![80, 443],
            dest_require_public_global: true,
            netflix_scoping_enabled: false,
            netflix_cidr_file: PathBuf::from(format!("{base}/netflix-cidrs.txt")),
            netflix_bypass_log_enabled: true,
            netflix_bypass_log_limit: "10/min".into(),
            netflix_bypass_log_burst: 20,
            netflix_bypass_log_prefix: "TS_PEP_BYPASS:".into(),
            asn_refresh_asns: vec![2906, 40027],
            quic_block_enabled: true,
            quic_block_log_enabled: true,
            quic_block_log_limit: "10/min".into(),
            quic_block_log_burst: 20,
            quic_block_log_prefix: "TS_PEP_QUIC:".into(),
            dns_redirect_enabled: true,
            dns_resolver_ipv4: None,
            dns_resolver_ipv6: None,
            dns_fallback_ipv4: Ipv4Addr::new(1, 1, 1, 1),
            dns_fallback_ipv6: Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            dns_exempt_ipv4: Ipv4Net::new(Ipv4Addr::new(100, 100, 100, 100), 32).expect("dns4"),
            dns_exempt_ipv6: Ipv6Net::new(
                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53),
                128,
            )
            .expect("dns6"),
            connect_timeout_sec: 10,
            first_data_timeout_sec: 30,
            idle_timeout_sec: 900,
            shutdown_drain_sec: 10,
            tcp_keepalive_enabled: true,
            tcp_keepidle_sec: 60,
            tcp_keepintvl_sec: 15,
            tcp_keepcnt: 4,
            tcp_user_timeout_ms: 60_000,
            max_connections_global: 512,
            max_connections_per_source: 128,
            accept_rate_limit_per_source: 60,
            accept_rate_window_sec: 10,
            accept_error_backoff_initial_ms: 50,
            accept_error_backoff_max_ms: 1_000,
            tcp_nodelay_enabled: false,
            tcp_congestion_algo: "bbr".into(),
            bbr_require_startup_probe: true,
            bbr_tuning_enabled: true,
            client_max_pacing_rate_bytes_per_sec: 12_500_000,
            origin_max_pacing_rate_bytes_per_sec: 0,
            tcp_notsent_lowat_bytes: 131_072,
            copy_chunk_bytes: 65_536,
            write_drain_threshold_bytes: 262_144,
            stream_read_limit_bytes: 262_144,
            write_buffer_high_bytes: 524_288,
            write_buffer_low_bytes: 131_072,
            splice_enabled: true,
            splice_chunk_bytes: 65_536,
            splice_pipe_size_bytes: 262_144,
            log_level: LogLevel::Debug,
            debug_log_enabled: true,
            debug_log_path: PathBuf::from(format!("{base}/logs/debug.log")),
            debug_log_level: LogLevel::Debug,
            debug_log_max_bytes: 20_971_520,
            debug_log_backup_count: 7,
            debug_log_max_age_days: 7,
            debug_log_mode: 0o640,
            error_log_rate_limit_per_min: 30,
            summary_log_interval_sec: 60,
            resource_metrics_enabled: true,
            telemetry_enabled: true,
            telemetry_bind_ipv4: Ipv4Addr::new(100, 64, 0, 1),
            telemetry_port: 12346,
            telemetry_path: "/metrics".into(),
            watchdog_enabled: true,
            watchdog_heartbeat_ratio: 0.5,
            watchdog_fallback_interval_sec: 15,
            health_check_timeout_sec: 3,
            health_check_interval_sec: 30,
            health_state_file: PathBuf::from(format!("{base}/health.state")),
            fail_mode: FailMode::FailOpen,
            failover_enabled: true,
            failover_mode: FailoverMode::Standby,
            failover_peer_host: None,
            failover_peer_port: 12345,
            failover_check_interval_sec: 30,
            failover_failure_threshold: 3,
            failover_auto_takeover: false,
            iptables_wait_sec: 5,
            iptables_chain_name: "TS_PEP".into(),
            rules_script_path: PathBuf::from(format!("{base}/tailscale-splitter-rules.sh")),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_match_deployed_splitter_conf() {
        let c = Config::default();
        assert_eq!(
            (c.bind_ipv4, c.bind_port, c.ipv6_enabled),
            (Ipv4Addr::new(100, 64, 0, 1), 12345, false)
        );
        assert_eq!(
            (
                c.netflix_scoping_enabled,
                c.quic_block_enabled,
                c.dns_redirect_enabled
            ),
            (false, true, true)
        );
        assert_eq!(
            (
                c.splice_enabled,
                c.tcp_user_timeout_ms,
                c.client_max_pacing_rate_bytes_per_sec
            ),
            (true, 60_000, 12_500_000)
        );
        assert_eq!(
            (c.tcp_notsent_lowat_bytes, c.debug_log_mode, c.fail_mode),
            (131_072, 0o640, FailMode::FailOpen)
        );
        assert!((c.watchdog_heartbeat_ratio - 0.5).abs() < f64::EPSILON);
    }
}
