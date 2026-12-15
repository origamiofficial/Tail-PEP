#![allow(dead_code)]
use crate::{config::types::LogLevel, log::Logger};
use std::{
    array,
    fmt::Write,
    fs,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};
const LINUX_USER_HZ: f64 = 100.0;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    SourceGuard = 0,
    DestGuard = 1,
    PortGuard = 2,
    GlobalCap = 3,
    PerSourceCap = 4,
    RateLimit = 5,
    OrigDst = 6,
    OriginConnect = 7,
}
impl RejectReason {
    pub const ALL: [Self; 8] = [
        Self::SourceGuard,
        Self::DestGuard,
        Self::PortGuard,
        Self::GlobalCap,
        Self::PerSourceCap,
        Self::RateLimit,
        Self::OrigDst,
        Self::OriginConnect,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceGuard => "source_guard",
            Self::DestGuard => "dest_guard",
            Self::PortGuard => "port_guard",
            Self::GlobalCap => "global_cap",
            Self::PerSourceCap => "per_source_cap",
            Self::RateLimit => "rate_limit",
            Self::OrigDst => "orig_dst",
            Self::OriginConnect => "origin_connect",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    Connect = 0,
    FirstData = 1,
    Idle = 2,
}
impl TimeoutKind {
    pub const ALL: [Self; 3] = [Self::Connect, Self::FirstData, Self::Idle];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::FirstData => "first_data",
            Self::Idle => "idle",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Accept = 0,
    Relay = 1,
    ClientReset = 2,
    OriginReset = 3,
}
impl ErrorKind {
    pub const ALL: [Self; 4] = [
        Self::Accept,
        Self::Relay,
        Self::ClientReset,
        Self::OriginReset,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Relay => "relay",
            Self::ClientReset => "client_reset",
            Self::OriginReset => "origin_reset",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniBucket {
    NflxVideo = 0,
    Netflix = 1,
    NflxExt = 2,
    NflxSo = 3,
    Other = 4,
    Unknown = 5,
}
impl SniBucket {
    pub const ALL: [Self; 6] = [
        Self::NflxVideo,
        Self::Netflix,
        Self::NflxExt,
        Self::NflxSo,
        Self::Other,
        Self::Unknown,
    ];
    pub const fn summary_key(self) -> &'static str {
        match self {
            Self::NflxVideo => "sni_nflxvideo",
            Self::Netflix => "sni_netflix",
            Self::NflxExt => "sni_nflxext",
            Self::NflxSo => "sni_nflxso",
            Self::Other => "sni_other",
            Self::Unknown => "sni_unknown",
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStats {
    pub dropped: u64,
    pub suppressed: u64,
}
impl LogStats {
    pub fn from_logger(logger: &Logger) -> Self {
        Self {
            dropped: logger.dropped_count(),
            suppressed: logger.suppressed_count(),
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcStats {
    pub cpu_seconds: f64,
    pub rss_bytes: u64,
}
pub fn parse_proc_stat_cpu_secs(stat: &str) -> Option<f64> {
    let after = stat.rsplit_once(')')?.1;
    let mut parts = after.split_whitespace();
    let utime: u64 = parts.nth(11)?.parse().ok()?;
    let stime: u64 = parts.next()?.parse().ok()?;
    Some((utime.saturating_add(stime) as f64) / LINUX_USER_HZ)
}
pub fn parse_proc_status_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}
pub fn sample_proc_self() -> ProcStats {
    let cpu_seconds = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| parse_proc_stat_cpu_secs(&s))
        .unwrap_or(0.0);
    let rss_bytes = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_proc_status_rss_bytes(&s))
        .unwrap_or(0);
    ProcStats {
        cpu_seconds,
        rss_bytes,
    }
}
pub struct Metrics {
    started_at: Instant,
    accepted: AtomicU64,
    active: AtomicU64,
    peak: AtomicU64,
    closed: AtomicU64,
    rejected: [AtomicU64; 8],
    timeouts: [AtomicU64; 3],
    errors: [AtomicU64; 4],
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    splice_flows: AtomicU64,
    copy_flows: AtomicU64,
    splice_fallbacks: AtomicU64,
    splice_circuit_open: AtomicBool,
    bbr_ok: AtomicU64,
    bbr_fail: AtomicU64,
    sni_local: [AtomicU64; 6],
}
impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            accepted: AtomicU64::new(0),
            active: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            closed: AtomicU64::new(0),
            rejected: array::from_fn(|_| AtomicU64::new(0)),
            timeouts: array::from_fn(|_| AtomicU64::new(0)),
            errors: array::from_fn(|_| AtomicU64::new(0)),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            splice_flows: AtomicU64::new(0),
            copy_flows: AtomicU64::new(0),
            splice_fallbacks: AtomicU64::new(0),
            splice_circuit_open: AtomicBool::new(false),
            bbr_ok: AtomicU64::new(0),
            bbr_fail: AtomicU64::new(0),
            sni_local: array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    pub fn on_accept(&self) {
        self.accepted.fetch_add(1, Ordering::Relaxed);
        let cur = self
            .active
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.peak.fetch_max(cur, Ordering::Relaxed);
    }
    pub fn on_close(&self) {
        self.closed.fetch_add(1, Ordering::Relaxed);
        let mut cur = self.active.load(Ordering::Relaxed);
        while cur > 0 {
            match self.active.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }
    pub fn inc_rejected(&self, r: RejectReason) {
        self.rejected[r as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_timeout(&self, t: TimeoutKind) {
        self.timeouts[t as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_error(&self, e: ErrorKind) {
        self.errors[e as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub fn add_bytes(&self, up: u64, down: u64) {
        self.bytes_up.fetch_add(up, Ordering::Relaxed);
        self.bytes_down.fetch_add(down, Ordering::Relaxed);
    }
    pub fn inc_splice_flow(&self) {
        self.splice_flows.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_copy_flow(&self) {
        self.copy_flows.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_splice_fallback(&self) {
        self.splice_fallbacks.fetch_add(1, Ordering::Relaxed);
    }
    pub fn set_splice_circuit_open(&self, open: bool) {
        self.splice_circuit_open.store(open, Ordering::Relaxed);
    }
    pub fn is_splice_circuit_open(&self) -> bool {
        self.splice_circuit_open.load(Ordering::Relaxed)
    }
    pub fn record_bbr(&self, ok: bool) {
        if ok { &self.bbr_ok } else { &self.bbr_fail }.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_sni_local(&self, b: SniBucket) {
        self.sni_local[b as usize].fetch_add(1, Ordering::Relaxed);
    }
    pub fn sni_local_count(&self, b: SniBucket) -> u64 {
        self.sni_local[b as usize].load(Ordering::Relaxed)
    }
    pub fn active_count(&self) -> u64 {
        self.active.load(Ordering::Relaxed)
    }
    pub fn peak_count(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
    pub fn render_prometheus(&self, log: LogStats, proc_stats: Option<ProcStats>) -> String {
        let r = Ordering::Relaxed;
        let mut o = String::with_capacity(2048);
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_uptime_seconds Process uptime in seconds\n# TYPE tailscale_splitter_uptime_seconds gauge\ntailscale_splitter_uptime_seconds {}",
            self.uptime_secs()
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_connections_accepted_total Accepted split connections\n# TYPE tailscale_splitter_connections_accepted_total counter\ntailscale_splitter_connections_accepted_total {}",
            self.accepted.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_connections_active Active split connections\n# TYPE tailscale_splitter_connections_active gauge\ntailscale_splitter_connections_active {}",
            self.active.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_connections_peak Peak concurrent split connections\n# TYPE tailscale_splitter_connections_peak gauge\ntailscale_splitter_connections_peak {}",
            self.peak.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_connections_closed_total Closed split connections\n# TYPE tailscale_splitter_connections_closed_total counter\ntailscale_splitter_connections_closed_total {}",
            self.closed.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_connections_rejected_total Rejected connections by reason\n# TYPE tailscale_splitter_connections_rejected_total counter"
        );
        for reason in RejectReason::ALL {
            let _ = writeln!(
                o,
                "tailscale_splitter_connections_rejected_total{{reason=\"{}\"}} {}",
                reason.as_str(),
                self.rejected[reason as usize].load(r)
            );
        }
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_timeouts_total Connection timeouts by kind\n# TYPE tailscale_splitter_timeouts_total counter"
        );
        for kind in TimeoutKind::ALL {
            let _ = writeln!(
                o,
                "tailscale_splitter_timeouts_total{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.timeouts[kind as usize].load(r)
            );
        }
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_errors_total Proxy errors by kind\n# TYPE tailscale_splitter_errors_total counter"
        );
        for kind in ErrorKind::ALL {
            let _ = writeln!(
                o,
                "tailscale_splitter_errors_total{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.errors[kind as usize].load(r)
            );
        }
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_bytes_total Relayed payload bytes\n# TYPE tailscale_splitter_bytes_total counter\ntailscale_splitter_bytes_total{{direction=\"up\"}} {}\ntailscale_splitter_bytes_total{{direction=\"down\"}} {}",
            self.bytes_up.load(r),
            self.bytes_down.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_data_path_flows_total Flows by data path\n# TYPE tailscale_splitter_data_path_flows_total counter\ntailscale_splitter_data_path_flows_total{{path=\"splice\"}} {}\ntailscale_splitter_data_path_flows_total{{path=\"copy\"}} {}",
            self.splice_flows.load(r),
            self.copy_flows.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_splice_fallbacks_total Splice fallbacks to copy\n# TYPE tailscale_splitter_splice_fallbacks_total counter\ntailscale_splitter_splice_fallbacks_total {}",
            self.splice_fallbacks.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_splice_circuit_open Splice circuit breaker state\n# TYPE tailscale_splitter_splice_circuit_open gauge\ntailscale_splitter_splice_circuit_open {}",
            u8::from(self.splice_circuit_open.load(r))
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_bbr_setsockopt_total Per-socket BBR outcomes\n# TYPE tailscale_splitter_bbr_setsockopt_total counter\ntailscale_splitter_bbr_setsockopt_total{{result=\"ok\"}} {}\ntailscale_splitter_bbr_setsockopt_total{{result=\"fail\"}} {}",
            self.bbr_ok.load(r),
            self.bbr_fail.load(r)
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_log_dropped_total Dropped log writes\n# TYPE tailscale_splitter_log_dropped_total counter\ntailscale_splitter_log_dropped_total {}",
            log.dropped
        );
        let _ = writeln!(
            o,
            "# HELP tailscale_splitter_log_suppressed_total Rate-limited log entries\n# TYPE tailscale_splitter_log_suppressed_total counter\ntailscale_splitter_log_suppressed_total {}",
            log.suppressed
        );
        if let Some(ps) = proc_stats {
            let _ = writeln!(
                o,
                "# HELP tailscale_splitter_process_cpu_seconds_total Process user+sys CPU seconds\n# TYPE tailscale_splitter_process_cpu_seconds_total counter\ntailscale_splitter_process_cpu_seconds_total {:.3}",
                ps.cpu_seconds
            );
            let _ = writeln!(
                o,
                "# HELP tailscale_splitter_process_resident_memory_bytes Resident set size in bytes\n# TYPE tailscale_splitter_process_resident_memory_bytes gauge\ntailscale_splitter_process_resident_memory_bytes {}",
                ps.rss_bytes
            );
        }
        o
    }
    pub fn summary_fields(
        &self,
        log: LogStats,
        proc_stats: Option<ProcStats>,
    ) -> Vec<(&'static str, String)> {
        let r = Ordering::Relaxed;
        let rej_total: u64 = self.rejected.iter().map(|c| c.load(r)).sum();
        let to_total: u64 = self.timeouts.iter().map(|c| c.load(r)).sum();
        let err_total: u64 = self.errors.iter().map(|c| c.load(r)).sum();
        let mut f = vec![
            ("uptime_s", self.uptime_secs().to_string()),
            ("accepted", self.accepted.load(r).to_string()),
            ("active", self.active.load(r).to_string()),
            ("peak", self.peak.load(r).to_string()),
            ("closed", self.closed.load(r).to_string()),
            ("rejected", rej_total.to_string()),
            ("timeouts", to_total.to_string()),
            ("errors", err_total.to_string()),
            ("bytes_up", self.bytes_up.load(r).to_string()),
            ("bytes_down", self.bytes_down.load(r).to_string()),
            ("splice_flows", self.splice_flows.load(r).to_string()),
            ("copy_flows", self.copy_flows.load(r).to_string()),
            (
                "splice_fallbacks",
                self.splice_fallbacks.load(r).to_string(),
            ),
            (
                "splice_circuit_open",
                u8::from(self.splice_circuit_open.load(r)).to_string(),
            ),
            ("bbr_ok", self.bbr_ok.load(r).to_string()),
            ("bbr_fail", self.bbr_fail.load(r).to_string()),
            ("log_dropped", log.dropped.to_string()),
            ("log_suppressed", log.suppressed.to_string()),
        ];
        for b in SniBucket::ALL {
            f.push((
                b.summary_key(),
                self.sni_local[b as usize].load(r).to_string(),
            ));
        }
        if let Some(ps) = proc_stats {
            f.push(("cpu_sec", format!("{:.3}", ps.cpu_seconds)));
            f.push(("rss_bytes", ps.rss_bytes.to_string()));
        }
        f
    }
    pub fn log_summary(&self, logger: &Logger, proc_stats: Option<ProcStats>) {
        let owned = self.summary_fields(LogStats::from_logger(logger), proc_stats);
        let refs: Vec<(&str, &str)> = owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        logger.log(LogLevel::Info, "summary", &refs);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::LogConfig;
    #[test]
    fn counters_peak_prometheus_and_no_sni_leak() {
        let m = Metrics::new();
        m.on_accept();
        m.on_accept();
        m.on_close();
        m.on_close();
        m.on_close();
        assert_eq!((m.active_count(), m.peak_count()), (0, 2));
        m.inc_rejected(RejectReason::RateLimit);
        m.inc_rejected(RejectReason::DestGuard);
        m.inc_timeout(TimeoutKind::Idle);
        m.inc_error(ErrorKind::ClientReset);
        m.add_bytes(1_024, 65_536);
        m.inc_splice_flow();
        m.inc_copy_flow();
        m.inc_splice_fallback();
        m.set_splice_circuit_open(true);
        m.record_bbr(true);
        m.record_bbr(false);
        for b in SniBucket::ALL {
            m.inc_sni_local(b);
        }
        m.inc_sni_local(SniBucket::NflxVideo);
        assert_eq!(m.sni_local_count(SniBucket::NflxVideo), 2);
        let log = LogStats {
            dropped: 3,
            suppressed: 11,
        };
        let ps = ProcStats {
            cpu_seconds: 12.345,
            rss_bytes: 8_388_608,
        };
        let prom = m.render_prometheus(log, Some(ps));
        let lower = prom.to_ascii_lowercase();
        for forbidden in ["sni", "nflx", "netflix", "hostname", "destination="] {
            assert!(
                !lower.contains(forbidden),
                "leaked '{forbidden}' in prometheus output"
            );
        }
        for needle in [
            "tailscale_splitter_connections_accepted_total 2\n",
            "tailscale_splitter_connections_peak 2\n",
            "tailscale_splitter_connections_closed_total 3\n",
            "tailscale_splitter_connections_rejected_total{reason=\"rate_limit\"} 1\n",
            "tailscale_splitter_timeouts_total{kind=\"idle\"} 1\n",
            "tailscale_splitter_errors_total{kind=\"client_reset\"} 1\n",
            "tailscale_splitter_bytes_total{direction=\"up\"} 1024\n",
            "tailscale_splitter_bytes_total{direction=\"down\"} 65536\n",
            "tailscale_splitter_splice_circuit_open 1\n",
            "tailscale_splitter_bbr_setsockopt_total{result=\"ok\"} 1\n",
            "tailscale_splitter_bbr_setsockopt_total{result=\"fail\"} 1\n",
            "tailscale_splitter_log_dropped_total 3\n",
            "tailscale_splitter_log_suppressed_total 11\n",
            "tailscale_splitter_process_cpu_seconds_total 12.345\n",
            "tailscale_splitter_process_resident_memory_bytes 8388608\n",
        ] {
            assert!(prom.contains(needle), "missing {needle:?}");
        }
        let summary = m.summary_fields(log, Some(ps));
        assert!(
            summary
                .iter()
                .any(|(k, v)| *k == "sni_nflxvideo" && v == "2")
        );
        assert!(summary.iter().any(|(k, v)| *k == "sni_unknown" && v == "1"));
        assert!(
            summary
                .iter()
                .any(|(k, v)| *k == "cpu_sec" && v == "12.345")
        );
        assert!(
            summary
                .iter()
                .any(|(k, v)| *k == "rss_bytes" && v == "8388608")
        );
    }
    #[test]
    fn proc_parsers_and_log_summary_integration() {
        let stat = "42 (tailscale (1)) S 1 42 42 0 -1 4194304 10 0 0 0 175 25 0 0 20 0";
        assert!((parse_proc_stat_cpu_secs(stat).unwrap() - 2.0).abs() < f64::EPSILON);
        assert!(parse_proc_stat_cpu_secs("42 (x) S 1").is_none());
        let status = "Name:\ttailscale-splitter\nVmSize:\t  50000 kB\nVmRSS:\t   4096 kB\n";
        assert_eq!(parse_proc_status_rss_bytes(status), Some(4_194_304));
        assert!(parse_proc_status_rss_bytes("Name:\tx\n").is_none());
        let live = sample_proc_self();
        assert!(live.cpu_seconds.is_finite() && live.cpu_seconds >= 0.0 && live.rss_bytes > 0);
        let path = std::env::temp_dir().join(format!("ts-metrics-{}.log", std::process::id()));
        let _ = fs::remove_file(&path);
        let logger = Logger::new(LogConfig {
            stderr_enabled: false,
            stderr_level: LogLevel::Error,
            file_enabled: true,
            file_path: path.clone(),
            file_level: LogLevel::Info,
            max_bytes: 65_536,
            backup_count: 1,
            max_age_days: 1,
            file_mode: 0o640,
            rate_limit_per_min: 30,
        });
        let m = Metrics::new();
        m.inc_sni_local(SniBucket::Netflix);
        m.log_summary(&logger, Some(live));
        let txt = fs::read_to_string(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert!(
            txt.contains("event=summary")
                && txt.contains("sni_netflix=1")
                && txt.contains("rss_bytes=")
        );
    }
}
