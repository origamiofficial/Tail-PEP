#![allow(dead_code)]
use crate::config::types::Config;
use crate::error::AppError;
use crate::metrics::RejectReason;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
#[derive(Debug, Clone)]
pub struct SourceGuard {
    v4_cgnat: Ipv4Net,
    v6_tailnet: Ipv6Net,
    allowlist: Vec<IpAddr>,
}
impl SourceGuard {
    pub fn new(v4_cgnat: Ipv4Net, v6_tailnet: Ipv6Net, allowlist: &[IpAddr]) -> Self {
        let allowlist = allowlist.iter().map(IpAddr::to_canonical).collect();
        Self {
            v4_cgnat,
            v6_tailnet,
            allowlist,
        }
    }
    pub fn from_config(cfg: &Config) -> Self {
        Self::new(
            cfg.source_ipv4_cgnat_cidr,
            cfg.source_ipv6_tailnet_cidr,
            &cfg.source_allowlist,
        )
    }
    pub fn check(&self, src: IpAddr) -> Result<(), RejectReason> {
        let ip = src.to_canonical();
        let in_tailnet = match ip {
            IpAddr::V4(v4) => self.v4_cgnat.contains(&v4),
            IpAddr::V6(v6) => self.v6_tailnet.contains(&v6),
        };
        if !in_tailnet {
            return Err(RejectReason::SourceGuard);
        }
        if !self.allowlist.is_empty() && !self.allowlist.contains(&ip) {
            return Err(RejectReason::SourceGuard);
        }
        Ok(())
    }
}
#[derive(Debug, Clone)]
pub struct DestGuard {
    allowed_ports: Vec<u16>,
    require_public_global: bool,
    self_ips: Vec<IpAddr>,
}
impl DestGuard {
    pub fn new(allowed_ports: Vec<u16>, require_public_global: bool, self_ips: &[IpAddr]) -> Self {
        let mut g = Self {
            allowed_ports,
            require_public_global,
            self_ips: Vec::with_capacity(self_ips.len()),
        };
        for &ip in self_ips {
            g.add_self_ip(ip);
        }
        g
    }
    pub fn from_config(cfg: &Config) -> Self {
        let mut self_ips = vec![IpAddr::V4(cfg.bind_ipv4)];
        if let Some(v6) = cfg.bind_ipv6 {
            self_ips.push(IpAddr::V6(v6));
        }
        if cfg.telemetry_enabled {
            self_ips.push(IpAddr::V4(cfg.telemetry_bind_ipv4));
        }
        Self::new(
            cfg.allowed_dest_ports.clone(),
            cfg.dest_require_public_global,
            &self_ips,
        )
    }
    pub fn add_self_ip(&mut self, ip: IpAddr) {
        let canonical = ip.to_canonical();
        if !self.self_ips.contains(&canonical) {
            self.self_ips.push(canonical);
        }
    }
    pub fn check(&self, dst: SocketAddr) -> Result<(), RejectReason> {
        if !self.allowed_ports.contains(&dst.port()) {
            return Err(RejectReason::PortGuard);
        }
        let ip = dst.ip().to_canonical();
        if ip.is_unspecified() || ip.is_loopback() || self.self_ips.contains(&ip) {
            return Err(RejectReason::DestGuard);
        }
        if self.require_public_global && !is_public_global_ip(ip) {
            return Err(RejectReason::DestGuard);
        }
        Ok(())
    }
}
pub fn is_public_global_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_global_v4(v4),
        IpAddr::V6(v6) => is_public_global_v6(v6),
    }
}
pub fn is_public_global_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    let blocked = a == 0
        || a == 10
        || (a == 100 && (b & 0b1100_0000) == 64)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0b1111_0000) == 16)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !blocked
}
pub fn is_public_global_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.to_ipv4_mapped().is_some() {
        return false;
    }
    let [s0, s1, s2, s3, s4, s5, _, _] = v6.segments();
    let special = (s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0)
        || (s0 == 0x0064 && s1 == 0xff9b)
        || (s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0)
        || (s0 == 0x2001 && s1 == 0x0000)
        || (s0 == 0x2001 && s1 == 0x0002 && s2 == 0x0000)
        || (s0 == 0x2001 && (s1 & 0xfff0) == 0x0010)
        || (s0 == 0x2001 && (s1 & 0xfff0) == 0x0020)
        || (s0 == 0x2001 && s1 == 0x0db8)
        || s0 == 0x2002
        || (s0 == 0x3fff && (s1 & 0xf000) == 0)
        || (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 & 0xff00) == 0xff00;
    !special && (s0 & 0xe000) == 0x2000
}

const MAX_TRACKED_SOURCES: usize = 4_096;

#[derive(Debug, Default)]
struct SourceTracker {
    active: u32,
    recent: VecDeque<Instant>,
}

impl SourceTracker {
    fn prune(&mut self, now: Instant, window: Duration) {
        while self
            .recent
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) >= window)
        {
            self.recent.pop_front();
        }
    }
}

#[derive(Debug, Default)]
struct AdmissionState {
    global_active: u32,
    sources: HashMap<IpAddr, SourceTracker>,
}

#[derive(Debug)]
pub struct AdmissionLimiter {
    max_global: u32,
    max_per_source: u32,
    rate_limit: usize,
    rate_window: Duration,
    state: Mutex<AdmissionState>,
}

#[derive(Debug)]
#[must_use = "dropping AdmissionPermit releases global and per-source concurrency slots"]
pub struct AdmissionPermit {
    limiter: Arc<AdmissionLimiter>,
    ip: IpAddr,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        self.limiter.release(self.ip);
    }
}

impl AdmissionLimiter {
    pub fn new(
        max_global: u32,
        max_per_source: u32,
        rate_limit_per_source: u32,
        rate_window_sec: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_global,
            max_per_source,
            rate_limit: rate_limit_per_source as usize,
            rate_window: Duration::from_secs(rate_window_sec.max(1)),
            state: Mutex::new(AdmissionState::default()),
        })
    }

    pub fn from_config(cfg: &Config) -> Arc<Self> {
        Self::new(
            cfg.max_connections_global,
            cfg.max_connections_per_source,
            cfg.accept_rate_limit_per_source,
            cfg.accept_rate_window_sec,
        )
    }

    pub fn try_acquire(self: &Arc<Self>, src: IpAddr) -> Result<AdmissionPermit, RejectReason> {
        self.try_acquire_at(src, Instant::now())
    }

    pub fn try_acquire_at(
        self: &Arc<Self>,
        src: IpAddr,
        now: Instant,
    ) -> Result<AdmissionPermit, RejectReason> {
        let ip = src.to_canonical();
        let win = self.rate_window;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.sources.contains_key(&ip) && st.sources.len() >= MAX_TRACKED_SOURCES {
            st.sources.retain(|_, t| {
                t.prune(now, win);
                t.active > 0 || !t.recent.is_empty()
            });
            if st.sources.len() >= MAX_TRACKED_SOURCES {
                return Err(RejectReason::RateLimit);
            }
        }
        if let Some(t) = st.sources.get_mut(&ip) {
            t.prune(now, win);
            if t.recent.len() >= self.rate_limit {
                return Err(RejectReason::RateLimit);
            }
        } else if self.rate_limit == 0 {
            return Err(RejectReason::RateLimit);
        }
        if st.global_active >= self.max_global {
            return Err(RejectReason::GlobalCap);
        }
        if st.sources.get(&ip).map_or(0, |t| t.active) >= self.max_per_source {
            return Err(RejectReason::PerSourceCap);
        }
        st.global_active = st.global_active.saturating_add(1);
        let entry = st.sources.entry(ip).or_default();
        entry.active = entry.active.saturating_add(1);
        entry.recent.push_back(now);
        Ok(AdmissionPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    fn release(&self, ip: IpAddr) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.global_active = st.global_active.saturating_sub(1);
        if let Some(entry) = st.sources.get_mut(&ip) {
            entry.active = entry.active.saturating_sub(1);
            if entry.active == 0 && entry.recent.is_empty() {
                st.sources.remove(&ip);
            }
        }
    }

    pub fn global_active(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .global_active
    }

    pub fn source_active(&self, src: IpAddr) -> u32 {
        let ip = src.to_canonical();
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sources
            .get(&ip)
            .map_or(0, |t| t.active)
    }
}

const MAX_CIDR_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetflixCidrClassifier {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
    degraded_missing: bool,
}

impl NetflixCidrClassifier {
    pub fn degraded_empty() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
            degraded_missing: true,
        }
    }

    pub fn load_file(path: &Path) -> Result<Self, AppError> {
        let source = path.display().to_string();
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::degraded_empty()),
            Err(e) => return Err(AppError::Config(format!("{source}: {e}"))),
        };
        let mut bytes = Vec::new();
        file.take(MAX_CIDR_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| AppError::Config(format!("{source}: {e}")))?;
        if bytes.len() as u64 > MAX_CIDR_FILE_BYTES {
            return Err(AppError::Config(format!(
                "{source}:0: CIDR file exceeds 1 MiB size limit"
            )));
        }
        Self::parse_bytes(&source, &bytes)
    }

    pub fn from_config(cfg: &Config) -> Result<Self, AppError> {
        Self::load_file(&cfg.netflix_cidr_file)
    }

    pub fn parse_bytes(source: &str, bytes: &[u8]) -> Result<Self, AppError> {
        let text = std::str::from_utf8(bytes).map_err(|e| {
            let line = cidr_line_of_offset(bytes, e.valid_up_to());
            AppError::Config(format!("{source}:{line}: invalid UTF-8"))
        })?;
        Self::parse_str(source, text)
    }

    pub fn parse_str(source: &str, text: &str) -> Result<Self, AppError> {
        if let Some(pos) = text.find('\0') {
            let line = cidr_line_of_offset(text.as_bytes(), pos);
            return Err(AppError::Config(format!(
                "{source}:{line}: NUL byte not allowed"
            )));
        }
        if let Some(pos) = text.find('\r') {
            let line = cidr_line_of_offset(text.as_bytes(), pos);
            return Err(AppError::Config(format!(
                "{source}:{line}: CR (\\r) not allowed"
            )));
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (idx, line) in text.split('\n').enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim_start_matches([' ', '\t']);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            match line.parse::<IpNet>() {
                Ok(IpNet::V4(n)) => {
                    if n != n.trunc() {
                        return Err(AppError::Config(format!(
                            "{source}:{line_no}: non-canonical CIDR '{line}'"
                        )));
                    }
                    if !v4.contains(&n) {
                        v4.push(n);
                    }
                }
                Ok(IpNet::V6(n)) => {
                    if n != n.trunc() {
                        return Err(AppError::Config(format!(
                            "{source}:{line_no}: non-canonical CIDR '{line}'"
                        )));
                    }
                    if !v6.contains(&n) {
                        v6.push(n);
                    }
                }
                Err(_) => {
                    return Err(AppError::Config(format!(
                        "{source}:{line_no}: invalid CIDR '{line}'"
                    )));
                }
            }
        }
        Ok(Self {
            v4,
            v6,
            degraded_missing: false,
        })
    }

    pub fn is_degraded_missing(&self) -> bool {
        self.degraded_missing
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    pub fn v4_nets(&self) -> &[Ipv4Net] {
        &self.v4
    }
    pub fn v6_nets(&self) -> &[Ipv6Net] {
        &self.v6
    }
    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        self.v4.iter().any(|n| n.contains(&ip))
    }
    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        self.v6.iter().any(|n| n.contains(&ip))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }
}

fn cidr_line_of_offset(bytes: &[u8], offset: usize) -> usize {
    bytes[..offset].iter().filter(|&&b| b == b'\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_guard_cgnat_ula_and_allowlist() {
        let mut cfg = Config::default();
        let g = SourceGuard::from_config(&cfg);
        assert!(g.check("100.64.0.1".parse().unwrap()).is_ok());
        assert!(g.check("100.127.255.254".parse().unwrap()).is_ok());
        assert!(g.check("::ffff:100.64.0.2".parse().unwrap()).is_ok());
        assert!(g.check("fd7a:115c:a1e0::1234".parse().unwrap()).is_ok());
        assert_eq!(
            g.check("192.168.1.10".parse().unwrap()),
            Err(RejectReason::SourceGuard)
        );
        assert_eq!(
            g.check("8.8.8.8".parse().unwrap()),
            Err(RejectReason::SourceGuard)
        );
        assert_eq!(
            g.check("2606:4700::1".parse().unwrap()),
            Err(RejectReason::SourceGuard)
        );
        cfg.source_allowlist = vec![
            "100.64.0.10".parse().unwrap(),
            "fd7a:115c:a1e0::90".parse().unwrap(),
        ];
        let restricted = SourceGuard::from_config(&cfg);
        assert!(restricted.check("100.64.0.10".parse().unwrap()).is_ok());
        assert!(
            restricted
                .check("fd7a:115c:a1e0::90".parse().unwrap())
                .is_ok()
        );
        assert_eq!(
            restricted.check("100.64.0.11".parse().unwrap()),
            Err(RejectReason::SourceGuard)
        );
    }
    #[test]
    fn dest_guard_ports_public_global_metadata_and_self_bind() {
        let mut cfg = Config::default();
        let mut g = DestGuard::from_config(&cfg);
        g.add_self_ip("fd7a:115c:a1e0::84".parse().unwrap());
        for ok in [
            "1.1.1.1:443",
            "8.8.8.8:80",
            "[2606:4700:4700::1111]:443",
            "[::ffff:93.184.216.34]:443",
        ] {
            assert!(g.check(ok.parse().unwrap()).is_ok(), "expected ok for {ok}");
        }
        assert_eq!(
            g.check("1.1.1.1:22".parse().unwrap()),
            Err(RejectReason::PortGuard)
        );
        assert_eq!(
            g.check("1.1.1.1:8443".parse().unwrap()),
            Err(RejectReason::PortGuard)
        );
        let blocked = [
            "0.0.0.0:443",
            "10.0.0.1:443",
            "100.64.0.1:443",
            "100.64.0.1:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "172.16.0.1:443",
            "172.31.255.254:443",
            "192.0.0.1:443",
            "192.0.2.1:443",
            "192.88.99.1:443",
            "192.168.1.1:443",
            "198.18.0.1:443",
            "198.51.100.1:443",
            "203.0.113.1:443",
            "224.0.0.1:443",
            "240.0.0.1:443",
            "255.255.255.255:443",
            "[::ffff:169.254.169.254]:80",
            "[::]:443",
            "[::1]:443",
            "[64:ff9b::1.1.1.1]:443",
            "[100::1]:443",
            "[2001::1]:443",
            "[2001:2::1]:443",
            "[2001:10::1]:443",
            "[2001:20::1]:443",
            "[2001:db8::1]:443",
            "[2002:101:101::1]:443",
            "[3fff::1]:443",
            "[fd00:ec2::254]:80",
            "[fd7a:115c:a1e0::84]:443",
            "[fe80::1]:443",
            "[fec0::1]:443",
            "[ff02::1]:443",
        ];
        for dst in blocked {
            assert_eq!(
                g.check(dst.parse().unwrap()),
                Err(RejectReason::DestGuard),
                "expected reject for {dst}"
            );
        }
        cfg.dest_require_public_global = false;
        let relaxed = DestGuard::from_config(&cfg);
        assert!(relaxed.check("10.0.0.1:443".parse().unwrap()).is_ok());
        assert_eq!(
            relaxed.check("100.64.0.1:443".parse().unwrap()),
            Err(RejectReason::DestGuard)
        );
        assert_eq!(
            relaxed.check("127.0.0.1:443".parse().unwrap()),
            Err(RejectReason::DestGuard)
        );
    }
    #[test]
    fn admission_limiter_caps_and_raii_permit_release() {
        let lim = AdmissionLimiter::new(3, 2, 10, 10);
        let s1: IpAddr = "100.64.0.1".parse().unwrap();
        let s1_mapped: IpAddr = "::ffff:100.64.0.1".parse().unwrap();
        let s2: IpAddr = "100.64.0.2".parse().unwrap();
        let t0 = Instant::now();
        let p1 = lim.try_acquire_at(s1, t0).unwrap();
        let p2 = lim.try_acquire_at(s1_mapped, t0).unwrap();
        assert_eq!((lim.global_active(), lim.source_active(s1)), (2, 2));
        assert_eq!(
            lim.try_acquire_at(s1, t0).unwrap_err(),
            RejectReason::PerSourceCap
        );
        let p3 = lim.try_acquire_at(s2, t0).unwrap();
        assert_eq!(lim.global_active(), 3);
        assert_eq!(
            lim.try_acquire_at(s2, t0).unwrap_err(),
            RejectReason::GlobalCap
        );
        drop(p1);
        assert_eq!((lim.global_active(), lim.source_active(s1)), (2, 1));
        let p4 = lim.try_acquire_at(s1, t0).unwrap();
        assert_eq!((lim.global_active(), lim.source_active(s1)), (3, 2));
        drop((p2, p3, p4));
        assert_eq!(
            (
                lim.global_active(),
                lim.source_active(s1),
                lim.source_active(s2)
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn admission_limiter_sliding_window_rate_limit() {
        let cfg = Config {
            max_connections_global: 10,
            max_connections_per_source: 10,
            accept_rate_limit_per_source: 2,
            accept_rate_window_sec: 10,
            ..Config::default()
        };
        let lim = AdmissionLimiter::from_config(&cfg);
        let s1: IpAddr = "100.64.0.10".parse().unwrap();
        let s2: IpAddr = "fd7a:115c:a1e0::90".parse().unwrap();
        let t0 = Instant::now();
        drop(lim.try_acquire_at(s1, t0).unwrap());
        drop(lim.try_acquire_at(s1, t0 + Duration::from_secs(4)).unwrap());
        assert_eq!(
            lim.try_acquire_at(s1, t0 + Duration::from_secs(9))
                .unwrap_err(),
            RejectReason::RateLimit
        );
        drop(lim.try_acquire_at(s2, t0 + Duration::from_secs(9)).unwrap());
        drop(
            lim.try_acquire_at(s1, t0 + Duration::from_secs(10))
                .unwrap(),
        );
        assert_eq!(
            lim.try_acquire_at(s1, t0 + Duration::from_secs(12))
                .unwrap_err(),
            RejectReason::RateLimit
        );
        drop(
            lim.try_acquire_at(s1, t0 + Duration::from_secs(14))
                .unwrap(),
        );
    }
    #[test]
    fn netflix_cidr_classifier_parse_contains_and_file_load() {
        let raw =
            "# Netflix ranges\n  \t# indented\n\n45.57.0.0/17\n45.57.0.0/17\n2a00:86c0::/32\n";
        let cls = NetflixCidrClassifier::parse_str("netflix.txt", raw).unwrap();
        assert!(!cls.is_degraded_missing() && !cls.is_empty() && cls.len() == 2);
        assert_eq!((cls.v4_nets().len(), cls.v6_nets().len()), (1, 1));
        assert!(cls.contains("45.57.127.254".parse().unwrap()));
        assert!(cls.contains("::ffff:45.57.0.1".parse().unwrap()));
        assert!(!cls.contains("45.57.128.1".parse().unwrap()));
        assert!(cls.contains("2a00:86c0:1::1".parse().unwrap()));
        assert!(!cls.contains("2a00:86c1::1".parse().unwrap()));
        let path = std::env::temp_dir().join(format!("ts-nflx-{}.txt", std::process::id()));
        std::fs::write(&path, raw).unwrap();
        let from_file = NetflixCidrClassifier::load_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(from_file, cls);
        let missing =
            NetflixCidrClassifier::load_file(Path::new("/nonexistent/ts-nflx-missing.txt"))
                .unwrap();
        assert!(
            missing.is_degraded_missing() && missing.is_empty() && missing.v4_nets().is_empty()
        );
        assert!(!missing.contains("45.57.0.1".parse().unwrap()));
    }

    #[test]
    fn netflix_cidr_classifier_rejects_invalid_lines_with_location() {
        let bad_cases: &[(&str, &str)] = &[
            ("# ok\n45.57.0.1/17\n", "c.txt:2:"),
            ("2a00:86c0::1/32\n", "c.txt:1:"),
            ("45.57.0.0/17 # inline\n", "c.txt:1:"),
            (" 45.57.0.0/17\n", "c.txt:1:"),
            ("45.57.0.0\n", "c.txt:1:"),
            ("not-a-cidr\n", "c.txt:1:"),
            ("45.57.0.0/17\r\n", "c.txt:1:"),
            ("45.57.0.0/17\0\n", "c.txt:1:"),
        ];
        for (input, expect_loc) in bad_cases {
            let err = NetflixCidrClassifier::parse_str("c.txt", input)
                .unwrap_err()
                .to_string();
            assert!(err.contains(expect_loc), "input={input:?} err={err}");
        }
        let utf8_err = NetflixCidrClassifier::parse_bytes("c.txt", b"45.57.0.0/17\n\xff\n")
            .unwrap_err()
            .to_string();
        assert!(
            utf8_err.contains("c.txt:2:") && utf8_err.contains("UTF-8"),
            "err={utf8_err}"
        );
    }
}
