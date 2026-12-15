#![allow(dead_code)]
use crate::{
    config::types::Config,
    error::AppError,
    rules::{self, IpFamily, RuleRunner, RulesEnv, RulesStatus},
    sys,
};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    os::{fd::AsFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub const EXIT_HEALTHY: u8 = 0;
pub const EXIT_UNHEALTHY: u8 = 1;
pub const EXIT_FAIL_OPEN_DONE: u8 = 2;
pub const DEFAULT_HEALTH_STATE_PATH: &str = "/run/tailscale-splitter/health.json";
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthMode {
    FailOpen,
    FailClosed,
}
impl HealthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailOpen => "fail-open",
            Self::FailClosed => "fail-closed",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthOptions {
    pub mode: HealthMode,
    pub state_path: Option<PathBuf>,
    pub dry_run: bool,
    pub probe_timeout: Duration,
}
impl Default for HealthOptions {
    fn default() -> Self {
        Self {
            mode: HealthMode::FailOpen,
            state_path: Some(PathBuf::from(DEFAULT_HEALTH_STATE_PATH)),
            dry_run: false,
            probe_timeout: Duration::from_secs(2),
        }
    }
}
impl HealthOptions {
    pub fn from_config(cfg: &Config) -> Self {
        let mode = match cfg.fail_mode {
            crate::config::types::FailMode::FailOpen => HealthMode::FailOpen,
            crate::config::types::FailMode::FailClosed => HealthMode::FailClosed,
        };
        Self {
            mode,
            state_path: Some(cfg.health_state_file.clone()),
            probe_timeout: Duration::from_secs(cfg.health_check_timeout_sec.max(1)),
            ..Self::default()
        }
    }
}
pub trait HealthProbe {
    fn probe_listener(&self, addr: SocketAddr, timeout: Duration) -> bool;
    fn probe_bbr(&self, algo: &str) -> bool;
    fn iface_ips(&self, iface: &str) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>);
}
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemHealthProbe;
impl HealthProbe for SystemHealthProbe {
    fn probe_listener(&self, addr: SocketAddr, timeout: Duration) -> bool {
        TcpStream::connect_timeout(&addr, timeout).is_ok()
    }
    fn probe_bbr(&self, algo: &str) -> bool {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|l| sys::set_and_verify_congestion_algo(l.as_fd(), algo))
            .is_ok()
    }
    fn iface_ips(&self, iface: &str) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
        let mut v4 = Vec::new();
        if let Ok(out) = Command::new("ip")
            .args(["-o", "-4", "addr", "show", "dev", iface])
            .output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut it = line.split_whitespace();
                while let Some(tok) = it.next() {
                    if tok == "inet"
                        && let Some(ip) = it
                            .next()
                            .and_then(|c| c.split('/').next())
                            .and_then(|s| s.parse().ok())
                    {
                        v4.push(ip);
                    }
                }
            }
        }
        let v6 = fs::read_to_string("/proc/net/if_inet6")
            .map(|raw| {
                sys::parse_proc_if_inet6(&raw)
                    .into_iter()
                    .filter(|e| e.iface == iface && (e.flags & 0x48) == 0)
                    .map(|e| e.addr)
                    .collect()
            })
            .unwrap_or_default();
        (v4, v6)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthReport {
    pub dry_run: bool,
    pub mode: HealthMode,
    pub timestamp_unix: u64,
    pub healthy: bool,
    pub exit_code: u8,
    pub listener_ok: bool,
    pub listener_v6_ok: Option<bool>,
    pub rules_present: bool,
    pub rules_ok: bool,
    pub bbr_ok: bool,
    pub stale_bind: bool,
    pub fail_open_triggered: bool,
    pub teardown_ok: Option<bool>,
    pub reasons: Vec<String>,
}
impl HealthReport {
    pub fn to_json(&self) -> String {
        let ob = |v: Option<bool>| match v {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        let rs = self
            .reasons
            .iter()
            .map(|r| json_quote(r))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"dry_run\":{},\"mode\":{},\"timestamp_unix\":{},\"healthy\":{},\"exit_code\":{},\"listener_ok\":{},\"listener_v6_ok\":{},\"rules_present\":{},\"rules_ok\":{},\"bbr_ok\":{},\"stale_bind\":{},\"fail_open_triggered\":{},\"teardown_ok\":{},\"reasons\":[{}]}}\n",
            self.dry_run,
            json_quote(self.mode.as_str()),
            self.timestamp_unix,
            self.healthy,
            self.exit_code,
            self.listener_ok,
            ob(self.listener_v6_ok),
            self.rules_present,
            self.rules_ok,
            self.bbr_ok,
            self.stale_bind,
            self.fail_open_triggered,
            ob(self.teardown_ok),
            rs
        )
    }
    pub fn render_summary(&self) -> String {
        if self.dry_run {
            return format!(
                "health dry-run mode={} no probes or writes executed\n",
                self.mode.as_str()
            );
        }
        format!(
            "health mode={} healthy={} exit={} listener_ok={} rules_present={} rules_ok={} bbr_ok={} stale_bind={} fail_open={}\n",
            self.mode.as_str(),
            self.healthy,
            self.exit_code,
            self.listener_ok,
            self.rules_present,
            self.rules_ok,
            self.bbr_ok,
            self.stale_bind,
            self.fail_open_triggered
        )
    }
}
fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
pub fn write_atomic_json(path: &Path, json: &str) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("health.json");
    let tmp = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
fn spec_dnat_ip(spec: &str) -> Option<IpAddr> {
    let mut it = spec.split_whitespace();
    while let Some(tok) = it.next() {
        if tok == "--to-destination" {
            return it.next()?.parse::<SocketAddr>().ok().map(|a| a.ip());
        }
    }
    None
}
fn check_stale_bind(
    cfg: &Config,
    iface_v4: &[Ipv4Addr],
    iface_v6: &[Ipv6Addr],
    bind_v6: Option<Ipv6Addr>,
    st: Option<&RulesStatus>,
) -> bool {
    if !iface_v4.contains(&cfg.bind_ipv4) {
        return true;
    }
    if cfg.ipv6_enabled
        && let Some(b6) = cfg.bind_ipv6
        && !iface_v6.contains(&b6)
    {
        return true;
    }
    if let Some(status) = st {
        for c in status
            .chains
            .iter()
            .filter(|c| c.table == "nat" && c.chain == cfg.iptables_chain_name)
        {
            for ip in c.specs.iter().map(String::as_str).filter_map(spec_dnat_ip) {
                match c.family {
                    IpFamily::V4 if ip != IpAddr::V4(cfg.bind_ipv4) => return true,
                    IpFamily::V6 if Some(ip) != bind_v6.map(IpAddr::V6) => return true,
                    _ => {}
                }
            }
        }
    }
    false
}
pub fn run_health<P: HealthProbe, R: RuleRunner>(
    cfg: &Config,
    opts: &HealthOptions,
    probe: &P,
    runner: &R,
) -> Result<HealthReport, AppError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if opts.dry_run {
        return Ok(HealthReport {
            dry_run: true,
            mode: opts.mode,
            timestamp_unix: ts,
            healthy: true,
            exit_code: EXIT_HEALTHY,
            listener_ok: false,
            listener_v6_ok: None,
            rules_present: false,
            rules_ok: false,
            bbr_ok: false,
            stale_bind: false,
            fail_open_triggered: false,
            teardown_ok: None,
            reasons: vec!["dry_run".into()],
        });
    }
    let (iface_v4, iface_v6) = probe.iface_ips(&cfg.tailscale_interface);
    let bind_v6 = cfg
        .ipv6_enabled
        .then(|| {
            cfg.bind_ipv6.or_else(|| {
                iface_v6
                    .iter()
                    .copied()
                    .find(|ip| cfg.bind_ipv6_prefix.contains(ip))
            })
        })
        .flatten();
    let v4_ok = probe.probe_listener(
        SocketAddr::from((cfg.bind_ipv4, cfg.bind_port)),
        opts.probe_timeout,
    );
    let listener_v6_ok = cfg.ipv6_enabled.then(|| {
        bind_v6.is_some_and(|ip| {
            probe.probe_listener(SocketAddr::from((ip, cfg.bind_port)), opts.probe_timeout)
        })
    });
    let listener_ok = v4_ok && listener_v6_ok.unwrap_or(true);
    let bbr_ok = probe.probe_bbr(&cfg.tcp_congestion_algo);
    let mut reasons = Vec::new();
    let env = RulesEnv {
        detected_bind_v6: bind_v6,
        resolv_conf: String::new(),
    };
    let status = match rules::query_status(runner, cfg) {
        Ok(s) => Some(s),
        Err(e) => {
            reasons.push(format!("rules_query_failed: {e}"));
            None
        }
    };
    let rules_present = status.as_ref().is_some_and(RulesStatus::has_any_active);
    let rules_ok = rules_present && rules::verify_setup(runner, cfg, &env).is_ok();
    let stale_bind = check_stale_bind(cfg, &iface_v4, &iface_v6, bind_v6, status.as_ref());
    if !listener_ok {
        reasons.push("listener_dead".into());
    }
    if stale_bind {
        reasons.push("stale_bind".into());
    }
    if !rules_ok {
        reasons.push(
            if rules_present {
                "rules_incomplete"
            } else {
                "rules_absent"
            }
            .into(),
        );
    }
    if !bbr_ok {
        reasons.push("bbr_unavailable".into());
    }
    let healthy = listener_ok && !stale_bind && rules_ok && bbr_ok;
    let (mut fail_open_triggered, mut teardown_ok, mut exit_code) = (
        false,
        None,
        if healthy {
            EXIT_HEALTHY
        } else {
            EXIT_UNHEALTHY
        },
    );
    if opts.mode == HealthMode::FailOpen && (!listener_ok || stale_bind) && rules_present {
        fail_open_triggered = true;
        match rules::teardown_rules(runner, cfg) {
            Ok(_) => {
                teardown_ok = Some(true);
                exit_code = EXIT_FAIL_OPEN_DONE;
                reasons.push("fail_open_teardown_done".into());
            }
            Err(e) => {
                teardown_ok = Some(false);
                exit_code = EXIT_UNHEALTHY;
                reasons.push(format!("fail_open_teardown_failed: {e}"));
            }
        }
    }
    let report = HealthReport {
        dry_run: false,
        mode: opts.mode,
        timestamp_unix: ts,
        healthy,
        exit_code,
        listener_ok,
        listener_v6_ok,
        rules_present,
        rules_ok,
        bbr_ok,
        stale_bind,
        fail_open_triggered,
        teardown_ok,
        reasons,
    };
    if let Some(ref path) = opts.state_path {
        write_atomic_json(path, &report.to_json())?;
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::CmdOutput;
    use std::cell::{Cell, RefCell};
    struct MockProbe {
        listener: bool,
        bbr: bool,
        v4: Vec<Ipv4Addr>,
        calls: Cell<usize>,
    }
    impl MockProbe {
        fn new(listener: bool, bbr: bool, v4: Vec<Ipv4Addr>) -> Self {
            Self {
                listener,
                bbr,
                v4,
                calls: Cell::new(0),
            }
        }
    }
    impl HealthProbe for MockProbe {
        fn probe_listener(&self, _: SocketAddr, _: Duration) -> bool {
            self.calls.set(self.calls.get() + 1);
            self.listener
        }
        fn probe_bbr(&self, _: &str) -> bool {
            self.calls.set(self.calls.get() + 1);
            self.bbr
        }
        fn iface_ips(&self, _: &str) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
            self.calls.set(self.calls.get() + 1);
            (self.v4.clone(), Vec::new())
        }
    }
    struct MockRunner {
        present: bool,
        valid_jump: bool,
        dnat_ip: &'static str,
        teardown_err: bool,
        ops: RefCell<Vec<String>>,
    }
    impl MockRunner {
        fn new(present: bool, valid_jump: bool, dnat_ip: &'static str, teardown_err: bool) -> Self {
            Self {
                present,
                valid_jump,
                dnat_ip,
                teardown_err,
                ops: RefCell::default(),
            }
        }
        fn had_teardown(&self) -> bool {
            self.ops.borrow().iter().any(|s| s.contains(" -X TS_PEP"))
        }
    }
    impl RuleRunner for MockRunner {
        fn run(&self, _: IpFamily, args: &[String]) -> io::Result<CmdOutput> {
            self.ops.borrow_mut().push(args.join(" "));
            let (op, target) = (args[4].as_str(), args[5].as_str());
            let ok = |s: &str| {
                Ok(CmdOutput {
                    status: Some(0),
                    stdout: s.into(),
                    stderr: String::new(),
                })
            };
            let err = |e: &str| {
                Ok(CmdOutput {
                    status: Some(1),
                    stdout: String::new(),
                    stderr: e.into(),
                })
            };
            if self.teardown_err && matches!(op, "-D" | "-F" | "-X") {
                return err("Permission denied");
            }
            if matches!(op, "-D" | "-F" | "-X") {
                return err("No chain/target/match by that name.");
            }
            match (op, target) {
                ("-S", "PREROUTING") => ok(if self.present && self.valid_jump {
                    "-A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP\n"
                } else {
                    "-P PREROUTING ACCEPT\n"
                }),
                ("-S", "TS_PEP") if self.present => ok(&format!(
                    "-N TS_PEP\n-A TS_PEP -p tcp --dport 443 -j DNAT --to-destination {}:12345\n",
                    self.dnat_ip
                )),
                ("-L", "TS_PEP") if self.present => {
                    ok("Chain TS_PEP\n0 0 DNAT tcp -- * * 0.0.0.0/0 0.0.0.0/0\n")
                }
                _ => err("No chain/target/match by that name."),
            }
        }
    }
    fn base_cfg() -> Config {
        Config {
            quic_block_enabled: false,
            dns_redirect_enabled: false,
            ..Config::default()
        }
    }
    #[test]
    fn healthy_unhealthy_no_teardown_and_atomic_json() {
        let cfg = base_cfg();
        let dir = std::env::temp_dir().join(format!("ts-health-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state = dir.join("health.json");
        let opts = HealthOptions {
            mode: HealthMode::FailOpen,
            state_path: Some(state.clone()),
            dry_run: false,
            probe_timeout: Duration::from_millis(50),
        };
        let r_ok = MockRunner::new(true, true, "100.64.0.1", false);
        let rep = run_health(
            &cfg,
            &opts,
            &MockProbe::new(true, true, vec![cfg.bind_ipv4]),
            &r_ok,
        )
        .unwrap();
        assert_eq!(
            (
                rep.healthy,
                rep.exit_code,
                rep.fail_open_triggered,
                r_ok.had_teardown()
            ),
            (true, EXIT_HEALTHY, false, false)
        );
        let json = fs::read_to_string(&state).unwrap();
        assert!(
            json.contains("\"healthy\":true")
                && json.contains("\"exit_code\":0")
                && rep.render_summary().contains("healthy=true")
        );
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().contains(".tmp."))
        );
        let r_bbr = MockRunner::new(true, true, "100.64.0.1", false);
        let rep_bbr = run_health(
            &cfg,
            &opts,
            &MockProbe::new(true, false, vec![cfg.bind_ipv4]),
            &r_bbr,
        )
        .unwrap();
        assert_eq!(
            (
                rep_bbr.exit_code,
                rep_bbr.bbr_ok,
                rep_bbr.fail_open_triggered,
                r_bbr.had_teardown()
            ),
            (EXIT_UNHEALTHY, false, false, false)
        );
        let r_inc = MockRunner::new(true, false, "100.64.0.1", false);
        let rep_inc = run_health(
            &cfg,
            &opts,
            &MockProbe::new(true, true, vec![cfg.bind_ipv4]),
            &r_inc,
        )
        .unwrap();
        assert_eq!(
            (
                rep_inc.exit_code,
                rep_inc.rules_ok,
                rep_inc.fail_open_triggered,
                r_inc.had_teardown()
            ),
            (EXIT_UNHEALTHY, false, false, false)
        );
        let r_abs = MockRunner::new(false, false, "100.64.0.1", false);
        let rep_abs = run_health(
            &cfg,
            &opts,
            &MockProbe::new(false, true, vec![cfg.bind_ipv4]),
            &r_abs,
        )
        .unwrap();
        assert_eq!(
            (
                rep_abs.exit_code,
                rep_abs.rules_present,
                rep_abs.fail_open_triggered,
                r_abs.had_teardown()
            ),
            (EXIT_UNHEALTHY, false, false, false)
        );
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn fail_open_fail_closed_stale_bind_and_dry_run() {
        let cfg = base_cfg();
        let fo = HealthOptions {
            mode: HealthMode::FailOpen,
            state_path: None,
            dry_run: false,
            probe_timeout: Duration::from_millis(50),
        };
        let fc = HealthOptions {
            mode: HealthMode::FailClosed,
            ..fo.clone()
        };
        let r1 = MockRunner::new(true, true, "100.64.0.1", false);
        let rep1 = run_health(
            &cfg,
            &fo,
            &MockProbe::new(false, true, vec![cfg.bind_ipv4]),
            &r1,
        )
        .unwrap();
        assert_eq!(
            (
                rep1.exit_code,
                rep1.fail_open_triggered,
                rep1.teardown_ok,
                r1.had_teardown()
            ),
            (EXIT_FAIL_OPEN_DONE, true, Some(true), true)
        );
        let r2 = MockRunner::new(true, true, "100.64.0.99", false);
        let rep2 = run_health(
            &cfg,
            &fo,
            &MockProbe::new(true, true, vec![cfg.bind_ipv4]),
            &r2,
        )
        .unwrap();
        assert_eq!(
            (
                rep2.stale_bind,
                rep2.exit_code,
                rep2.fail_open_triggered,
                r2.had_teardown()
            ),
            (true, EXIT_FAIL_OPEN_DONE, true, true)
        );
        let r3 = MockRunner::new(true, true, "100.64.0.1", false);
        let rep3 = run_health(&cfg, &fc, &MockProbe::new(false, true, Vec::new()), &r3).unwrap();
        assert_eq!(
            (
                rep3.stale_bind,
                rep3.exit_code,
                rep3.fail_open_triggered,
                r3.had_teardown()
            ),
            (true, EXIT_UNHEALTHY, false, false)
        );
        let r4 = MockRunner::new(true, true, "100.64.0.1", true);
        let rep4 = run_health(
            &cfg,
            &fo,
            &MockProbe::new(false, true, vec![cfg.bind_ipv4]),
            &r4,
        )
        .unwrap();
        assert_eq!(
            (rep4.exit_code, rep4.fail_open_triggered, rep4.teardown_ok),
            (EXIT_UNHEALTHY, true, Some(false))
        );
        let dry_path =
            std::env::temp_dir().join(format!("ts-health-dry-{}.json", std::process::id()));
        let _ = fs::remove_file(&dry_path);
        let dry_opts = HealthOptions {
            mode: HealthMode::FailOpen,
            state_path: Some(dry_path.clone()),
            dry_run: true,
            probe_timeout: Duration::from_millis(50),
        };
        let (p_dry, r_dry) = (
            MockProbe::new(false, false, Vec::new()),
            MockRunner::new(true, true, "100.64.0.1", false),
        );
        let rep_dry = run_health(&cfg, &dry_opts, &p_dry, &r_dry).unwrap();
        assert_eq!(
            (
                rep_dry.dry_run,
                rep_dry.exit_code,
                p_dry.calls.get(),
                r_dry.ops.borrow().len(),
                dry_path.exists()
            ),
            (true, EXIT_HEALTHY, 0, 0, false)
        );
        assert!(
            rep_dry.render_summary().contains("dry-run")
                && rep_dry.to_json().contains("\"dry_run\":true")
        );
    }
}
