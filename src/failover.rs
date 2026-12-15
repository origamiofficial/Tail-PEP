#![allow(dead_code)]
use crate::{
    config::types::Config,
    error::AppError,
    guard::NetflixCidrClassifier,
    health::write_atomic_json,
    rules::{self, RuleRunner, RulesEnv},
};
use std::{
    fs, io,
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};
pub const DEFAULT_FAILOVER_THRESHOLD: u32 = 3;
pub const DEFAULT_FAILOVER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_FAILOVER_STATE_PATH: &str = "/run/tailscale-splitter/failover.json";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverAction {
    Probe,
    Takeover,
    Withdraw,
}
impl FailoverAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::Takeover => "takeover",
            Self::Withdraw => "withdraw",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverDecision {
    InertNoPeer,
    PeerHealthy,
    BelowThreshold,
    ThresholdReached,
    ConfirmRequired,
    DryRun,
    TakenOver,
    Withdrawn,
}
impl FailoverDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InertNoPeer => "inert_no_peer",
            Self::PeerHealthy => "peer_healthy",
            Self::BelowThreshold => "below_threshold",
            Self::ThresholdReached => "threshold_reached",
            Self::ConfirmRequired => "confirm_required",
            Self::DryRun => "dry_run",
            Self::TakenOver => "taken_over",
            Self::Withdrawn => "withdrawn",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverOptions {
    pub peer: Option<SocketAddr>,
    pub failure_threshold: u32,
    pub probe_timeout: Duration,
    pub confirm: bool,
    pub dry_run: bool,
    pub state_path: Option<PathBuf>,
}
impl Default for FailoverOptions {
    fn default() -> Self {
        Self {
            peer: None,
            failure_threshold: DEFAULT_FAILOVER_THRESHOLD,
            probe_timeout: DEFAULT_FAILOVER_PROBE_TIMEOUT,
            confirm: false,
            dry_run: false,
            state_path: Some(PathBuf::from(DEFAULT_FAILOVER_STATE_PATH)),
        }
    }
}
impl FailoverOptions {
    pub fn from_config(cfg: &Config) -> Self {
        let peer = cfg
            .failover_peer_host
            .map(|ip| SocketAddr::new(ip, cfg.failover_peer_port));
        Self {
            peer,
            failure_threshold: cfg.failover_failure_threshold.max(1),
            probe_timeout: Duration::from_secs(cfg.health_check_timeout_sec.max(1)),
            ..Self::default()
        }
    }
}
impl FailoverOptions {
    pub fn is_inert(&self) -> bool {
        self.peer.is_none()
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailoverState {
    pub consecutive_failures: u32,
    pub taken_over: bool,
}
impl FailoverState {
    pub fn to_json(self) -> String {
        format!(
            "{{\"consecutive_failures\":{},\"taken_over\":{}}}\n",
            self.consecutive_failures, self.taken_over
        )
    }
    pub fn from_json(raw: &str) -> Result<Self, AppError> {
        let body = raw
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .ok_or_else(|| AppError::Runtime("invalid failover state JSON".into()))?;
        let (mut fails, mut taken) = (None, None);
        for part in body.split(',') {
            let (k, v) = part
                .split_once(':')
                .ok_or_else(|| AppError::Runtime("invalid failover state field".into()))?;
            match k.trim() {
                "\"consecutive_failures\"" => {
                    fails =
                        Some(v.trim().parse::<u32>().map_err(|_| {
                            AppError::Runtime("invalid consecutive_failures".into())
                        })?)
                }
                "\"taken_over\"" => {
                    taken = Some(match v.trim() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(AppError::Runtime("invalid taken_over".into())),
                    })
                }
                _ => return Err(AppError::Runtime("unknown failover state field".into())),
            }
        }
        Ok(Self {
            consecutive_failures: fails
                .ok_or_else(|| AppError::Runtime("missing consecutive_failures".into()))?,
            taken_over: taken.ok_or_else(|| AppError::Runtime("missing taken_over".into()))?,
        })
    }
    pub fn load_or_default(path: &Path) -> Result<Self, AppError> {
        match fs::read_to_string(path) {
            Ok(raw) => Self::from_json(&raw),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    pub fn save(&self, path: &Path) -> Result<(), AppError> {
        write_atomic_json(path, &self.to_json())
    }
}
pub struct FailoverRuleInputs<'a> {
    pub cfg: &'a Config,
    pub netflix: &'a NetflixCidrClassifier,
    pub env: &'a RulesEnv,
}
pub trait PeerProbe {
    fn probe_peer(&self, peer: SocketAddr, timeout: Duration) -> bool;
}
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpPeerProbe;
impl PeerProbe for TcpPeerProbe {
    fn probe_peer(&self, peer: SocketAddr, timeout: Duration) -> bool {
        TcpStream::connect_timeout(&peer, timeout).is_ok()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverReport {
    pub action: FailoverAction,
    pub decision: FailoverDecision,
    pub peer: Option<SocketAddr>,
    pub peer_healthy: Option<bool>,
    pub consecutive_failures: u32,
    pub threshold: u32,
    pub taken_over: bool,
    pub rules_executed: usize,
    pub dry_run: bool,
}
impl FailoverReport {
    pub fn render(&self) -> String {
        let peer_s = self
            .peer
            .map_or_else(|| "none".to_owned(), |p| p.to_string());
        format!(
            "failover action={} decision={} peer={} failures={}/{} taken_over={} rules_executed={} dry_run={}\n",
            self.action.as_str(),
            self.decision.as_str(),
            peer_s,
            self.consecutive_failures,
            self.threshold,
            self.taken_over,
            self.rules_executed,
            self.dry_run
        )
    }
}
pub fn run_failover<P: PeerProbe, R: RuleRunner>(
    action: FailoverAction,
    opts: &FailoverOptions,
    state: &mut FailoverState,
    inputs: &FailoverRuleInputs<'_>,
    probe: &P,
    runner: &R,
) -> Result<FailoverReport, AppError> {
    let threshold = opts.failure_threshold.max(1);
    let make = |decision, peer_healthy, st: &FailoverState, rules_executed| FailoverReport {
        action,
        decision,
        peer: opts.peer,
        peer_healthy,
        consecutive_failures: st.consecutive_failures,
        threshold,
        taken_over: st.taken_over,
        rules_executed,
        dry_run: opts.dry_run,
    };
    let Some(peer) = opts.peer else {
        return Ok(make(FailoverDecision::InertNoPeer, None, state, 0));
    };
    if peer.ip().is_unspecified() {
        return Err(AppError::Config(
            "failover peer address must not be unspecified".into(),
        ));
    }
    match action {
        FailoverAction::Probe => {
            if opts.dry_run {
                return Ok(make(FailoverDecision::DryRun, None, state, 0));
            }
            let ok = probe.probe_peer(peer, opts.probe_timeout);
            let decision = if ok {
                state.consecutive_failures = 0;
                FailoverDecision::PeerHealthy
            } else {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                if state.consecutive_failures >= threshold {
                    FailoverDecision::ThresholdReached
                } else {
                    FailoverDecision::BelowThreshold
                }
            };
            Ok(make(decision, Some(ok), state, 0))
        }
        FailoverAction::Takeover => {
            if !opts.confirm {
                return Ok(make(FailoverDecision::ConfirmRequired, None, state, 0));
            }
            if state.consecutive_failures < threshold {
                return Ok(make(FailoverDecision::BelowThreshold, None, state, 0));
            }
            if opts.dry_run {
                return Ok(make(FailoverDecision::DryRun, None, state, 0));
            }
            let rep = rules::setup_rules(runner, inputs.cfg, inputs.netflix, inputs.env)?;
            state.taken_over = true;
            Ok(make(FailoverDecision::TakenOver, None, state, rep.executed))
        }
        FailoverAction::Withdraw => {
            if !opts.confirm {
                return Ok(make(FailoverDecision::ConfirmRequired, None, state, 0));
            }
            if opts.dry_run {
                return Ok(make(FailoverDecision::DryRun, None, state, 0));
            }
            let rep = rules::teardown_rules(runner, inputs.cfg)?;
            state.taken_over = false;
            state.consecutive_failures = 0;
            Ok(make(FailoverDecision::Withdrawn, None, state, rep.executed))
        }
    }
}
pub fn run_failover_persisted<P: PeerProbe, R: RuleRunner>(
    action: FailoverAction,
    opts: &FailoverOptions,
    inputs: &FailoverRuleInputs<'_>,
    probe: &P,
    runner: &R,
) -> Result<FailoverReport, AppError> {
    if opts.peer.is_none() {
        return run_failover(
            action,
            opts,
            &mut FailoverState::default(),
            inputs,
            probe,
            runner,
        );
    }
    let mut state = match opts.state_path.as_deref() {
        Some(p) => FailoverState::load_or_default(p)?,
        None => FailoverState::default(),
    };
    let report = run_failover(action, opts, &mut state, inputs, probe, runner)?;
    let should_save = !opts.dry_run
        && (matches!(
            report.decision,
            FailoverDecision::PeerHealthy
                | FailoverDecision::ThresholdReached
                | FailoverDecision::TakenOver
                | FailoverDecision::Withdrawn
        ) || (action == FailoverAction::Probe
            && report.decision == FailoverDecision::BelowThreshold));
    if should_save && let Some(ref p) = opts.state_path {
        state.save(p)?;
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{CmdOutput, IpFamily};
    use std::cell::{Cell, RefCell};
    struct MockProbe {
        results: &'static [bool],
        calls: Cell<usize>,
    }
    impl MockProbe {
        fn new(results: &'static [bool]) -> Self {
            Self {
                results,
                calls: Cell::new(0),
            }
        }
        fn calls(&self) -> usize {
            self.calls.get()
        }
    }
    impl PeerProbe for MockProbe {
        fn probe_peer(&self, _: SocketAddr, _: Duration) -> bool {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            self.results
                .get(idx)
                .copied()
                .unwrap_or_else(|| self.results.last().copied().unwrap_or(false))
        }
    }
    struct MockRunner {
        fail_dnat: bool,
        calls: RefCell<Vec<String>>,
    }
    impl MockRunner {
        fn new(fail_dnat: bool) -> Self {
            Self {
                fail_dnat,
                calls: RefCell::default(),
            }
        }
        fn count(&self) -> usize {
            self.calls.borrow().len()
        }
        fn has(&self, pat: &str) -> bool {
            self.calls.borrow().iter().any(|s| s.contains(pat))
        }
    }
    impl RuleRunner for MockRunner {
        fn run(&self, _: IpFamily, args: &[String]) -> io::Result<CmdOutput> {
            self.calls.borrow_mut().push(args.join(" "));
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
            if self.fail_dnat && args.iter().any(|a| a == "DNAT") {
                return err("DNAT failed");
            }
            match (args[4].as_str(), args[5].as_str()) {
                ("-D", _) => err("Bad rule"),
                ("-S", "TS_PEP") => ok("-N TS_PEP\n-A TS_PEP -j RETURN\n"),
                ("-S", "PREROUTING") => {
                    ok("-A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP\n")
                }
                _ => ok(""),
            }
        }
    }
    fn base_cfg() -> Config {
        Config {
            quic_block_enabled: false,
            dns_redirect_enabled: false,
            dest_require_public_global: false,
            ..Config::default()
        }
    }
    #[test]
    fn standby_inert_no_peer_and_invalid_peer() {
        let (cfg, nflx, env) = (
            base_cfg(),
            NetflixCidrClassifier::default(),
            RulesEnv::default(),
        );
        let inputs = FailoverRuleInputs {
            cfg: &cfg,
            netflix: &nflx,
            env: &env,
        };
        let path = std::env::temp_dir().join(format!("ts-fo-inert-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let opts = FailoverOptions {
            confirm: true,
            state_path: Some(path.clone()),
            ..FailoverOptions::default()
        };
        assert!(opts.is_inert() && !FailoverOptions::default().confirm);
        let (probe, runner) = (MockProbe::new(&[false]), MockRunner::new(false));
        for act in [
            FailoverAction::Probe,
            FailoverAction::Takeover,
            FailoverAction::Withdraw,
        ] {
            let r = run_failover_persisted(act, &opts, &inputs, &probe, &runner).unwrap();
            assert_eq!(
                (r.decision, r.rules_executed),
                (FailoverDecision::InertNoPeer, 0)
            );
        }
        assert_eq!(
            (probe.calls(), runner.count(), path.exists()),
            (0, 0, false)
        );
        let bad = FailoverOptions {
            peer: Some("0.0.0.0:12346".parse().unwrap()),
            ..opts
        };
        assert!(
            run_failover_persisted(FailoverAction::Probe, &bad, &inputs, &probe, &runner).is_err()
        );
    }
    #[test]
    fn peer_probe_threshold_reset_and_state_persistence() {
        let (cfg, nflx, env) = (
            base_cfg(),
            NetflixCidrClassifier::default(),
            RulesEnv::default(),
        );
        let inputs = FailoverRuleInputs {
            cfg: &cfg,
            netflix: &nflx,
            env: &env,
        };
        let path = std::env::temp_dir().join(format!("ts-fo-probe-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let opts = FailoverOptions {
            peer: Some("100.64.0.2:12346".parse().unwrap()),
            failure_threshold: 3,
            state_path: Some(path.clone()),
            ..FailoverOptions::default()
        };
        let (probe, runner) = (
            MockProbe::new(&[false, false, false, true]),
            MockRunner::new(false),
        );
        let r1 =
            run_failover_persisted(FailoverAction::Probe, &opts, &inputs, &probe, &runner).unwrap();
        let r2 =
            run_failover_persisted(FailoverAction::Probe, &opts, &inputs, &probe, &runner).unwrap();
        let r3 =
            run_failover_persisted(FailoverAction::Probe, &opts, &inputs, &probe, &runner).unwrap();
        assert_eq!(
            (
                r1.decision,
                r1.consecutive_failures,
                r2.decision,
                r2.consecutive_failures
            ),
            (
                FailoverDecision::BelowThreshold,
                1,
                FailoverDecision::BelowThreshold,
                2
            )
        );
        assert_eq!(
            (
                r3.decision,
                r3.consecutive_failures,
                FailoverState::load_or_default(&path)
                    .unwrap()
                    .consecutive_failures
            ),
            (FailoverDecision::ThresholdReached, 3, 3)
        );
        let r4 =
            run_failover_persisted(FailoverAction::Probe, &opts, &inputs, &probe, &runner).unwrap();
        assert_eq!(
            (r4.decision, r4.consecutive_failures, runner.count()),
            (FailoverDecision::PeerHealthy, 0, 0)
        );
        assert!(
            FailoverState::from_json("bad").is_err()
                && r3.render().contains("decision=threshold_reached")
        );
        let _ = fs::remove_file(&path);
    }
    #[test]
    fn takeover_and_withdraw_require_explicit_confirm_and_use_runner() {
        let (cfg, nflx, env) = (
            base_cfg(),
            NetflixCidrClassifier::default(),
            RulesEnv::default(),
        );
        let inputs = FailoverRuleInputs {
            cfg: &cfg,
            netflix: &nflx,
            env: &env,
        };
        let mut opts = FailoverOptions {
            peer: Some("100.64.0.2:12346".parse().unwrap()),
            failure_threshold: 2,
            confirm: true,
            ..FailoverOptions::default()
        };
        let (probe, runner) = (MockProbe::new(&[false]), MockRunner::new(false));
        let mut st = FailoverState {
            consecutive_failures: 1,
            taken_over: false,
        };
        assert_eq!(
            run_failover(
                FailoverAction::Takeover,
                &opts,
                &mut st,
                &inputs,
                &probe,
                &runner
            )
            .unwrap()
            .decision,
            FailoverDecision::BelowThreshold
        );
        st.consecutive_failures = 2;
        opts.confirm = false;
        assert_eq!(
            run_failover(
                FailoverAction::Takeover,
                &opts,
                &mut st,
                &inputs,
                &probe,
                &runner
            )
            .unwrap()
            .decision,
            FailoverDecision::ConfirmRequired
        );
        opts.confirm = true;
        opts.dry_run = true;
        assert_eq!(
            run_failover(
                FailoverAction::Takeover,
                &opts,
                &mut st,
                &inputs,
                &probe,
                &runner
            )
            .unwrap()
            .decision,
            FailoverDecision::DryRun
        );
        assert_eq!((runner.count(), st.taken_over), (0, false));
        opts.dry_run = false;
        let tk = run_failover(
            FailoverAction::Takeover,
            &opts,
            &mut st,
            &inputs,
            &probe,
            &runner,
        )
        .unwrap();
        assert!(
            tk.decision == FailoverDecision::TakenOver
                && tk.rules_executed > 0
                && st.taken_over
                && runner.has("-A PREROUTING")
        );
        opts.confirm = false;
        assert_eq!(
            run_failover(
                FailoverAction::Withdraw,
                &opts,
                &mut st,
                &inputs,
                &probe,
                &runner
            )
            .unwrap()
            .decision,
            FailoverDecision::ConfirmRequired
        );
        let calls_before = runner.count();
        opts.confirm = true;
        opts.dry_run = true;
        assert_eq!(
            run_failover(
                FailoverAction::Withdraw,
                &opts,
                &mut st,
                &inputs,
                &probe,
                &runner
            )
            .unwrap()
            .decision,
            FailoverDecision::DryRun
        );
        assert_eq!((runner.count(), st.taken_over), (calls_before, true));
        opts.dry_run = false;
        let wd = run_failover(
            FailoverAction::Withdraw,
            &opts,
            &mut st,
            &inputs,
            &probe,
            &runner,
        )
        .unwrap();
        assert!(
            wd.decision == FailoverDecision::Withdrawn
                && wd.rules_executed > 0
                && !st.taken_over
                && st.consecutive_failures == 0
                && runner.has("-X TS_PEP")
        );
        let fail_runner = MockRunner::new(true);
        st.consecutive_failures = 2;
        let err = run_failover(
            FailoverAction::Takeover,
            &opts,
            &mut st,
            &inputs,
            &probe,
            &fail_runner,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("fail-open rollback=ok") && !st.taken_over);
    }
}
