#![deny(unsafe_code)]

mod asn;
mod config;
mod error;
mod failover;
mod guard;
mod health;
mod log;
mod metrics;
mod proxy;
mod relay;
mod rules;
mod sni;
mod splice_relay;
mod sys;
mod telemetry;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use error::{AppError, EXIT_OK};
use failover::FailoverDecision;
use guard::NetflixCidrClassifier;
use rules::SystemRuleRunner;
use std::sync::Arc;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/tail-pep/splitter.conf";
pub const CONFIG_ENV_VAR: &str = "TAILSCALE_SPLITTER_CONFIG";

const USAGE: &str = "\
Usage: tailscale-splitter [--config <PATH>] <COMMAND>
Commands: serve | rules <setup|teardown|status|dry-run setup|dry-run teardown> |
  health [--dry-run] | asn-refresh [--apply] | check-config | version |
  failover <check|takeover [--confirm-takeover]|withdraw [--confirm-withdraw]>
Exit codes: 0 ok/healthy, 1 error/unhealthy, 2 health fail-open, 64 usage, 69 not-implemented";

#[derive(Debug, PartialEq, Eq)]
struct Cli {
    config: Option<PathBuf>,
    command: Command,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve,
    Rules(RulesAction),
    Health { dry_run: bool },
    AsnRefresh { apply: bool },
    Failover(FailoverAction),
    CheckConfig,
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
enum RulesAction {
    Setup,
    Teardown,
    Status,
    DryRunSetup,
    DryRunTeardown,
}

#[derive(Debug, PartialEq, Eq)]
enum FailoverAction {
    Check,
    Takeover { confirm: bool },
    Withdraw { confirm: bool },
}

fn parse_args<I: IntoIterator<Item = S>, S: Into<String>>(args: I) -> Result<Cli, AppError> {
    let mut config: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        let val = if arg == "--config" {
            Some(
                iter.next()
                    .ok_or_else(|| AppError::Usage("--config requires a path".into()))?,
            )
        } else {
            arg.strip_prefix("--config=").map(str::to_owned)
        };
        if let Some(v) = val {
            if config.is_some() {
                return Err(AppError::Usage("--config specified more than once".into()));
            }
            if v.is_empty() {
                return Err(AppError::Usage("--config requires a non-empty path".into()));
            }
            config = Some(PathBuf::from(v));
        } else {
            rest.push(arg);
        }
    }
    let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
    let command = match refs.as_slice() {
        [] => return Err(AppError::Usage("missing subcommand".into())),
        ["-h" | "--help" | "help"] => Command::Help,
        ["version" | "--version" | "-V"] => Command::Version,
        ["serve"] => Command::Serve,
        ["check-config"] => Command::CheckConfig,
        ["rules", "setup"] => Command::Rules(RulesAction::Setup),
        ["rules", "teardown"] => Command::Rules(RulesAction::Teardown),
        ["rules", "status"] => Command::Rules(RulesAction::Status),
        ["rules", "dry-run", "setup"] => Command::Rules(RulesAction::DryRunSetup),
        ["rules", "dry-run", "teardown"] => Command::Rules(RulesAction::DryRunTeardown),
        ["health"] => Command::Health { dry_run: false },
        ["health", "--dry-run"] => Command::Health { dry_run: true },
        ["asn-refresh"] => Command::AsnRefresh { apply: false },
        ["asn-refresh", "--apply"] => Command::AsnRefresh { apply: true },
        ["failover", "check"] => Command::Failover(FailoverAction::Check),
        ["failover", "takeover"] => Command::Failover(FailoverAction::Takeover { confirm: false }),
        ["failover", "takeover", "--confirm-takeover"] => {
            Command::Failover(FailoverAction::Takeover { confirm: true })
        }
        ["failover", "withdraw"] => Command::Failover(FailoverAction::Withdraw { confirm: false }),
        ["failover", "withdraw", "--confirm-withdraw"] => {
            Command::Failover(FailoverAction::Withdraw { confirm: true })
        }
        _ => {
            return Err(AppError::Usage(format!(
                "invalid arguments: {}",
                rest.join(" ")
            )));
        }
    };
    Ok(Cli { config, command })
}

fn resolve_config_path(cli: Option<&Path>, env_val: Option<&str>) -> PathBuf {
    cli.map(Path::to_path_buf)
        .or_else(|| env_val.filter(|s| !s.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

fn run(cli: Cli, env_cfg: Option<&str>) -> Result<u8, AppError> {
    match cli.command {
        Command::Version => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            Ok(EXIT_OK)
        }
        Command::Help => {
            println!("{USAGE}");
            Ok(EXIT_OK)
        }
        Command::CheckConfig => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            let telemetry = if cfg.telemetry_enabled {
                format!(
                    "{}:{}{}",
                    cfg.telemetry_bind_ipv4, cfg.telemetry_port, cfg.telemetry_path
                )
            } else {
                "disabled".to_owned()
            };
            println!(
                "config ok: path={} bind={}:{} telemetry={telemetry}",
                path.display(),
                cfg.bind_ipv4,
                cfg.bind_port,
            );
            Ok(EXIT_OK)
        }
        Command::Serve => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            let logger = Arc::new(log::Logger::from_config(&cfg));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| AppError::Runtime(format!("tokio runtime init failed: {e}")))?;
            rt.block_on(proxy::run_server(
                &cfg,
                logger,
                proxy::ServeOptions::from_config(&cfg),
            ))?;
            Ok(EXIT_OK)
        }
        Command::Rules(action) => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            match action {
                RulesAction::Setup => {
                    let netflix = NetflixCidrClassifier::from_config(&cfg)?;
                    let env = rules::RulesEnv::detect(&cfg);
                    let rep = rules::setup_rules(&SystemRuleRunner, &cfg, &netflix, &env)?;
                    for w in &rep.warnings {
                        eprintln!("warning: {w}");
                    }
                    println!(
                        "rules setup ok: executed={} log_fallbacks={}",
                        rep.executed, rep.log_fallbacks
                    );
                }
                RulesAction::Teardown => {
                    let rep = rules::teardown_rules(&SystemRuleRunner, &cfg)?;
                    for w in &rep.warnings {
                        eprintln!("warning: {w}");
                    }
                    println!("rules teardown ok: executed={}", rep.executed);
                }
                RulesAction::Status => {
                    let st = rules::query_status(&SystemRuleRunner, &cfg)?;
                    print!("{}", st.render());
                }
                RulesAction::DryRunSetup => {
                    let netflix = NetflixCidrClassifier::from_config(&cfg)?;
                    let env = rules::RulesEnv::detect(&cfg);
                    let plan = rules::plan_setup(&cfg, &netflix, &env);
                    print!("{}", plan.render_dry_run());
                }
                RulesAction::DryRunTeardown => {
                    let plan = rules::plan_teardown(&cfg);
                    print!("{}", plan.render_dry_run());
                }
            }
            Ok(EXIT_OK)
        }
        Command::Health { dry_run } => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            let opts = health::HealthOptions {
                dry_run,
                ..health::HealthOptions::from_config(&cfg)
            };
            let rep =
                health::run_health(&cfg, &opts, &health::SystemHealthProbe, &SystemRuleRunner)?;
            print!("{}", rep.render_summary());
            Ok(rep.exit_code)
        }
        Command::AsnRefresh { apply } => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            let mut opts = asn::AsnRefreshOptions::from_config(&cfg);
            opts.apply = apply;
            let fetcher = asn::RipeStatFetcher::new(opts.timeout);
            let rep = asn::refresh_netflix_cidrs(&fetcher, &opts)?;
            print!("{}", rep.render_diff());
            Ok(EXIT_OK)
        }
        Command::Failover(action) => {
            let path = resolve_config_path(cli.config.as_deref(), env_cfg);
            let cfg = config::Config::load_file(&path)?;
            let (act, confirm) = match action {
                FailoverAction::Check => (failover::FailoverAction::Probe, false),
                FailoverAction::Takeover { confirm } => {
                    (failover::FailoverAction::Takeover, confirm)
                }
                FailoverAction::Withdraw { confirm } => {
                    (failover::FailoverAction::Withdraw, confirm)
                }
            };
            let opts = failover::FailoverOptions {
                confirm,
                ..failover::FailoverOptions::from_config(&cfg)
            };
            let netflix = NetflixCidrClassifier::from_config(&cfg)?;
            let env = rules::RulesEnv::detect(&cfg);
            let inputs = failover::FailoverRuleInputs {
                cfg: &cfg,
                netflix: &netflix,
                env: &env,
            };
            let rep = failover::run_failover_persisted(
                act,
                &opts,
                &inputs,
                &failover::TcpPeerProbe,
                &SystemRuleRunner,
            )?;
            print!("{}", rep.render());
            if rep.decision == FailoverDecision::ConfirmRequired {
                return Err(AppError::Usage(
                    "explicit confirmation flag required".into(),
                ));
            }
            Ok(EXIT_OK)
        }
    }
}

fn main() -> ExitCode {
    let env_cfg = std::env::var(CONFIG_ENV_VAR).ok();
    match parse_args(std::env::args().skip(1)).and_then(|cli| run(cli, env_cfg.as_deref())) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{err}");
            if matches!(err, AppError::Usage(_)) {
                eprintln!("{USAGE}");
            }
            ExitCode::from(err.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Command::*, FailoverAction::*, RulesAction::*, *};
    use crate::error::{EXIT_ERROR, EXIT_HEALTH_FAIL_OPEN, EXIT_NOT_IMPLEMENTED, EXIT_USAGE};

    #[test]
    fn parses_all_subcommands() {
        let cases: &[(&[&str], Command)] = &[
            (&["version"], Version),
            (&["--version"], Version),
            (&["-h"], Help),
            (&["serve"], Serve),
            (&["check-config"], CheckConfig),
            (&["rules", "setup"], Rules(Setup)),
            (&["rules", "teardown"], Rules(Teardown)),
            (&["rules", "status"], Rules(Status)),
            (&["rules", "dry-run", "setup"], Rules(DryRunSetup)),
            (&["rules", "dry-run", "teardown"], Rules(DryRunTeardown)),
            (&["health"], Health { dry_run: false }),
            (&["health", "--dry-run"], Health { dry_run: true }),
            (&["asn-refresh"], AsnRefresh { apply: false }),
            (&["asn-refresh", "--apply"], AsnRefresh { apply: true }),
            (&["failover", "check"], Failover(Check)),
            (
                &["failover", "takeover"],
                Failover(Takeover { confirm: false }),
            ),
            (
                &["failover", "takeover", "--confirm-takeover"],
                Failover(Takeover { confirm: true }),
            ),
            (
                &["failover", "withdraw"],
                Failover(Withdraw { confirm: false }),
            ),
            (
                &["failover", "withdraw", "--confirm-withdraw"],
                Failover(Withdraw { confirm: true }),
            ),
        ];
        for (argv, expected) in cases {
            assert_eq!(&parse_args(argv.iter().copied()).unwrap().command, expected);
        }
    }

    #[test]
    fn config_precedence_and_exit_codes() {
        let a = parse_args(["--config", "/etc/s.conf", "serve"]).unwrap();
        let b = parse_args(["serve", "--config=/etc/s.conf"]).unwrap();
        assert_eq!(a, b);
        let p = resolve_config_path;
        assert_eq!(
            p(a.config.as_deref(), Some("/e")),
            PathBuf::from("/etc/s.conf")
        );
        assert_eq!(p(None, Some("/e")), PathBuf::from("/e"));
        assert_eq!(p(None, Some("")), PathBuf::from(DEFAULT_CONFIG_PATH));
        assert_eq!(p(None, None), PathBuf::from(DEFAULT_CONFIG_PATH));
        let bad: &[&[&str]] = &[
            &[],
            &["x"],
            &["--config"],
            &["--config="],
            &["rules", "dry-run"],
            &["--config", "/a", "--config", "/b", "serve"],
            &["health", "--apply"],
            &["failover", "takeover", "--confirm-withdraw"],
        ];
        for argv in bad {
            assert_eq!(
                parse_args(argv.iter().copied()).unwrap_err().exit_code(),
                EXIT_USAGE
            );
        }
        let missing = parse_args(["--config", "/nonexistent/ts-missing.conf", "serve"]).unwrap();
        assert_eq!(run(missing, None).unwrap_err().exit_code(), EXIT_ERROR);
        assert_eq!(
            AppError::NotImplemented("x").exit_code(),
            EXIT_NOT_IMPLEMENTED
        );
        assert_eq!(
            run(parse_args(["version"]).unwrap(), None).unwrap(),
            EXIT_OK
        );
        assert_eq!(AppError::Config("x".into()).exit_code(), EXIT_ERROR);
        assert_eq!(
            AppError::HealthFailOpen("x".into()).exit_code(),
            EXIT_HEALTH_FAIL_OPEN
        );
        assert!(run(parse_args(["version"]).unwrap(), None).is_ok());
    }
}
