use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
static SEQ: AtomicU64 = AtomicU64::new(0);
fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tailscale-splitter")
}
fn run_args(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}
fn code(out: &Output) -> Option<i32> {
    out.status.code()
}
fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn test_conf(tag: &str, extra: &str) -> (TempDir, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ts-e2e-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("splitter.conf");
    let cidr = dir.join("netflix-cidrs.txt");
    fs::write(&cidr, "45.57.0.0/17\n").unwrap();
    let conf = format!(
        "NETFLIX_CIDR_FILE={}\nDNS_REDIRECT_ENABLED=false\n{extra}",
        cidr.display()
    );
    fs::write(&path, conf).unwrap();
    (TempDir(dir), path)
}
fn run_conf(conf: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.arg("--config").arg(conf).args(args);
    cmd.output().unwrap()
}
#[test]
fn e2e_rules_dry_run_health_and_failover_inert() {
    let (_d, conf) = test_conf("rules", "");
    let dry_setup = run_conf(&conf, &["rules", "dry-run", "setup"]);
    let ds = stdout(&dry_setup);
    assert_eq!(code(&dry_setup), Some(0), "{}", stderr(&dry_setup));
    assert!(ds.contains("iptables -w 5 -t nat -N TS_PEP") && ds.contains("TS_PEP_QUIC"));
    assert!(!ds.contains("TS_PEP_DNS") && !ds.contains("ip6tables"));
    let dry_td = run_conf(&conf, &["rules", "dry-run", "teardown"]);
    let dt = stdout(&dry_td);
    assert_eq!(code(&dry_td), Some(0), "{}", stderr(&dry_td));
    assert!(
        dt.contains("-X TS_PEP # ignore-if-missing")
            && dt.contains("-X TS_PEP_QUIC # ignore-if-missing")
    );
    assert!(dt.contains("-X TS_PEP_DNS # ignore-if-missing") && dt.contains("ip6tables"));
    let health = run_conf(&conf, &["health", "--dry-run"]);
    assert_eq!(code(&health), Some(0), "{}", stderr(&health));
    assert!(stdout(&health).contains("dry-run"));
    for args in [
        &["failover", "check"][..],
        &["failover", "takeover"][..],
        &["failover", "takeover", "--confirm-takeover"][..],
        &["failover", "withdraw", "--confirm-withdraw"][..],
    ] {
        let out = run_conf(&conf, args);
        assert_eq!(code(&out), Some(0), "{args:?}: {}", stderr(&out));
        assert!(stdout(&out).contains("decision=inert_no_peer"), "{args:?}");
    }
}
#[test]
fn e2e_asn_refresh_dry_run_validation_and_usage_exit_codes() {
    let (_d, conf) = test_conf("asn", "ASN_REFRESH_ASNS=0\n");
    let out = run_conf(&conf, &["asn-refresh"]);
    assert_eq!(code(&out), Some(1));
    assert!(stderr(&out).to_ascii_lowercase().contains("asn"));
    let missing = run_args(&[
        "--config",
        "/nonexistent/ts-e2e-missing.conf",
        "rules",
        "dry-run",
        "setup",
    ]);
    assert_eq!(code(&missing), Some(1));
    for args in [
        &["failover", "bogus"][..],
        &["rules", "bogus"][..],
        &["asn-refresh", "--bogus"][..],
        &["health", "--bogus"][..],
        &["serve", "--bogus"][..],
    ] {
        let out = run_args(args);
        assert_eq!(code(&out), Some(64), "{args:?}");
        assert!(stderr(&out).contains("Usage:"), "{args:?}");
    }
    let v = run_args(&["version"]);
    assert_eq!(code(&v), Some(0));
    assert!(stdout(&v).contains("tailscale-splitter "));
}
