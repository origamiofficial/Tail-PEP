use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_tailscale-splitter");
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempConf(PathBuf);

impl TempConf {
    fn write(name: &str, body: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ts-splitter-{name}-{}-{id}.conf",
            std::process::id()
        ));
        fs::write(&path, body).expect("write temp config");
        Self(path)
    }
}

impl Drop for TempConf {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run_bin(args: &[&str], env_cfg: Option<&str>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_remove("TAILSCALE_SPLITTER_CONFIG");
    if let Some(val) = env_cfg {
        cmd.env("TAILSCALE_SPLITTER_CONFIG", val);
    }
    cmd.output().expect("execute tailscale-splitter binary")
}

const FULL_SAMPLE: &str = "\
# Deployed 93-key sample (baseline untuned 0-disabled socket opts)
TAILSCALE_INTERFACE=tailscale0
BIND_IPV4=100.64.0.1
BIND_PORT=12345
LISTEN_BACKLOG=1024
IPV6_ENABLED=false
BIND_IPV6=
BIND_IPV6_PREFIX=fd7a:115c:a1e0::/48
SOURCE_IPV4_CGNAT_CIDR=100.64.0.0/10
SOURCE_IPV6_TAILNET_CIDR=fd7a:115c:a1e0::/48
SOURCE_ALLOWLIST=
ALLOWED_DEST_PORTS=80,443
DEST_REQUIRE_PUBLIC_GLOBAL=true
NETFLIX_SCOPING_ENABLED=false
NETFLIX_CIDR_FILE=/etc/tail-pep/netflix-cidrs.txt
NETFLIX_BYPASS_LOG_ENABLED=true
NETFLIX_BYPASS_LOG_LIMIT=10/min
NETFLIX_BYPASS_LOG_BURST=20
NETFLIX_BYPASS_LOG_PREFIX=TS_PEP_BYPASS:
ASN_REFRESH_ASNS=2906,40027
QUIC_BLOCK_ENABLED=true
QUIC_BLOCK_LOG_ENABLED=true
QUIC_BLOCK_LOG_LIMIT=10/min
QUIC_BLOCK_LOG_BURST=20
QUIC_BLOCK_LOG_PREFIX=TS_PEP_QUIC:
DNS_REDIRECT_ENABLED=true
DNS_RESOLVER_IPV4=
DNS_RESOLVER_IPV6=
DNS_FALLBACK_IPV4=1.1.1.1
DNS_FALLBACK_IPV6=2606:4700:4700::1111
DNS_EXEMPT_IPV4=100.100.100.100/32
DNS_EXEMPT_IPV6=fd7a:115c:a1e0::53/128
CONNECT_TIMEOUT_SEC=10
FIRST_DATA_TIMEOUT_SEC=30
IDLE_TIMEOUT_SEC=900
SHUTDOWN_DRAIN_SEC=10
TCP_KEEPALIVE_ENABLED=true
TCP_KEEPIDLE_SEC=60
TCP_KEEPINTVL_SEC=15
TCP_KEEPCNT=4
TCP_USER_TIMEOUT_MS=0
MAX_CONNECTIONS_GLOBAL=512
MAX_CONNECTIONS_PER_SOURCE=128
ACCEPT_RATE_LIMIT_PER_SOURCE=60
ACCEPT_RATE_WINDOW_SEC=10
ACCEPT_ERROR_BACKOFF_INITIAL_MS=50
ACCEPT_ERROR_BACKOFF_MAX_MS=1000
TCP_NODELAY_ENABLED=false
TCP_CONGESTION_ALGO=bbr
BBR_REQUIRE_STARTUP_PROBE=true
BBR_TUNING_ENABLED=true
CLIENT_MAX_PACING_RATE_BYTES_PER_SEC=0
ORIGIN_MAX_PACING_RATE_BYTES_PER_SEC=0
TCP_NOTSENT_LOWAT_BYTES=0
COPY_CHUNK_BYTES=65536
WRITE_DRAIN_THRESHOLD_BYTES=262144
STREAM_READ_LIMIT_BYTES=262144
WRITE_BUFFER_HIGH_BYTES=524288
WRITE_BUFFER_LOW_BYTES=131072
SPLICE_ENABLED=true
SPLICE_CHUNK_BYTES=65536
SPLICE_PIPE_SIZE_BYTES=262144
LOG_LEVEL=debug
DEBUG_LOG_ENABLED=true
DEBUG_LOG_PATH=/var/log/tail-pep/debug.log
DEBUG_LOG_LEVEL=debug
DEBUG_LOG_MAX_BYTES=20971520
DEBUG_LOG_BACKUP_COUNT=7
DEBUG_LOG_MAX_AGE_DAYS=7
DEBUG_LOG_MODE=0640
ERROR_LOG_RATE_LIMIT_PER_MIN=30
SUMMARY_LOG_INTERVAL_SEC=60
RESOURCE_METRICS_ENABLED=true
TELEMETRY_ENABLED=true
TELEMETRY_BIND_IPV4=100.64.0.1
TELEMETRY_PORT=12346
TELEMETRY_PATH=/metrics
WATCHDOG_ENABLED=true
WATCHDOG_HEARTBEAT_RATIO=0.5
WATCHDOG_FALLBACK_INTERVAL_SEC=15
HEALTH_CHECK_TIMEOUT_SEC=3
HEALTH_CHECK_INTERVAL_SEC=30
HEALTH_STATE_FILE=/etc/tail-pep/health.state
FAIL_MODE=fail-open
FAILOVER_ENABLED=true
FAILOVER_MODE=standby
FAILOVER_PEER_HOST=
FAILOVER_PEER_PORT=12345
FAILOVER_CHECK_INTERVAL_SEC=30
FAILOVER_FAILURE_THRESHOLD=3
FAILOVER_AUTO_TAKEOVER=false
IPTABLES_WAIT_SEC=5
IPTABLES_CHAIN_NAME=TS_PEP
RULES_SCRIPT_PATH=/usr/local/bin/tail-pep
";

#[test]
fn check_config_accepts_valid_full_sample_via_cli_and_env() {
    let tmp = TempConf::write("full", FULL_SAMPLE);
    let p = tmp.0.to_str().unwrap();
    let out = run_bin(&["--config", p, "check-config"], None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("config ok:"));
    assert!(stdout.contains("bind=100.64.0.1:12345"));
    assert!(stdout.contains("telemetry=100.64.0.1:12346/metrics"));

    let env_out = run_bin(&["check-config"], Some(p));
    assert_eq!(env_out.status.code(), Some(0));
    assert_eq!(env_out.stdout, out.stdout);
}

#[test]
fn check_config_rejects_unknown_key() {
    let tmp = TempConf::write("unknown", "BIND_PORT=12345\nBOGUS_KEY=1\n");
    let out = run_bin(&["--config", tmp.0.to_str().unwrap(), "check-config"], None);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(":2:") && stderr.contains("unknown key 'BOGUS_KEY'"),
        "stderr={stderr}"
    );
}

#[test]
fn check_config_rejects_cross_field_violation() {
    let body = "MAX_CONNECTIONS_GLOBAL=64\nMAX_CONNECTIONS_PER_SOURCE=128\n";
    let tmp = TempConf::write("cross", body);
    let out = run_bin(&["--config", tmp.0.to_str().unwrap(), "check-config"], None);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("MAX_CONNECTIONS_PER_SOURCE"),
        "stderr={stderr}"
    );
}

#[test]
fn check_config_rejects_missing_file() {
    let missing = "/nonexistent/tailscale-splitter-does-not-exist.conf";
    let out = run_bin(&["--config", missing, "check-config"], None);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("config error:") && stderr.contains(missing),
        "stderr={stderr}"
    );
}

#[test]
fn version_subcommand_still_works() {
    let out = run_bin(&["version"], None);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "tailscale-splitter 0.1.0\n"
    );
}
