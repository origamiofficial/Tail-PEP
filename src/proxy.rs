#![allow(dead_code)]
use crate::{
    config::types::{Config, LogLevel},
    error::AppError,
    guard::{AdmissionLimiter, DestGuard, NetflixCidrClassifier, SourceGuard},
    log::Logger,
    metrics::{Metrics, RejectReason, SniBucket, TimeoutKind},
    relay::RelayStats,
    splice_relay::{RelayOptions, SpliceCircuitBreaker, relay_splice_or_copy},
    sys::{self, KeepaliveParams},
    telemetry::{TelemetryConfig, TelemetryServer},
};
use rustix::net::sockopt::set_ipv6_v6only;
use std::{
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::{AsFd, BorrowedFd},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::watch,
    task::JoinSet,
};

pub trait OrigDstResolver: Send + Sync {
    fn resolve(&self, client: &TcpStream, peer: SocketAddr) -> io::Result<SocketAddr>;
}
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelOrigDst;
impl OrigDstResolver for KernelOrigDst {
    fn resolve(&self, client: &TcpStream, peer: SocketAddr) -> io::Result<SocketAddr> {
        sys::original_dst(
            client.as_fd(),
            matches!(peer.ip().to_canonical(), IpAddr::V6(_)),
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketLeg {
    Client,
    Origin,
}
impl SocketLeg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Origin => "origin",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketTuning {
    pub tcp_nodelay: bool,
    pub congestion_algo: String,
    pub bbr_tuning_enabled: bool,
    pub client_pacing_bps: u64,
    pub origin_pacing_bps: u64,
    pub notsent_lowat_bytes: u32,
    pub user_timeout_ms: u32,
    pub keepalive: KeepaliveParams,
}
impl SocketTuning {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            tcp_nodelay: cfg.tcp_nodelay_enabled,
            congestion_algo: cfg.tcp_congestion_algo.clone(),
            bbr_tuning_enabled: cfg.bbr_tuning_enabled,
            client_pacing_bps: cfg.client_max_pacing_rate_bytes_per_sec,
            origin_pacing_bps: cfg.origin_max_pacing_rate_bytes_per_sec,
            notsent_lowat_bytes: cfg.tcp_notsent_lowat_bytes,
            user_timeout_ms: cfg.tcp_user_timeout_ms,
            keepalive: KeepaliveParams {
                enabled: cfg.tcp_keepalive_enabled,
                idle_sec: cfg.tcp_keepidle_sec,
                intvl_sec: cfg.tcp_keepintvl_sec,
                count: cfg.tcp_keepcnt,
            },
        }
    }
}
pub fn apply_socket_tuning(
    fd: BorrowedFd<'_>,
    leg: SocketLeg,
    t: &SocketTuning,
    m: &Metrics,
    log: &Logger,
) {
    let ls = leg.as_str();
    let warn = |cls: &str, opt: &str, e: &io::Error| {
        log.log_rate_limited(
            LogLevel::Warning,
            cls,
            "sockopt_failed",
            &[("leg", ls), ("opt", opt), ("err", &e.to_string())],
        );
    };
    if let Err(e) = sys::set_tcp_nodelay(fd, t.tcp_nodelay) {
        warn("sockopt_nodelay", "tcp_nodelay", &e);
    }
    if let Err(e) = sys::set_keepalive(fd, t.keepalive) {
        warn("sockopt_keepalive", "keepalive", &e);
    }
    if t.user_timeout_ms > 0
        && let Err(e) = sys::set_tcp_user_timeout(fd, t.user_timeout_ms)
    {
        warn("sockopt_user_timeout", "tcp_user_timeout", &e);
    }
    match sys::set_and_verify_congestion_algo(fd, &t.congestion_algo) {
        Ok(()) => m.record_bbr(true),
        Err(e) => {
            m.record_bbr(false);
            warn("sockopt_cc", "tcp_congestion", &e);
        }
    }
    if t.bbr_tuning_enabled {
        let pacing = match leg {
            SocketLeg::Client => t.client_pacing_bps,
            SocketLeg::Origin => t.origin_pacing_bps,
        };
        if pacing > 0
            && let Err(e) = sys::set_max_pacing_rate(fd, pacing)
        {
            warn("sockopt_pacing", "so_max_pacing_rate", &e);
        }
        if t.notsent_lowat_bytes > 0
            && let Err(e) = sys::set_tcp_notsent_lowat(fd, t.notsent_lowat_bytes)
        {
            warn("sockopt_lowat", "tcp_notsent_lowat", &e);
        }
    }
}
pub struct ProxyContext {
    pub source_guard: SourceGuard,
    pub dest_guard: DestGuard,
    pub admission: Arc<AdmissionLimiter>,
    pub netflix_cidr: NetflixCidrClassifier,
    pub tuning: SocketTuning,
    pub relay_opts: RelayOptions,
    pub connect_timeout: Duration,
    pub breaker: SpliceCircuitBreaker,
    pub metrics: Arc<Metrics>,
    pub logger: Arc<Logger>,
    netflix_cidr_hits: AtomicU64,
    netflix_cidr_misses: AtomicU64,
}
impl ProxyContext {
    pub fn from_config(
        cfg: &Config,
        metrics: Arc<Metrics>,
        logger: Arc<Logger>,
    ) -> Result<Self, AppError> {
        let netflix_cidr = NetflixCidrClassifier::from_config(cfg)?;
        if netflix_cidr.is_degraded_missing() {
            logger.log(
                LogLevel::Warning,
                "netflix_cidr_missing",
                &[("degraded", "true")],
            );
        }
        Ok(Self {
            source_guard: SourceGuard::from_config(cfg),
            dest_guard: DestGuard::from_config(cfg),
            admission: AdmissionLimiter::from_config(cfg),
            netflix_cidr,
            tuning: SocketTuning::from_config(cfg),
            relay_opts: RelayOptions::from_config(cfg),
            connect_timeout: Duration::from_secs(cfg.connect_timeout_sec),
            breaker: SpliceCircuitBreaker::default(),
            metrics,
            logger,
            netflix_cidr_hits: AtomicU64::new(0),
            netflix_cidr_misses: AtomicU64::new(0),
        })
    }
    pub fn netflix_cidr_counts(&self) -> (u64, u64) {
        (
            self.netflix_cidr_hits.load(Ordering::Relaxed),
            self.netflix_cidr_misses.load(Ordering::Relaxed),
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnOutcome {
    Rejected(RejectReason),
    Relayed {
        stats: RelayStats,
        netflix_cidr: bool,
    },
}
struct ActiveMetricsGuard<'a>(&'a Metrics);
impl Drop for ActiveMetricsGuard<'_> {
    fn drop(&mut self) {
        self.0.on_close();
    }
}
fn reject(ctx: &ProxyContext, reason: RejectReason, err: Option<&io::Error>) -> ConnOutcome {
    ctx.metrics.inc_rejected(reason);
    let r = reason.as_str();
    match err {
        Some(e) => ctx.logger.log_rate_limited(
            LogLevel::Warning,
            r,
            "conn_rejected",
            &[("reason", r), ("err", &e.to_string())],
        ),
        None => ctx
            .logger
            .log_rate_limited(LogLevel::Debug, r, "conn_rejected", &[("reason", r)]),
    }
    ConnOutcome::Rejected(reason)
}
pub async fn handle_connection<R: OrigDstResolver>(
    client: TcpStream,
    peer: SocketAddr,
    ctx: &ProxyContext,
    resolver: &R,
) -> ConnOutcome {
    handle_connection_with(client, peer, ctx, resolver, TcpStream::connect).await
}
pub(crate) async fn handle_connection_with<R, F, Fut>(
    client: TcpStream,
    peer: SocketAddr,
    ctx: &ProxyContext,
    resolver: &R,
    connect_fn: F,
) -> ConnOutcome
where
    R: OrigDstResolver,
    F: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    if let Err(r) = ctx.source_guard.check(peer.ip()) {
        return reject(ctx, r, None);
    }
    let dst = match resolver.resolve(&client, peer) {
        Ok(d) => d,
        Err(e) => return reject(ctx, RejectReason::OrigDst, Some(&e)),
    };
    if let Err(r) = ctx.dest_guard.check(dst) {
        return reject(ctx, r, None);
    }
    let _permit = match ctx.admission.try_acquire(peer.ip()) {
        Ok(p) => p,
        Err(r) => return reject(ctx, r, None),
    };
    let origin = match tokio::time::timeout(ctx.connect_timeout, connect_fn(dst)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return reject(ctx, RejectReason::OriginConnect, Some(&e)),
        Err(_) => {
            ctx.metrics.inc_timeout(TimeoutKind::Connect);
            return reject(ctx, RejectReason::OriginConnect, None);
        }
    };
    ctx.metrics.on_accept();
    let _active = ActiveMetricsGuard(&ctx.metrics);
    let is_netflix = ctx.netflix_cidr.contains(dst.ip());
    if is_netflix {
        ctx.netflix_cidr_hits.fetch_add(1, Ordering::Relaxed);
    } else {
        ctx.netflix_cidr_misses.fetch_add(1, Ordering::Relaxed);
    }
    apply_socket_tuning(
        client.as_fd(),
        SocketLeg::Client,
        &ctx.tuning,
        &ctx.metrics,
        &ctx.logger,
    );
    apply_socket_tuning(
        origin.as_fd(),
        SocketLeg::Origin,
        &ctx.tuning,
        &ctx.metrics,
        &ctx.logger,
    );
    let stats =
        relay_splice_or_copy(client, origin, ctx.relay_opts, &ctx.breaker, &ctx.metrics).await;
    ctx.logger.log(
        LogLevel::Debug,
        "conn_close",
        &[
            ("reason", stats.close_reason.as_str()),
            ("bytes_up", &stats.bytes_up.to_string()),
            ("bytes_down", &stats.bytes_down.to_string()),
            ("duration_ms", &stats.duration_ms.to_string()),
            ("netflix_cidr", if is_netflix { "true" } else { "false" }),
        ],
    );
    ConnOutcome::Relayed {
        stats,
        netflix_cidr: is_netflix,
    }
}
pub const DEFAULT_LISTEN_BACKLOG: u32 = 1_024;
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_WATCHDOG_RATIO: f64 = 0.5;
pub const DEFAULT_WATCHDOG_FALLBACK_SEC: u64 = 15;
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(1_000);
#[derive(Debug, Clone, PartialEq)]
pub struct ServeOptions {
    pub backlog: u32,
    pub drain_timeout: Duration,
    pub summary_interval: Duration,
    pub watchdog_ratio: f64,
    pub watchdog_fallback_sec: u64,
    pub enable_signals: bool,
    pub enable_sd_notify: bool,
    pub notify_socket: Option<String>,
    pub watchdog_interval_override: Option<Duration>,
}
impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            backlog: DEFAULT_LISTEN_BACKLOG,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            summary_interval: DEFAULT_SUMMARY_INTERVAL,
            watchdog_ratio: DEFAULT_WATCHDOG_RATIO,
            watchdog_fallback_sec: DEFAULT_WATCHDOG_FALLBACK_SEC,
            enable_signals: true,
            enable_sd_notify: true,
            notify_socket: None,
            watchdog_interval_override: None,
        }
    }
}
impl ServeOptions {
    pub fn from_config(cfg: &Config) -> Self {
        let ratio = if cfg.watchdog_heartbeat_ratio.is_finite()
            && cfg.watchdog_heartbeat_ratio > 0.0
            && cfg.watchdog_heartbeat_ratio < 1.0
        {
            cfg.watchdog_heartbeat_ratio
        } else {
            DEFAULT_WATCHDOG_RATIO
        };
        Self {
            backlog: cfg.listen_backlog.max(1),
            drain_timeout: Duration::from_secs(cfg.shutdown_drain_sec),
            summary_interval: Duration::from_secs(cfg.summary_log_interval_sec),
            watchdog_ratio: ratio,
            watchdog_fallback_sec: cfg.watchdog_fallback_interval_sec.max(1),
            ..Self::default()
        }
    }
}
pub fn probe_congestion_algo(algo: &str) -> Result<(), AppError> {
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| AppError::Runtime(format!("bbr startup probe bind failed: {e}")))?;
    sys::set_and_verify_congestion_algo(probe.as_fd(), algo)
        .map_err(|e| AppError::Runtime(format!("bbr startup probe failed for '{algo}': {e}")))
}
fn bind_listener(addr: SocketAddr, backlog: u32) -> io::Result<TcpListener> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let s = TcpSocket::new_v6()?;
            set_ipv6_v6only(s.as_fd(), true).map_err(io::Error::from)?;
            s
        }
    };
    sock.set_reuseaddr(true)?;
    sock.bind(addr)?;
    sock.listen(backlog.max(1))
}
pub(crate) fn is_fd_exhaustion(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}
pub(crate) fn next_accept_backoff(cur: Duration) -> Duration {
    cur.saturating_mul(2).min(ACCEPT_BACKOFF_MAX)
}
fn emit_sd_notify(opts: &ServeOptions, state: &str, logger: &Logger) {
    if !opts.enable_sd_notify {
        return;
    }
    let res = match opts.notify_socket.as_deref() {
        Some(sock) => sys::sd_notify_to(sock, state),
        None => sys::sd_notify(state),
    };
    if let Err(e) = res {
        logger.log_rate_limited(
            LogLevel::Warning,
            "sd_notify",
            "sd_notify_failed",
            &[("state", state), ("err", &e.to_string())],
        );
    }
}
fn log_summary(ctx: &ProxyContext) {
    let (hits, misses) = ctx.netflix_cidr_counts();
    ctx.logger.log(
        LogLevel::Info,
        "summary",
        &[
            ("active", &ctx.metrics.active_count().to_string()),
            ("netflix_cidr_hits", &hits.to_string()),
            ("netflix_cidr_misses", &misses.to_string()),
            (
                "sni_nflxvideo",
                &ctx.metrics
                    .sni_local_count(SniBucket::NflxVideo)
                    .to_string(),
            ),
            (
                "sni_netflix",
                &ctx.metrics.sni_local_count(SniBucket::Netflix).to_string(),
            ),
            (
                "sni_nflxext",
                &ctx.metrics.sni_local_count(SniBucket::NflxExt).to_string(),
            ),
            (
                "sni_nflxso",
                &ctx.metrics.sni_local_count(SniBucket::NflxSo).to_string(),
            ),
            (
                "sni_other",
                &ctx.metrics.sni_local_count(SniBucket::Other).to_string(),
            ),
            (
                "sni_unknown",
                &ctx.metrics.sni_local_count(SniBucket::Unknown).to_string(),
            ),
            (
                "splice_circuit_open",
                if ctx.metrics.is_splice_circuit_open() {
                    "true"
                } else {
                    "false"
                },
            ),
        ],
    );
}
async fn sleep_or_stop(dur: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    let deadline = tokio::time::Instant::now() + dur;
    loop {
        if *shutdown.borrow() {
            return false;
        }
        let step = {
            let (mut sl, mut ch) = (
                pin!(tokio::time::sleep_until(deadline)),
                pin!(shutdown.changed()),
            );
            poll_fn(|cx| {
                if let Poll::Ready(r) = ch.as_mut().poll(cx) {
                    return Poll::Ready(Err(r.is_err()));
                }
                if sl.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending
            })
            .await
        };
        match step {
            Ok(()) => return true,
            Err(closed) => {
                if closed || *shutdown.borrow() {
                    return false;
                }
            }
        }
    }
}
fn spawn_signal_watcher(
    mut ext: watch::Receiver<bool>,
    logger: Arc<Logger>,
) -> Result<(watch::Receiver<bool>, tokio::task::JoinHandle<()>), AppError> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let (tx, rx) = watch::channel(*ext.borrow());
    let h = tokio::spawn(async move {
        loop {
            if *ext.borrow() {
                let _ = tx.send(true);
                return;
            }
            let hit = {
                let (mut ch, mut term, mut int) = (
                    pin!(ext.changed()),
                    pin!(sigterm.recv()),
                    pin!(sigint.recv()),
                );
                poll_fn(|cx| {
                    if term.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some("SIGTERM"));
                    }
                    if int.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some("SIGINT"));
                    }
                    if let Poll::Ready(r) = ch.as_mut().poll(cx) {
                        return Poll::Ready(if r.is_err() { Some("channel") } else { None });
                    }
                    Poll::Pending
                })
                .await
            };
            match hit {
                Some(sig) => {
                    if sig != "channel" {
                        logger.log(LogLevel::Info, "shutdown_signal", &[("signal", sig)]);
                    }
                    let _ = tx.send(true);
                    return;
                }
                None => {
                    if *ext.borrow() {
                        let _ = tx.send(true);
                        return;
                    }
                }
            }
        }
    });
    Ok((rx, h))
}
enum AcceptEvent {
    Conn(io::Result<(TcpStream, SocketAddr)>),
    Shutdown,
}
async fn accept_next(
    v4: &TcpListener,
    v6: Option<&TcpListener>,
    conns: &mut JoinSet<ConnOutcome>,
    shutdown: &mut watch::Receiver<bool>,
) -> AcceptEvent {
    loop {
        if *shutdown.borrow() {
            return AcceptEvent::Shutdown;
        }
        let step = {
            let mut stop = pin!(shutdown.changed());
            poll_fn(|cx| {
                while let Poll::Ready(Some(_)) = conns.poll_join_next(cx) {}
                if let Poll::Ready(r) = stop.as_mut().poll(cx) {
                    return Poll::Ready(Err(r.is_err()));
                }
                if let Poll::Ready(r) = v4.poll_accept(cx) {
                    return Poll::Ready(Ok(r));
                }
                if let Some(l6) = v6
                    && let Poll::Ready(r) = l6.poll_accept(cx)
                {
                    return Poll::Ready(Ok(r));
                }
                Poll::Pending
            })
            .await
        };
        match step {
            Ok(r) => return AcceptEvent::Conn(r),
            Err(closed) => {
                if closed || *shutdown.borrow() {
                    return AcceptEvent::Shutdown;
                }
            }
        }
    }
}
pub struct ProxyServer {
    ctx: Arc<ProxyContext>,
    v4_listener: TcpListener,
    v6_listener: Option<TcpListener>,
    telemetry: Option<TelemetryServer>,
    opts: ServeOptions,
}
impl ProxyServer {
    pub async fn bind(
        cfg: &Config,
        metrics: Arc<Metrics>,
        logger: Arc<Logger>,
        opts: ServeOptions,
    ) -> Result<Self, AppError> {
        probe_congestion_algo(&cfg.tcp_congestion_algo)?;
        if cfg.bind_ipv4.is_unspecified() {
            return Err(AppError::Config("bind_ipv4 must not be unspecified".into()));
        }
        let mut ctx = ProxyContext::from_config(cfg, Arc::clone(&metrics), Arc::clone(&logger))?;
        let v4_listener = bind_listener(
            SocketAddr::from((cfg.bind_ipv4, cfg.bind_port)),
            opts.backlog,
        )?;
        let mut v6_listener = None;
        if cfg.ipv6_enabled {
            if let Some(ip6) = cfg.bind_ipv6.or_else(|| {
                sys::detect_tailnet_ipv6(&cfg.tailscale_interface, cfg.bind_ipv6_prefix)
                    .ok()
                    .flatten()
            }) {
                if ip6.is_unspecified() {
                    return Err(AppError::Config("bind_ipv6 must not be unspecified".into()));
                }
                ctx.dest_guard.add_self_ip(IpAddr::V6(ip6));
                v6_listener = Some(bind_listener(
                    SocketAddr::from((ip6, cfg.bind_port)),
                    opts.backlog,
                )?);
            } else {
                logger.log(
                    LogLevel::Warning,
                    "ipv6_bind_skipped",
                    &[("reason", "no_tailnet_ipv6_detected")],
                );
            }
        }
        let telemetry = if cfg.telemetry_enabled {
            Some(
                TelemetryServer::bind(
                    TelemetryConfig::from_config(cfg),
                    Arc::clone(&metrics),
                    Arc::clone(&logger),
                )
                .await?,
            )
        } else {
            None
        };
        let v4_s = v4_listener
            .local_addr()
            .map_or_else(|_| "unknown".into(), |a| a.to_string());
        let v6_s = v6_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map_or_else(|| "none".into(), |a| a.to_string());
        let t_s = telemetry
            .as_ref()
            .and_then(|t| t.local_addr().ok())
            .map_or_else(|| "disabled".into(), |a| a.to_string());
        logger.log(
            LogLevel::Info,
            "server_bound",
            &[
                ("v4", &v4_s),
                ("v6", &v6_s),
                ("telemetry", &t_s),
                ("cc", &cfg.tcp_congestion_algo),
            ],
        );
        Ok(Self {
            ctx: Arc::new(ctx),
            v4_listener,
            v6_listener,
            telemetry,
            opts,
        })
    }
    pub fn v4_addr(&self) -> io::Result<SocketAddr> {
        self.v4_listener.local_addr()
    }
    pub fn v6_addr(&self) -> Option<io::Result<SocketAddr>> {
        self.v6_listener.as_ref().map(TcpListener::local_addr)
    }
    pub fn telemetry_addr(&self) -> Option<io::Result<SocketAddr>> {
        self.telemetry.as_ref().map(TelemetryServer::local_addr)
    }
    pub fn context(&self) -> &Arc<ProxyContext> {
        &self.ctx
    }
    pub async fn serve(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), AppError> {
        self.serve_with(
            Arc::new(KernelOrigDst),
            Arc::new(|dst: SocketAddr| TcpStream::connect(dst)),
            shutdown_rx,
        )
        .await
    }
    pub async fn serve_with<R, F, Fut>(
        self,
        resolver: Arc<R>,
        connect_fn: Arc<F>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), AppError>
    where
        R: OrigDstResolver + 'static,
        F: Fn(SocketAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
    {
        let Self {
            ctx,
            v4_listener,
            v6_listener,
            telemetry,
            opts,
        } = self;
        let (mut stop_rx, sig_task) = if opts.enable_signals {
            let (rx, h) = spawn_signal_watcher(shutdown_rx, Arc::clone(&ctx.logger))?;
            (rx, Some(h))
        } else {
            (shutdown_rx, None)
        };
        let telem_task = telemetry.map(|t| tokio::spawn(t.serve(stop_rx.clone())));
        let wd_iv = opts
            .enable_sd_notify
            .then(|| {
                opts.watchdog_interval_override.or_else(|| {
                    sys::watchdog_interval_from_env(opts.watchdog_ratio, opts.watchdog_fallback_sec)
                })
            })
            .flatten();
        let wd_task = wd_iv.map(|iv| {
            let (mut rx, o, log) = (stop_rx.clone(), opts.clone(), Arc::clone(&ctx.logger));
            tokio::spawn(async move {
                while sleep_or_stop(iv, &mut rx).await {
                    emit_sd_notify(&o, "WATCHDOG=1", &log);
                }
            })
        });
        let sum_task = (!opts.summary_interval.is_zero()).then(|| {
            let (mut rx, c, iv) = (stop_rx.clone(), Arc::clone(&ctx), opts.summary_interval);
            tokio::spawn(async move {
                while sleep_or_stop(iv, &mut rx).await {
                    log_summary(&c);
                }
            })
        });
        emit_sd_notify(&opts, "READY=1", &ctx.logger);
        let (mut conns, mut backoff) = (JoinSet::<ConnOutcome>::new(), ACCEPT_BACKOFF_MIN);
        loop {
            match accept_next(&v4_listener, v6_listener.as_ref(), &mut conns, &mut stop_rx).await {
                AcceptEvent::Shutdown => break,
                AcceptEvent::Conn(Ok((stream, peer))) => {
                    backoff = ACCEPT_BACKOFF_MIN;
                    let (c, r, cf) = (
                        Arc::clone(&ctx),
                        Arc::clone(&resolver),
                        Arc::clone(&connect_fn),
                    );
                    conns.spawn(async move {
                        handle_connection_with(stream, peer, &c, r.as_ref(), |dst| cf(dst)).await
                    });
                }
                AcceptEvent::Conn(Err(e)) => {
                    let fd_ex = is_fd_exhaustion(&e);
                    ctx.logger.log_rate_limited(
                        LogLevel::Warning,
                        "accept_err",
                        "accept_error",
                        &[
                            ("fd_exhausted", if fd_ex { "true" } else { "false" }),
                            ("err", &e.to_string()),
                        ],
                    );
                    let wait = if fd_ex {
                        let cur = backoff;
                        backoff = next_accept_backoff(backoff);
                        cur
                    } else {
                        ACCEPT_BACKOFF_MIN
                    };
                    if !sleep_or_stop(wait, &mut stop_rx).await {
                        break;
                    }
                }
            }
        }
        emit_sd_notify(&opts, "STOPPING=1", &ctx.logger);
        drop((v4_listener, v6_listener));
        ctx.logger.log(
            LogLevel::Info,
            "shutdown_draining",
            &[("active", &conns.len().to_string())],
        );
        if tokio::time::timeout(opts.drain_timeout, async {
            while conns.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            let rem = conns.len();
            conns.abort_all();
            while conns.join_next().await.is_some() {}
            ctx.logger.log(
                LogLevel::Warning,
                "shutdown_drain_timeout",
                &[("aborted", &rem.to_string())],
            );
        }
        if let Some(h) = telem_task {
            let _ = h.await;
        }
        for h in [wd_task, sum_task, sig_task].into_iter().flatten() {
            h.abort();
            let _ = h.await;
        }
        ctx.logger.log(LogLevel::Info, "shutdown_complete", &[]);
        Ok(())
    }
}
pub async fn run_server(
    cfg: &Config,
    logger: Arc<Logger>,
    opts: ServeOptions,
) -> Result<(), AppError> {
    let srv = ProxyServer::bind(cfg, Arc::new(Metrics::new()), logger, opts).await?;
    let (_tx, rx) = watch::channel(false);
    srv.serve(rx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{log::LogConfig, relay::CloseReason};
    use std::path::PathBuf;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    fn test_logger_silent() -> Arc<Logger> {
        Arc::new(Logger::new(LogConfig {
            stderr_enabled: false,
            stderr_level: LogLevel::Error,
            file_enabled: false,
            file_path: PathBuf::from("/tmp/unused.log"),
            file_level: LogLevel::Error,
            max_bytes: 65_536,
            backup_count: 1,
            max_age_days: 1,
            file_mode: 0o640,
            rate_limit_per_min: 30,
        }))
    }
    async fn wait_notify(
        rx: &std::os::unix::net::UnixDatagram,
        out: &mut Vec<String>,
        expect: &str,
    ) {
        let mut buf = [0u8; 64];
        for _ in 0..80 {
            while let Ok(n) = rx.recv(&mut buf) {
                out.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            if out.iter().any(|m| m == expect) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    struct FixedOrigDst(Option<SocketAddr>);
    impl OrigDstResolver for FixedOrigDst {
        fn resolve(&self, _: &TcpStream, _: SocketAddr) -> io::Result<SocketAddr> {
            self.0.ok_or_else(|| io::Error::other("no orig dst"))
        }
    }
    fn run_rt<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }
    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c, s)
    }
    fn test_ctx(cc: String, max_global: u32, timeout_ms: u64) -> ProxyContext {
        let cfg = Config {
            netflix_cidr_file: PathBuf::from("/nonexistent/ts-proxy-test.txt"),
            tcp_congestion_algo: cc,
            max_connections_global: max_global,
            max_connections_per_source: max_global,
            tcp_user_timeout_ms: 0,
            client_max_pacing_rate_bytes_per_sec: 0,
            origin_max_pacing_rate_bytes_per_sec: 0,
            tcp_notsent_lowat_bytes: 0,
            ..Config::default()
        };
        let log = Arc::new(Logger::new(LogConfig {
            stderr_enabled: false,
            stderr_level: LogLevel::Error,
            file_enabled: false,
            file_path: PathBuf::from("/tmp/unused.log"),
            file_level: LogLevel::Error,
            max_bytes: 65_536,
            backup_count: 1,
            max_age_days: 1,
            file_mode: 0o640,
            rate_limit_per_min: 30,
        }));
        let mut ctx = ProxyContext::from_config(&cfg, Arc::new(Metrics::new()), log).unwrap();
        ctx.netflix_cidr = NetflixCidrClassifier::parse_str("n.txt", "45.57.0.0/17\n").unwrap();
        ctx.connect_timeout = Duration::from_millis(timeout_ms);
        ctx
    }
    #[test]
    fn connection_happy_path_tuning_zero_disabled_and_netflix_count() {
        run_rt(async {
            let (mut c_peer, p_client) = loopback_pair().await;
            let cc = sys::get_congestion_algo(p_client.as_fd()).unwrap();
            let ctx = test_ctx(cc, 16, 2_000);
            let origin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_l.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = origin_l.accept().await.unwrap();
                let mut b = [0u8; 5];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(b"world").await.unwrap();
                s.shutdown().await.unwrap();
                b
            });
            let cli = tokio::spawn(async move {
                c_peer.write_all(b"hello").await.unwrap();
                c_peer.shutdown().await.unwrap();
                let mut r = Vec::new();
                c_peer.read_to_end(&mut r).await.unwrap();
                r
            });
            let peer: SocketAddr = "100.64.0.10:50000".parse().unwrap();
            let res = FixedOrigDst(Some("45.57.0.10:443".parse().unwrap()));
            let out = handle_connection_with(p_client, peer, &ctx, &res, |_| {
                TcpStream::connect(origin_addr)
            })
            .await;
            assert_eq!(
                (srv.await.unwrap(), cli.await.unwrap().as_slice()),
                (*b"hello", &b"world"[..])
            );
            let ConnOutcome::Relayed {
                stats,
                netflix_cidr,
            } = out
            else {
                panic!("expected relayed")
            };
            assert_eq!(
                (
                    stats.close_reason,
                    stats.bytes_up,
                    stats.bytes_down,
                    netflix_cidr
                ),
                (CloseReason::CleanEof, 5, 5, true)
            );
            assert_eq!(
                (
                    ctx.netflix_cidr_counts(),
                    ctx.admission.global_active(),
                    ctx.metrics.active_count()
                ),
                ((1, 0), 0, 0)
            );
            let prom = ctx.metrics.render_prometheus(Default::default(), None);
            assert!(
                prom.contains("connections_accepted_total 1\n")
                    && prom.contains("bbr_setsockopt_total{result=\"ok\"} 2\n")
            );
            let (_a, sock) = loopback_pair().await;
            sys::set_tcp_user_timeout(sock.as_fd(), 7_000).unwrap();
            sys::set_max_pacing_rate(sock.as_fd(), 2_000_000).unwrap();
            sys::set_tcp_notsent_lowat(sock.as_fd(), 32_768).unwrap();
            let mut bad_t = ctx.tuning.clone();
            bad_t.congestion_algo = "no_such_cc".into();
            apply_socket_tuning(
                sock.as_fd(),
                SocketLeg::Client,
                &bad_t,
                &ctx.metrics,
                &ctx.logger,
            );
            let mut off_t = ctx.tuning.clone();
            off_t.bbr_tuning_enabled = false;
            off_t.client_pacing_bps = 9_000_000;
            off_t.notsent_lowat_bytes = 65_536;
            apply_socket_tuning(
                sock.as_fd(),
                SocketLeg::Client,
                &off_t,
                &ctx.metrics,
                &ctx.logger,
            );
            assert_eq!(sys::get_tcp_user_timeout(sock.as_fd()).unwrap(), 7_000);
            assert_eq!(sys::get_max_pacing_rate(sock.as_fd()).unwrap(), 2_000_000);
            assert_eq!(sys::get_tcp_notsent_lowat(sock.as_fd()).unwrap(), 32_768);
            assert!(
                ctx.metrics
                    .render_prometheus(Default::default(), None)
                    .contains("bbr_setsockopt_total{result=\"fail\"} 1\n")
            );
        });
    }
    #[test]
    fn guards_admission_before_connect_and_origin_timeout() {
        run_rt(async {
            let ctx = test_ctx("cubic".into(), 1, 40);
            let dials = AtomicU64::new(0);
            let dial = |_: SocketAddr| {
                dials.fetch_add(1, Ordering::Relaxed);
                async { Err(io::Error::other("x")) }
            };
            let ok_peer: SocketAddr = "100.64.0.10:50000".parse().unwrap();
            let cases: &[(&str, Option<&str>, RejectReason)] = &[
                (
                    "192.168.1.5:1",
                    Some("1.1.1.1:443"),
                    RejectReason::SourceGuard,
                ),
                ("100.64.0.10:50000", None, RejectReason::OrigDst),
                (
                    "100.64.0.10:50000",
                    Some("1.1.1.1:22"),
                    RejectReason::PortGuard,
                ),
                (
                    "100.64.0.10:50000",
                    Some("169.254.169.254:80"),
                    RejectReason::DestGuard,
                ),
            ];
            for &(p, dst, expect) in cases {
                let (_, s) = loopback_pair().await;
                let r = FixedOrigDst(dst.map(|d| d.parse().unwrap()));
                assert_eq!(
                    handle_connection_with(s, p.parse().unwrap(), &ctx, &r, &dial).await,
                    ConnOutcome::Rejected(expect)
                );
            }
            let held = ctx.admission.try_acquire(ok_peer.ip()).unwrap();
            let (_, s5) = loopback_pair().await;
            let ok_res = FixedOrigDst(Some("1.1.1.1:443".parse().unwrap()));
            assert_eq!(
                handle_connection_with(s5, ok_peer, &ctx, &ok_res, &dial).await,
                ConnOutcome::Rejected(RejectReason::GlobalCap)
            );
            assert_eq!(dials.load(Ordering::Relaxed), 0);
            drop(held);
            let (_, s6) = loopback_pair().await;
            let slow = |_: SocketAddr| {
                dials.fetch_add(1, Ordering::Relaxed);
                async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Err(io::Error::other("late"))
                }
            };
            assert_eq!(
                handle_connection_with(s6, ok_peer, &ctx, &ok_res, slow).await,
                ConnOutcome::Rejected(RejectReason::OriginConnect)
            );
            assert_eq!(
                (dials.load(Ordering::Relaxed), ctx.admission.global_active()),
                (1, 0)
            );
            assert!(
                ctx.metrics
                    .render_prometheus(Default::default(), None)
                    .contains("timeouts_total{kind=\"connect\"} 1\n")
            );
        });
    }
    #[test]
    fn serve_bbr_probe_fail_loud_and_emfile_backoff() {
        assert!(
            probe_congestion_algo("no_such_cc_xyz")
                .unwrap_err()
                .to_string()
                .contains("bbr startup probe failed")
        );
        assert!(
            is_fd_exhaustion(&io::Error::from_raw_os_error(libc::EMFILE))
                && is_fd_exhaustion(&io::Error::from_raw_os_error(libc::ENFILE))
        );
        assert!(!is_fd_exhaustion(&io::Error::from_raw_os_error(
            libc::ECONNRESET
        )));
        assert_eq!(
            (
                next_accept_backoff(Duration::from_millis(50)),
                next_accept_backoff(Duration::from_millis(800))
            ),
            (Duration::from_millis(100), Duration::from_millis(1_000))
        );
        run_rt(async {
            let bad_cc = Config {
                bind_ipv4: Ipv4Addr::LOCALHOST,
                bind_port: 0,
                tcp_congestion_algo: "no_such_cc_xyz".into(),
                telemetry_enabled: false,
                netflix_cidr_file: PathBuf::from("/nonexistent/ts-bbr.txt"),
                ..Config::default()
            };
            assert!(
                ProxyServer::bind(
                    &bad_cc,
                    Arc::new(Metrics::new()),
                    test_logger_silent(),
                    ServeOptions::default()
                )
                .await
                .is_err()
            );
            let (_, s) = loopback_pair().await;
            let cc = sys::get_congestion_algo(s.as_fd()).unwrap();
            let unspec = Config {
                bind_ipv4: Ipv4Addr::UNSPECIFIED,
                bind_port: 0,
                tcp_congestion_algo: cc,
                telemetry_enabled: false,
                netflix_cidr_file: PathBuf::from("/nonexistent/ts-bbr.txt"),
                ..Config::default()
            };
            assert!(
                ProxyServer::bind(
                    &unspec,
                    Arc::new(Metrics::new()),
                    test_logger_silent(),
                    ServeOptions::default()
                )
                .await
                .is_err()
            );
        });
    }
    #[test]
    fn serve_loopback_relay_telemetry_sd_notify_and_graceful_drain() {
        run_rt(async {
            let (_, s) = loopback_pair().await;
            let cc = sys::get_congestion_algo(s.as_fd()).unwrap();
            let has_v6 = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
            let sock_path =
                std::env::temp_dir().join(format!("ts-proxy-notify-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock_path);
            let notify_rx = std::os::unix::net::UnixDatagram::bind(&sock_path).unwrap();
            notify_rx.set_nonblocking(true).unwrap();
            let cfg = Config {
                bind_ipv4: Ipv4Addr::LOCALHOST,
                bind_port: 0,
                ipv6_enabled: has_v6,
                bind_ipv6: has_v6.then_some(std::net::Ipv6Addr::LOCALHOST),
                source_ipv4_cgnat_cidr: "127.0.0.0/8".parse().unwrap(),
                source_ipv6_tailnet_cidr: "::1/128".parse().unwrap(),
                telemetry_enabled: true,
                telemetry_bind_ipv4: Ipv4Addr::LOCALHOST,
                telemetry_port: 0,
                tcp_congestion_algo: cc.clone(),
                netflix_cidr_file: PathBuf::from("/nonexistent/ts-serve.txt"),
                ..Config::default()
            };
            let opts = ServeOptions {
                drain_timeout: Duration::from_secs(2),
                summary_interval: Duration::from_millis(25),
                enable_signals: false,
                enable_sd_notify: true,
                notify_socket: Some(sock_path.to_str().unwrap().into()),
                watchdog_interval_override: Some(Duration::from_millis(25)),
                ..ServeOptions::default()
            };
            let srv = ProxyServer::bind(&cfg, Arc::new(Metrics::new()), test_logger_silent(), opts)
                .await
                .unwrap();
            let (v4_addr, telem_addr, ctx) = (
                srv.v4_addr().unwrap(),
                srv.telemetry_addr().unwrap().unwrap(),
                Arc::clone(srv.context()),
            );
            assert_eq!(srv.v6_addr().is_some(), has_v6);
            let origin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_l.local_addr().unwrap();
            let (seen_tx, mut seen_rx) = watch::channel(false);
            let (rel_tx, mut rel_rx) = watch::channel(false);
            let origin_task = tokio::spawn(async move {
                let (mut s, _) = origin_l.accept().await.unwrap();
                let mut b = [0u8; 4];
                s.read_exact(&mut b).await.unwrap();
                let _ = seen_tx.send(true);
                while !*rel_rx.borrow() {
                    rel_rx.changed().await.unwrap();
                }
                s.write_all(b"pong").await.unwrap();
                s.shutdown().await.unwrap();
                b
            });
            let (stop_tx, stop_rx) = watch::channel(false);
            let srv_task = tokio::spawn(srv.serve_with(
                Arc::new(FixedOrigDst(Some("45.57.0.10:443".parse().unwrap()))),
                Arc::new(move |_| TcpStream::connect(origin_addr)),
                stop_rx,
            ));
            let mut notes = Vec::new();
            wait_notify(&notify_rx, &mut notes, "READY=1").await;
            wait_notify(&notify_rx, &mut notes, "WATCHDOG=1").await;
            assert!(
                notes.iter().any(|m| m == "READY=1") && notes.iter().any(|m| m == "WATCHDOG=1")
            );
            let mut ts = TcpStream::connect(telem_addr).await.unwrap();
            ts.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let mut tbuf = Vec::new();
            ts.read_to_end(&mut tbuf).await.unwrap();
            assert!(String::from_utf8_lossy(&tbuf).starts_with("HTTP/1.1 200 OK"));
            let mut cli = TcpStream::connect(v4_addr).await.unwrap();
            cli.write_all(b"ping").await.unwrap();
            cli.shutdown().await.unwrap();
            while !*seen_rx.borrow() {
                seen_rx.changed().await.unwrap();
            }
            let _ = stop_tx.send(true);
            wait_notify(&notify_rx, &mut notes, "STOPPING=1").await;
            assert!(notes.iter().any(|m| m == "STOPPING=1"));
            let _ = rel_tx.send(true);
            let mut got = Vec::new();
            cli.read_to_end(&mut got).await.unwrap();
            assert_eq!(
                (origin_task.await.unwrap(), got.as_slice()),
                (*b"ping", &b"pong"[..])
            );
            srv_task.await.unwrap().unwrap();
            assert_eq!(ctx.metrics.active_count(), 0);
            let _ = std::fs::remove_file(&sock_path);
            let cfg2 = Config {
                ipv6_enabled: false,
                telemetry_enabled: false,
                tcp_congestion_algo: cc,
                ..cfg
            };
            let opts2 = ServeOptions {
                drain_timeout: Duration::from_millis(50),
                summary_interval: Duration::ZERO,
                enable_signals: false,
                enable_sd_notify: false,
                ..ServeOptions::default()
            };
            let srv2 =
                ProxyServer::bind(&cfg2, Arc::new(Metrics::new()), test_logger_silent(), opts2)
                    .await
                    .unwrap();
            let (v4_2, (st2, sr2)) = (srv2.v4_addr().unwrap(), watch::channel(false));
            let hold_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hold_a = hold_l.local_addr().unwrap();
            let _hold_srv = tokio::spawn(async move {
                let (_s, _) = hold_l.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            let srv2_task = tokio::spawn(srv2.serve_with(
                Arc::new(FixedOrigDst(Some("1.1.1.1:443".parse().unwrap()))),
                Arc::new(move |_| TcpStream::connect(hold_a)),
                sr2,
            ));
            let _idle_cli = TcpStream::connect(v4_2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = st2.send(true);
            tokio::time::timeout(Duration::from_secs(1), srv2_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        });
    }
}
