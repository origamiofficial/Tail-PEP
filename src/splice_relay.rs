#![allow(dead_code)]
use crate::config::types::Config;
use crate::metrics::{Metrics, SniBucket};
use crate::relay::{
    ActivityTracker, CloseReason, DirError, RelayConfig, RelayStats, classify_err, is_reset_err,
    relay_copy,
};
use crate::sni;
use crate::sys;
use rustix::net::{Shutdown, shutdown};
use std::fmt;
use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, BorrowedFd};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant as StdInstant};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::time::{self, Instant};
const MIN_SPLICE_CHUNK: usize = 4_096;
const MAX_SPLICE_CHUNK: usize = 4_194_304;
const DEFAULT_PIPE_CAP: usize = 65_536;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceConfig {
    pub chunk_bytes: usize,
    pub pipe_size_bytes: usize,
}
impl SpliceConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            chunk_bytes: cfg.splice_chunk_bytes as usize,
            pipe_size_bytes: cfg.splice_pipe_size_bytes as usize,
        }
    }
}
pub(crate) enum SpliceDirError {
    Fallback(io::Error),
    Io(DirError),
}
impl SpliceDirError {
    pub fn is_fallback(&self) -> bool {
        matches!(self, Self::Fallback(_))
    }
}
impl fmt::Debug for SpliceDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fallback(e) => f.debug_tuple("Fallback").field(e).finish(),
            Self::Io(DirError::Read(e)) => f.debug_tuple("IoRead").field(e).finish(),
            Self::Io(DirError::Write(e)) => f.debug_tuple("IoWrite").field(e).finish(),
        }
    }
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SpliceOneWayState {
    pub in_pipe: usize,
    pub src_eof: bool,
    pub saw_progress: bool,
}
impl SpliceOneWayState {
    pub fn can_fallback(&self) -> bool {
        !self.saw_progress && self.in_pipe == 0 && !self.src_eof
    }
    pub fn record_read(&mut self, n: usize) {
        self.saw_progress = true;
        if n == 0 {
            self.src_eof = true;
        } else {
            self.in_pipe = self.in_pipe.saturating_add(n);
        }
    }
    pub fn record_write(&mut self, n: usize) {
        self.in_pipe = self.in_pipe.saturating_sub(n);
    }
}
#[allow(unsafe_code)]
fn register_pipe_fd<T: AsFd + std::os::fd::AsRawFd>(
    fd: T,
    interest: Interest,
) -> Result<AsyncFd<T>, SpliceDirError> {
    // SAFETY: fd is an owned, open nonblocking pipe descriptor whose raw fd remains valid for AsyncFd lifetime.
    unsafe { AsyncFd::register_with_interest(fd, interest) }
        .map_err(|e| SpliceDirError::Fallback(e.into()))
}

pub(crate) async fn splice_one_way(
    src: &TcpStream,
    dst: &TcpStream,
    cfg: SpliceConfig,
    delivered: &AtomicU64,
    activity: &ActivityTracker,
) -> Result<(), SpliceDirError> {
    splice_one_way_with(src, dst, cfg, delivered, activity, sys::splice_once).await
}
pub(crate) async fn splice_one_way_with<F>(
    src: &TcpStream,
    dst: &TcpStream,
    cfg: SpliceConfig,
    delivered: &AtomicU64,
    activity: &ActivityTracker,
    mut do_splice: F,
) -> Result<(), SpliceDirError>
where
    F: FnMut(BorrowedFd<'_>, BorrowedFd<'_>, usize) -> io::Result<usize>,
{
    let pipe = sys::create_pipe_pair(cfg.pipe_size_bytes).map_err(SpliceDirError::Fallback)?;
    let pipe_cap = pipe
        .capacity
        .unwrap_or(DEFAULT_PIPE_CAP)
        .max(MIN_SPLICE_CHUNK);
    let chunk = cfg
        .chunk_bytes
        .clamp(MIN_SPLICE_CHUNK, MAX_SPLICE_CHUNK)
        .min(pipe_cap);
    let pipe_rd = register_pipe_fd(pipe.read, Interest::READABLE)?;
    let pipe_wr = register_pipe_fd(pipe.write, Interest::WRITABLE)?;
    let mut st = SpliceOneWayState::default();
    loop {
        if st.in_pipe > 0 {
            dst.writable()
                .await
                .map_err(|e| SpliceDirError::Io(DirError::Write(e)))?;
            let mut rd_guard = pipe_rd
                .readable()
                .await
                .map_err(|e| SpliceDirError::Io(DirError::Read(e)))?;
            let to_send = st.in_pipe.min(chunk);
            let res = dst.try_io(Interest::WRITABLE, || {
                do_splice(rd_guard.get_inner().as_fd(), dst.as_fd(), to_send)
            });
            rd_guard.retain_ready();
            match res {
                Ok(0) => {
                    return Err(SpliceDirError::Io(DirError::Write(io::Error::new(
                        ErrorKind::WriteZero,
                        "splice pipe->dst returned 0",
                    ))));
                }
                Ok(n) => {
                    st.record_write(n);
                    delivered.fetch_add(n as u64, Ordering::Relaxed);
                    activity.touch();
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(SpliceDirError::Io(DirError::Write(e))),
            }
            continue;
        }
        if st.src_eof {
            shutdown(dst.as_fd(), Shutdown::Write)
                .map_err(|e| SpliceDirError::Io(DirError::Write(io::Error::from(e))))?;
            return Ok(());
        }
        src.readable()
            .await
            .map_err(|e| SpliceDirError::Io(DirError::Read(e)))?;
        let mut wr_guard = pipe_wr.writable().await.map_err(|e| {
            if st.can_fallback() {
                SpliceDirError::Fallback(e)
            } else {
                SpliceDirError::Io(DirError::Read(e))
            }
        })?;
        let res = src.try_io(Interest::READABLE, || {
            do_splice(src.as_fd(), wr_guard.get_inner().as_fd(), chunk)
        });
        wr_guard.retain_ready();
        match res {
            Ok(n) => {
                st.record_read(n);
                if n > 0 {
                    activity.touch();
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(e) => {
                if st.can_fallback() && !is_reset_err(&e) {
                    return Err(SpliceDirError::Fallback(e));
                }
                return Err(SpliceDirError::Io(DirError::Read(e)));
            }
        }
    }
}
pub const DEFAULT_SPLICE_BREAKER_THRESHOLD: u32 = 5;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayOptions {
    pub relay: RelayConfig,
    pub splice: SpliceConfig,
    pub splice_enabled: bool,
}
impl RelayOptions {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            relay: RelayConfig::from_config(cfg),
            splice: SpliceConfig::from_config(cfg),
            splice_enabled: cfg.splice_enabled,
        }
    }
}
pub const DEFAULT_SPLICE_BREAKER_RESET: Duration = Duration::from_secs(60);
pub(crate) fn is_splice_unsupported_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP))
}
#[derive(Debug)]
struct BreakerState {
    consecutive_failures: u32,
    opened_at: Option<StdInstant>,
    probe_in_flight: bool,
}
#[derive(Debug)]
pub struct SpliceCircuitBreaker {
    threshold: u32,
    reset_after: Duration,
    state: Mutex<BreakerState>,
}
pub(crate) struct SplicePermit<'a> {
    breaker: &'a SpliceCircuitBreaker,
    is_probe: bool,
}
impl SplicePermit<'_> {
    fn disarm(&mut self) {
        self.is_probe = false;
    }
}
impl Drop for SplicePermit<'_> {
    fn drop(&mut self) {
        if self.is_probe {
            self.breaker.lock().probe_in_flight = false;
        }
    }
}
impl Default for SpliceCircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_SPLICE_BREAKER_THRESHOLD)
    }
}
impl SpliceCircuitBreaker {
    pub fn new(threshold: u32) -> Self {
        Self::with_reset_after(threshold, DEFAULT_SPLICE_BREAKER_RESET)
    }
    pub fn with_reset_after(threshold: u32, reset_after: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            reset_after,
            state: Mutex::new(BreakerState {
                consecutive_failures: 0,
                opened_at: None,
                probe_in_flight: false,
            }),
        }
    }
    fn lock(&self) -> MutexGuard<'_, BreakerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn is_open(&self) -> bool {
        self.lock().opened_at.is_some()
    }
    pub fn consecutive_failures(&self) -> u32 {
        self.lock().consecutive_failures
    }
    pub(crate) fn try_acquire(&self) -> Option<SplicePermit<'_>> {
        let mut st = self.lock();
        match st.opened_at {
            None => Some(SplicePermit {
                breaker: self,
                is_probe: false,
            }),
            Some(at) if at.elapsed() >= self.reset_after && !st.probe_in_flight => {
                st.probe_in_flight = true;
                Some(SplicePermit {
                    breaker: self,
                    is_probe: true,
                })
            }
            Some(_) => None,
        }
    }
    pub fn record_success(&self, metrics: &Metrics) {
        let mut st = self.lock();
        st.consecutive_failures = 0;
        st.opened_at = None;
        st.probe_in_flight = false;
        metrics.set_splice_circuit_open(false);
    }
    pub fn record_fallback(&self, err: &io::Error, metrics: &Metrics) -> bool {
        metrics.inc_splice_fallback();
        let mut st = self.lock();
        let was_probe = st.probe_in_flight;
        st.probe_in_flight = false;
        if !is_splice_unsupported_err(err) {
            return st.opened_at.is_some();
        }
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        if was_probe || st.consecutive_failures >= self.threshold {
            st.opened_at = Some(StdInstant::now());
            metrics.set_splice_circuit_open(true);
            return true;
        }
        st.opened_at.is_some()
    }
}
enum FirstReady {
    Client,
    Origin,
    Timeout,
}
async fn wait_first_ready(client: &TcpStream, origin: &TcpStream, deadline: Instant) -> FirstReady {
    let mut c_rd = pin!(client.readable());
    let mut o_rd = pin!(origin.readable());
    let mut sleep = pin!(time::sleep_until(deadline));
    poll_fn(|cx| {
        if c_rd.as_mut().poll(cx).is_ready() {
            return Poll::Ready(FirstReady::Client);
        }
        if o_rd.as_mut().poll(cx).is_ready() {
            return Poll::Ready(FirstReady::Origin);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(FirstReady::Timeout);
        }
        Poll::Pending
    })
    .await
}
fn peek_sni_once(client: &TcpStream, metrics: &Metrics) {
    let mut buf = [0u8; sni::SNI_PEEK_BUF_LEN];
    let bucket = match sys::recv_peek_nonblocking(client.as_fd(), &mut buf) {
        Ok(n) if n > 0 => sni::classify_client_hello(&buf[..n]),
        _ => SniBucket::Unknown,
    };
    metrics.inc_sni_local(bucket);
}
enum SpliceOutcome {
    Closed(CloseReason),
    Fallback(io::Error),
}
async fn run_splice_both<F>(
    client: &mut TcpStream,
    origin: &mut TcpStream,
    opts: RelayOptions,
    started_at: Instant,
    do_splice: F,
) -> Result<RelayStats, io::Error>
where
    F: Fn(BorrowedFd<'_>, BorrowedFd<'_>, usize) -> io::Result<usize>,
{
    let (activity, bytes_up, bytes_down) = (
        ActivityTracker::new(started_at),
        AtomicU64::new(0),
        AtomicU64::new(0),
    );
    let outcome = {
        let (c_ref, o_ref): (&TcpStream, &TcpStream) = (client, origin);
        let mut up = pin!(splice_one_way_with(
            c_ref,
            o_ref,
            opts.splice,
            &bytes_up,
            &activity,
            &do_splice
        ));
        let mut down = pin!(splice_one_way_with(
            o_ref,
            c_ref,
            opts.splice,
            &bytes_down,
            &activity,
            &do_splice
        ));
        let mut sleep = pin!(time::sleep_until(
            started_at + opts.relay.first_data_timeout
        ));
        let (mut up_done, mut down_done, mut idle_armed) = (false, false, false);
        poll_fn(|cx| {
            let mut fb: Option<(io::Error, bool)> = None;
            if !up_done && let Poll::Ready(res) = up.as_mut().poll(cx) {
                match res {
                    Ok(()) => up_done = true,
                    Err(SpliceDirError::Io(e)) => {
                        return Poll::Ready(SpliceOutcome::Closed(classify_err(e, true)));
                    }
                    Err(SpliceDirError::Fallback(e)) => fb = Some((e, true)),
                }
            }
            if !down_done && let Poll::Ready(res) = down.as_mut().poll(cx) {
                match res {
                    Ok(()) => down_done = true,
                    Err(SpliceDirError::Io(e)) => {
                        return Poll::Ready(SpliceOutcome::Closed(classify_err(e, false)));
                    }
                    Err(SpliceDirError::Fallback(e)) => {
                        if fb.is_none() {
                            fb = Some((e, false));
                        }
                    }
                }
            }
            if up_done && down_done {
                return Poll::Ready(SpliceOutcome::Closed(CloseReason::CleanEof));
            }
            if let Some((e, from_client)) = fb {
                if !activity.has_data() && !up_done && !down_done {
                    return Poll::Ready(SpliceOutcome::Fallback(e));
                }
                return Poll::Ready(SpliceOutcome::Closed(classify_err(
                    DirError::Read(e),
                    from_client,
                )));
            }
            if !idle_armed && activity.has_data() {
                idle_armed = true;
                sleep
                    .as_mut()
                    .reset(activity.last_instant() + opts.relay.idle_timeout);
            }
            loop {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let (deadline, reason) = if activity.has_data() {
                    idle_armed = true;
                    (
                        activity.last_instant() + opts.relay.idle_timeout,
                        CloseReason::IdleTimeout,
                    )
                } else {
                    (
                        started_at + opts.relay.first_data_timeout,
                        CloseReason::FirstDataTimeout,
                    )
                };
                if Instant::now() >= deadline {
                    return Poll::Ready(SpliceOutcome::Closed(reason));
                }
                sleep.as_mut().reset(deadline);
            }
        })
        .await
    };
    match outcome {
        SpliceOutcome::Fallback(e) => Err(e),
        SpliceOutcome::Closed(close_reason) => {
            match close_reason {
                CloseReason::ClientReset => {
                    let _ = origin.set_zero_linger();
                }
                CloseReason::OriginReset => {
                    let _ = client.set_zero_linger();
                }
                _ => {}
            }
            Ok(RelayStats {
                bytes_up: bytes_up.load(Ordering::Relaxed),
                bytes_down: bytes_down.load(Ordering::Relaxed),
                close_reason,
                duration_ms: activity.elapsed_ms(),
            })
        }
    }
}
pub async fn relay_splice_or_copy(
    client: TcpStream,
    origin: TcpStream,
    opts: RelayOptions,
    breaker: &SpliceCircuitBreaker,
    metrics: &Metrics,
) -> RelayStats {
    relay_splice_or_copy_with(client, origin, opts, breaker, metrics, sys::splice_once).await
}
pub(crate) async fn relay_splice_or_copy_with<F>(
    mut client: TcpStream,
    mut origin: TcpStream,
    opts: RelayOptions,
    breaker: &SpliceCircuitBreaker,
    metrics: &Metrics,
    do_splice: F,
) -> RelayStats
where
    F: Fn(BorrowedFd<'_>, BorrowedFd<'_>, usize) -> io::Result<usize>,
{
    let started_at = Instant::now();
    let use_splice = opts.splice_enabled && !breaker.is_open();
    if matches!(
        wait_first_ready(&client, &origin, started_at + opts.relay.first_data_timeout).await,
        FirstReady::Timeout
    ) {
        metrics.inc_sni_local(SniBucket::Unknown);
        if use_splice {
            metrics.inc_splice_flow();
        } else {
            metrics.inc_copy_flow();
        }
        let stats = RelayStats {
            bytes_up: 0,
            bytes_down: 0,
            close_reason: CloseReason::FirstDataTimeout,
            duration_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        stats.record_metrics(metrics);
        return stats;
    }
    peek_sni_once(&client, metrics);
    if let Some(mut permit) = opts.splice_enabled.then(|| breaker.try_acquire()).flatten() {
        match run_splice_both(&mut client, &mut origin, opts, started_at, do_splice).await {
            Ok(stats) => {
                if stats.close_reason == CloseReason::CleanEof {
                    permit.disarm();
                    breaker.record_success(metrics);
                } else {
                    drop(permit);
                }
                metrics.inc_splice_flow();
                stats.record_metrics(metrics);
                return stats;
            }
            Err(err) => {
                permit.disarm();
                breaker.record_fallback(&err, metrics);
            }
        }
    }
    metrics.inc_copy_flow();
    let mut stats = relay_copy(client, origin, opts.relay).await;
    stats.duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    stats.record_metrics(metrics);
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::Instant;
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
    #[test]
    fn state_machine_invariants_and_config() {
        let cfg = SpliceConfig::from_config(&Config::default());
        assert_eq!((cfg.chunk_bytes, cfg.pipe_size_bytes), (65_536, 262_144));
        let mut s_eof = SpliceOneWayState::default();
        assert!(s_eof.can_fallback());
        s_eof.record_read(0);
        assert!(s_eof.src_eof && !s_eof.can_fallback());
        let mut s_data = SpliceOneWayState::default();
        s_data.record_read(16);
        assert_eq!((s_data.in_pipe, s_data.can_fallback()), (16, false));
        s_data.record_write(16);
        assert_eq!((s_data.in_pipe, s_data.can_fallback()), (0, false));
    }
    #[test]
    fn one_way_splice_loopback_wouldblock_and_half_close() {
        run_rt(async {
            let (mut c_peer, p_client) = loopback_pair().await;
            let (mut p_origin, mut o_peer) = loopback_pair().await;
            let cfg = SpliceConfig {
                chunk_bytes: 16_384,
                pipe_size_bytes: 65_536,
            };
            let delivered = AtomicU64::new(0);
            let activity = ActivityTracker::new(Instant::now());
            let payload: Vec<u8> = (0..196_608u32).map(|i| ((i * 13) % 251) as u8).collect();
            let send_buf = payload.clone();
            let writer = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                c_peer.write_all(&send_buf).await.unwrap();
                c_peer.shutdown().await.unwrap();
            });
            let reader = tokio::spawn(async move {
                let mut got = Vec::new();
                o_peer.read_to_end(&mut got).await.unwrap();
                o_peer.write_all(b"ack").await.unwrap();
                got
            });
            splice_one_way(&p_client, &p_origin, cfg, &delivered, &activity)
                .await
                .unwrap();
            writer.await.unwrap();
            let got = reader.await.unwrap();
            assert_eq!(got, payload);
            assert_eq!(delivered.load(Ordering::Relaxed), payload.len() as u64);
            assert!(activity.has_data());
            let mut ack = [0u8; 3];
            p_origin.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"ack");
        });
    }
    #[test]
    fn one_way_exact_delivered_and_no_fallback_after_progress() {
        run_rt(async {
            let (mut c_peer, p_client) = loopback_pair().await;
            let (p_origin, mut o_peer) = loopback_pair().await;
            c_peer.write_all(b"0123456789ab").await.unwrap();
            let cfg = SpliceConfig {
                chunk_bytes: 4_096,
                pipe_size_bytes: 65_536,
            };
            let delivered = AtomicU64::new(0);
            let activity = ActivityTracker::new(Instant::now());
            let mut step = 0u8;
            let err = splice_one_way_with(
                &p_client,
                &p_origin,
                cfg,
                &delivered,
                &activity,
                |a, b, len| match step {
                    0 => {
                        let r = sys::splice_once(a, b, len);
                        if r.is_ok() {
                            step = 1;
                        }
                        r
                    }
                    1 => {
                        let r = sys::splice_once(a, b, len.min(5));
                        if r.is_ok() {
                            step = 2;
                        }
                        r
                    }
                    _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, SpliceDirError::Io(DirError::Write(_))) && !err.is_fallback());
            assert_eq!(delivered.load(Ordering::Relaxed), 5);
            let mut got = [0u8; 5];
            o_peer.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"01234");
        });
    }
    #[test]
    fn one_way_fallback_only_before_byte_or_eof() {
        run_rt(async {
            let cfg = SpliceConfig {
                chunk_bytes: 4_096,
                pipe_size_bytes: 65_536,
            };
            let (mut c1, mut p_c1) = loopback_pair().await;
            let (p_o1, _o1) = loopback_pair().await;
            c1.write_all(b"hello").await.unwrap();
            let (d1, a1) = (AtomicU64::new(0), ActivityTracker::new(Instant::now()));
            let e1 = splice_one_way_with(&p_c1, &p_o1, cfg, &d1, &a1, |_, _, _| {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            })
            .await
            .unwrap_err();
            assert!(e1.is_fallback() && d1.load(Ordering::Relaxed) == 0 && !a1.has_data());
            let mut untouched = [0u8; 5];
            p_c1.read_exact(&mut untouched).await.unwrap();
            assert_eq!(&untouched, b"hello");
            let (c2, p_c2) = loopback_pair().await;
            let (p_o2, _o2) = loopback_pair().await;
            c2.set_zero_linger().unwrap();
            drop(c2);
            let (d2, a2) = (AtomicU64::new(0), ActivityTracker::new(Instant::now()));
            let e2 = splice_one_way(&p_c2, &p_o2, cfg, &d2, &a2)
                .await
                .unwrap_err();
            assert!(matches!(e2, SpliceDirError::Io(DirError::Read(_))) && !e2.is_fallback());
            let (mut c3, p_c3) = loopback_pair().await;
            let (p_o3, mut o3) = loopback_pair().await;
            c3.shutdown().await.unwrap();
            let (d3, a3) = (AtomicU64::new(0), ActivityTracker::new(Instant::now()));
            splice_one_way(&p_c3, &p_o3, cfg, &d3, &a3).await.unwrap();
            let mut empty = Vec::new();
            o3.read_to_end(&mut empty).await.unwrap();
            assert!(empty.is_empty() && d3.load(Ordering::Relaxed) == 0 && !a3.has_data());
        });
    }
    fn fast_opts(splice_enabled: bool, first_ms: u64, idle_ms: u64) -> RelayOptions {
        let relay = RelayConfig {
            copy_chunk_bytes: 4_096,
            first_data_timeout: Duration::from_millis(first_ms),
            idle_timeout: Duration::from_millis(idle_ms),
        };
        RelayOptions {
            relay,
            splice: SpliceConfig {
                chunk_bytes: 4_096,
                pipe_size_bytes: 65_536,
            },
            splice_enabled,
        }
    }
    fn sample_ch(host: &[u8]) -> Vec<u8> {
        let ext = [
            ((3 + host.len()) as u16).to_be_bytes().as_slice(),
            &[0],
            &(host.len() as u16).to_be_bytes(),
            host,
        ]
        .concat();
        let mut ch = [
            b"\x03\x03".as_slice(),
            &[0x55; 32],
            &[0, 0, 2, 0x13, 0x01, 1, 0],
            &((4 + ext.len()) as u16).to_be_bytes(),
            &[0, 0],
            &(ext.len() as u16).to_be_bytes(),
            &ext,
        ]
        .concat();
        let n = ch.len();
        let mut rec = vec![
            0x16,
            0x03,
            0x01,
            ((n + 4) >> 8) as u8,
            ((n + 4) & 0xff) as u8,
            0x01,
            (n >> 16) as u8,
            (n >> 8) as u8,
            (n & 0xff) as u8,
        ];
        rec.append(&mut ch);
        rec
    }
    #[test]
    fn bidirectional_splice_sni_peek_and_incomplete_no_wait() {
        run_rt(async {
            let (m, b, ch) = (
                Metrics::new(),
                SpliceCircuitBreaker::default(),
                sample_ch(b"oca.nflxvideo.net"),
            );
            assert!(RelayOptions::from_config(&Config::default()).splice_enabled && !b.is_open());
            let (mut c1, pc1) = loopback_pair().await;
            let (po1, mut o1) = loopback_pair().await;
            let ch_tx = ch.clone();
            let cli = tokio::spawn(async move {
                c1.write_all(&ch_tx).await.unwrap();
                c1.shutdown().await.unwrap();
                let mut r = Vec::new();
                c1.read_to_end(&mut r).await.unwrap();
                r
            });
            let srv = tokio::spawn(async move {
                let mut q = Vec::new();
                o1.read_to_end(&mut q).await.unwrap();
                o1.write_all(b"server-ok").await.unwrap();
                o1.shutdown().await.unwrap();
                q
            });
            let s1 = relay_splice_or_copy(pc1, po1, fast_opts(true, 2_000, 2_000), &b, &m).await;
            assert_eq!(
                (cli.await.unwrap().as_slice(), srv.await.unwrap()),
                (&b"server-ok"[..], ch.clone())
            );
            assert_eq!(
                (
                    s1.close_reason,
                    s1.bytes_up,
                    s1.bytes_down,
                    m.sni_local_count(SniBucket::NflxVideo)
                ),
                (CloseReason::CleanEof, ch.len() as u64, 9, 1)
            );
            let prom = m.render_prometheus(Default::default(), None);
            assert!(
                prom.contains("data_path_flows_total{path=\"splice\"} 1\n")
                    && !prom.to_ascii_lowercase().contains("nflx")
            );
            let (mut c2, pc2) = loopback_pair().await;
            let (po2, mut o2) = loopback_pair().await;
            let ch2 = ch.clone();
            let send = tokio::spawn(async move {
                c2.write_all(&ch2[..20]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
                c2.write_all(&ch2[20..]).await.unwrap();
                c2.shutdown().await.unwrap();
            });
            let recv = tokio::spawn(async move {
                let mut g = Vec::new();
                o2.read_to_end(&mut g).await.unwrap();
                o2.shutdown().await.unwrap();
                g
            });
            let s2 = relay_splice_or_copy(pc2, po2, fast_opts(true, 2_000, 2_000), &b, &m).await;
            send.await.unwrap();
            assert_eq!(
                (
                    recv.await.unwrap(),
                    s2.close_reason,
                    m.sni_local_count(SniBucket::Unknown)
                ),
                (ch, CloseReason::CleanEof, 1)
            );
        });
    }
    #[test]
    fn splice_fallback_circuit_breaker_and_no_fallback_after_progress() {
        run_rt(async {
            let (m, b, calls) = (
                Metrics::new(),
                SpliceCircuitBreaker::new(2),
                AtomicU32::new(0),
            );
            let mut calls_at_trip = 0u32;
            for round in 0..3 {
                let (mut c, pc) = loopback_pair().await;
                let (po, mut o) = loopback_pair().await;
                let cli = tokio::spawn(async move {
                    c.write_all(b"req").await.unwrap();
                    c.shutdown().await.unwrap();
                    let mut r = Vec::new();
                    c.read_to_end(&mut r).await.unwrap();
                    r
                });
                let srv = tokio::spawn(async move {
                    let mut q = Vec::new();
                    o.read_to_end(&mut q).await.unwrap();
                    o.write_all(b"res").await.unwrap();
                    o.shutdown().await.unwrap();
                    q
                });
                let s = relay_splice_or_copy_with(
                    pc,
                    po,
                    fast_opts(true, 2_000, 2_000),
                    &b,
                    &m,
                    |_, _, _| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        Err(io::Error::from_raw_os_error(libc::EINVAL))
                    },
                )
                .await;
                assert_eq!(
                    (
                        cli.await.unwrap().as_slice(),
                        srv.await.unwrap().as_slice(),
                        s.close_reason,
                        s.bytes_up,
                        s.bytes_down
                    ),
                    (&b"res"[..], &b"req"[..], CloseReason::CleanEof, 3, 3)
                );
                if round == 0 {
                    assert!(!b.is_open() && !m.is_splice_circuit_open());
                }
                if round == 1 {
                    assert!(b.is_open() && m.is_splice_circuit_open());
                    calls_at_trip = calls.load(Ordering::Relaxed);
                }
            }
            assert!(
                calls_at_trip > 0
                    && calls.load(Ordering::Relaxed) == calls_at_trip
                    && b.consecutive_failures() == 2
            );
            let prom = m.render_prometheus(Default::default(), None);
            assert!(
                prom.contains("splice_fallbacks_total 2\n")
                    && prom.contains("data_path_flows_total{path=\"copy\"} 3\n")
            );
            let (m2, b2) = (Metrics::new(), SpliceCircuitBreaker::new(2));
            let (mut c, pc) = loopback_pair().await;
            let (po, mut o) = loopback_pair().await;
            let po_fd = std::os::fd::AsRawFd::as_raw_fd(&po);
            let srv = tokio::spawn(async move {
                let mut x = [0u8; 4];
                o.read_exact(&mut x).await.unwrap();
                o.write_all(b"pong").await.unwrap();
                x
            });
            c.write_all(b"ping").await.unwrap();
            let s = relay_splice_or_copy_with(
                pc,
                po,
                fast_opts(true, 2_000, 2_000),
                &b2,
                &m2,
                |a, b, n| {
                    if std::os::fd::AsRawFd::as_raw_fd(&a) == po_fd {
                        Err(io::Error::from_raw_os_error(libc::EINVAL))
                    } else {
                        sys::splice_once(a, b, n)
                    }
                },
            )
            .await;
            assert_eq!(
                (
                    srv.await.unwrap(),
                    s.close_reason,
                    s.bytes_up,
                    s.bytes_down,
                    b2.consecutive_failures()
                ),
                (*b"ping", CloseReason::OriginError, 4, 0, 0)
            );
        });
    }
    #[test]
    fn bidirectional_splice_timeouts_and_reset_propagation() {
        run_rt(async {
            let (m, b) = (Metrics::new(), SpliceCircuitBreaker::default());
            let (_c1, pc1) = loopback_pair().await;
            let (po1, _o1) = loopback_pair().await;
            let s1 = relay_splice_or_copy(pc1, po1, fast_opts(true, 60, 2_000), &b, &m).await;
            assert_eq!(
                (
                    s1.close_reason,
                    s1.bytes_up,
                    s1.bytes_down,
                    m.sni_local_count(SniBucket::Unknown)
                ),
                (CloseReason::FirstDataTimeout, 0, 0, 1)
            );
            let (mut c2, pc2) = loopback_pair().await;
            let (po2, mut o2) = loopback_pair().await;
            c2.write_all(b"hi").await.unwrap();
            let o_rd = tokio::spawn(async move {
                let mut x = [0u8; 2];
                o2.read_exact(&mut x).await.unwrap();
                o2
            });
            let s2 = relay_splice_or_copy(pc2, po2, fast_opts(true, 2_000, 80), &b, &m).await;
            let _o2 = o_rd.await.unwrap();
            assert_eq!(
                (s2.close_reason, s2.bytes_up, s2.bytes_down),
                (CloseReason::IdleTimeout, 2, 0)
            );
            let (mut c3, pc3) = loopback_pair().await;
            let (po3, mut o3) = loopback_pair().await;
            c3.write_all(b"go").await.unwrap();
            let resetter = tokio::spawn(async move {
                let mut x = [0u8; 2];
                o3.read_exact(&mut x).await.unwrap();
                o3.set_zero_linger().unwrap();
                drop(o3);
            });
            let s3 = relay_splice_or_copy(pc3, po3, fast_opts(true, 2_000, 2_000), &b, &m).await;
            resetter.await.unwrap();
            assert_eq!(
                (s3.close_reason, s3.bytes_up, s3.bytes_down),
                (CloseReason::OriginReset, 2, 0)
            );
            assert_eq!(
                c3.read(&mut [0u8; 2]).await.unwrap_err().kind(),
                ErrorKind::ConnectionReset
            );
        });
    }
}
