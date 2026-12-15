#![allow(dead_code)]
use crate::config::types::Config;
use crate::metrics::{ErrorKind as MetricErrorKind, Metrics, TimeoutKind};
use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{
    TcpStream,
    tcp::{ReadHalf, WriteHalf},
};
use tokio::time::{self, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    CleanEof,
    ClientReset,
    OriginReset,
    FirstDataTimeout,
    IdleTimeout,
    ClientError,
    OriginError,
    Shutdown,
}

impl CloseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleanEof => "clean_eof",
            Self::ClientReset => "client_reset",
            Self::OriginReset => "origin_reset",
            Self::FirstDataTimeout => "first_data_timeout",
            Self::IdleTimeout => "idle_timeout",
            Self::ClientError => "client_error",
            Self::OriginError => "origin_error",
            Self::Shutdown => "shutdown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayConfig {
    pub copy_chunk_bytes: usize,
    pub first_data_timeout: Duration,
    pub idle_timeout: Duration,
}

impl RelayConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            copy_chunk_bytes: cfg.copy_chunk_bytes as usize,
            first_data_timeout: Duration::from_secs(cfg.first_data_timeout_sec),
            idle_timeout: Duration::from_secs(cfg.idle_timeout_sec),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayStats {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub close_reason: CloseReason,
    pub duration_ms: u64,
}

impl RelayStats {
    pub fn record_metrics(&self, metrics: &Metrics) {
        metrics.add_bytes(self.bytes_up, self.bytes_down);
        match self.close_reason {
            CloseReason::FirstDataTimeout => metrics.inc_timeout(TimeoutKind::FirstData),
            CloseReason::IdleTimeout => metrics.inc_timeout(TimeoutKind::Idle),
            CloseReason::ClientReset => metrics.inc_error(MetricErrorKind::ClientReset),
            CloseReason::OriginReset => metrics.inc_error(MetricErrorKind::OriginReset),
            CloseReason::ClientError | CloseReason::OriginError => {
                metrics.inc_error(MetricErrorKind::Relay)
            }
            CloseReason::CleanEof | CloseReason::Shutdown => {}
        }
    }
}

#[derive(Debug)]
pub struct ActivityTracker {
    started_at: Instant,
    last_ms: AtomicU64,
    saw_data: AtomicBool,
}

impl ActivityTracker {
    pub fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            last_ms: AtomicU64::new(0),
            saw_data: AtomicBool::new(false),
        }
    }
    pub fn touch(&self) {
        self.last_ms.store(self.elapsed_ms(), Ordering::Relaxed);
        self.saw_data.store(true, Ordering::Relaxed);
    }
    pub fn has_data(&self) -> bool {
        self.saw_data.load(Ordering::Relaxed)
    }
    pub fn last_instant(&self) -> Instant {
        self.started_at + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

pub(crate) enum DirError {
    Read(io::Error),
    Write(io::Error),
}

pub(crate) fn is_reset_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::ConnectionAborted
    )
}

pub(crate) fn classify_err(err: DirError, client_to_origin: bool) -> CloseReason {
    let (on_client, io_err) = match err {
        DirError::Read(e) => (client_to_origin, e),
        DirError::Write(e) => (!client_to_origin, e),
    };
    match (on_client, is_reset_err(&io_err)) {
        (true, true) => CloseReason::ClientReset,
        (true, false) => CloseReason::ClientError,
        (false, true) => CloseReason::OriginReset,
        (false, false) => CloseReason::OriginError,
    }
}

async fn copy_one_way(
    mut reader: ReadHalf<'_>,
    mut writer: WriteHalf<'_>,
    chunk_bytes: usize,
    delivered: &AtomicU64,
    activity: &ActivityTracker,
) -> Result<(), DirError> {
    let mut buf = vec![0u8; chunk_bytes];
    loop {
        let n = reader.read(&mut buf).await.map_err(DirError::Read)?;
        if n == 0 {
            writer.shutdown().await.map_err(DirError::Write)?;
            return Ok(());
        }
        activity.touch();
        let mut off = 0;
        while off < n {
            let w = writer.write(&buf[off..n]).await.map_err(DirError::Write)?;
            if w == 0 {
                return Err(DirError::Write(io::Error::new(
                    ErrorKind::WriteZero,
                    "write zero",
                )));
            }
            off += w;
            delivered.fetch_add(w as u64, Ordering::Relaxed);
            activity.touch();
        }
    }
}

pub async fn relay_copy(
    mut client: TcpStream,
    mut origin: TcpStream,
    cfg: RelayConfig,
) -> RelayStats {
    let started_at = Instant::now();
    let activity = ActivityTracker::new(started_at);
    let bytes_up = AtomicU64::new(0);
    let bytes_down = AtomicU64::new(0);
    let chunk = cfg.copy_chunk_bytes.clamp(4_096, 4_194_304);
    let close_reason = {
        let (cr, cw) = client.split();
        let (or, ow) = origin.split();
        let mut up = pin!(copy_one_way(cr, ow, chunk, &bytes_up, &activity));
        let mut down = pin!(copy_one_way(or, cw, chunk, &bytes_down, &activity));
        let mut sleep = pin!(time::sleep_until(started_at + cfg.first_data_timeout));
        let (mut up_done, mut down_done, mut idle_armed) = (false, false, false);
        poll_fn(|cx| {
            if !up_done && let Poll::Ready(res) = up.as_mut().poll(cx) {
                match res {
                    Ok(()) => up_done = true,
                    Err(e) => return Poll::Ready(classify_err(e, true)),
                }
            }
            if !down_done && let Poll::Ready(res) = down.as_mut().poll(cx) {
                match res {
                    Ok(()) => down_done = true,
                    Err(e) => return Poll::Ready(classify_err(e, false)),
                }
            }
            if up_done && down_done {
                return Poll::Ready(CloseReason::CleanEof);
            }
            if !idle_armed && activity.has_data() {
                idle_armed = true;
                sleep
                    .as_mut()
                    .reset(activity.last_instant() + cfg.idle_timeout);
            }
            loop {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let now = Instant::now();
                let (deadline, reason) = if activity.has_data() {
                    idle_armed = true;
                    (
                        activity.last_instant() + cfg.idle_timeout,
                        CloseReason::IdleTimeout,
                    )
                } else {
                    (
                        started_at + cfg.first_data_timeout,
                        CloseReason::FirstDataTimeout,
                    )
                };
                if now >= deadline {
                    return Poll::Ready(reason);
                }
                sleep.as_mut().reset(deadline);
            }
        })
        .await
    };
    match close_reason {
        CloseReason::ClientReset => {
            let _ = origin.set_zero_linger();
        }
        CloseReason::OriginReset => {
            let _ = client.set_zero_linger();
        }
        _ => {}
    }
    RelayStats {
        bytes_up: bytes_up.load(Ordering::Relaxed),
        bytes_down: bytes_down.load(Ordering::Relaxed),
        close_reason,
        duration_ms: activity.elapsed_ms(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn run_rt<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    fn fast_cfg(first_ms: u64, idle_ms: u64) -> RelayConfig {
        RelayConfig {
            copy_chunk_bytes: 4_096,
            first_data_timeout: Duration::from_millis(first_ms),
            idle_timeout: Duration::from_millis(idle_ms),
        }
    }

    #[test]
    fn copy_relay_bidirectional_and_half_close() {
        run_rt(async {
            let (mut c_peer, p_client) = loopback_pair().await;
            let (p_origin, mut o_peer) = loopback_pair().await;
            let task = tokio::spawn(relay_copy(p_client, p_origin, fast_cfg(2_000, 2_000)));
            let up_data: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
            let down_data: Vec<u8> = (0..20_480u32).map(|i| ((i * 7) % 251) as u8).collect();
            c_peer.write_all(&up_data).await.unwrap();
            c_peer.shutdown().await.unwrap();
            let mut got_up = Vec::new();
            o_peer.read_to_end(&mut got_up).await.unwrap();
            assert_eq!(got_up, up_data);
            o_peer.write_all(&down_data).await.unwrap();
            o_peer.shutdown().await.unwrap();
            let mut got_down = Vec::new();
            c_peer.read_to_end(&mut got_down).await.unwrap();
            assert_eq!(got_down, down_data);
            let stats = task.await.unwrap();
            assert_eq!(
                (stats.close_reason, stats.bytes_up, stats.bytes_down),
                (CloseReason::CleanEof, 16_384, 20_480)
            );
        });
    }

    #[test]
    fn copy_relay_propagates_origin_and_client_reset() {
        run_rt(async {
            let (mut c_peer, p_client) = loopback_pair().await;
            let (p_origin, mut o_peer) = loopback_pair().await;
            let task = tokio::spawn(relay_copy(p_client, p_origin, fast_cfg(2_000, 2_000)));
            c_peer.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            o_peer.read_exact(&mut buf).await.unwrap();
            o_peer.set_zero_linger().unwrap();
            drop(o_peer);
            let s = task.await.unwrap();
            assert_eq!(
                (s.close_reason, s.bytes_up, s.bytes_down),
                (CloseReason::OriginReset, 4, 0)
            );
            assert_eq!(
                c_peer.read(&mut buf).await.unwrap_err().kind(),
                ErrorKind::ConnectionReset
            );
            let (mut c_peer, p_client) = loopback_pair().await;
            let (p_origin, mut o_peer) = loopback_pair().await;
            let task = tokio::spawn(relay_copy(p_client, p_origin, fast_cfg(2_000, 2_000)));
            c_peer.write_all(b"ok").await.unwrap();
            o_peer.read_exact(&mut buf[..2]).await.unwrap();
            c_peer.set_zero_linger().unwrap();
            drop(c_peer);
            let s = task.await.unwrap();
            assert_eq!(
                (s.close_reason, s.bytes_up, s.bytes_down),
                (CloseReason::ClientReset, 2, 0)
            );
            assert_eq!(
                o_peer.read(&mut buf).await.unwrap_err().kind(),
                ErrorKind::ConnectionReset
            );
        });
    }

    #[test]
    fn copy_relay_first_data_and_idle_timeouts_and_metrics() {
        run_rt(async {
            let (_c1, p_c1) = loopback_pair().await;
            let (p_o1, _o1) = loopback_pair().await;
            let s1 = relay_copy(p_c1, p_o1, fast_cfg(60, 2_000)).await;
            assert_eq!(
                (s1.close_reason, s1.bytes_up, s1.bytes_down),
                (CloseReason::FirstDataTimeout, 0, 0)
            );
            let (mut c2, p_c2) = loopback_pair().await;
            let (p_o2, mut o2) = loopback_pair().await;
            let task = tokio::spawn(relay_copy(p_c2, p_o2, fast_cfg(2_000, 80)));
            c2.write_all(b"hi").await.unwrap();
            let mut b = [0u8; 2];
            o2.read_exact(&mut b).await.unwrap();
            let s2 = task.await.unwrap();
            assert_eq!(
                (s2.close_reason, s2.bytes_up, s2.bytes_down),
                (CloseReason::IdleTimeout, 2, 0)
            );
            assert!(s2.duration_ms < 1_000);
            let m = Metrics::new();
            s1.record_metrics(&m);
            s2.record_metrics(&m);
            let p = m.render_prometheus(Default::default(), None);
            assert!(
                p.contains("timeouts_total{kind=\"first_data\"} 1\n")
                    && p.contains("timeouts_total{kind=\"idle\"} 1\n")
            );
            assert!(
                p.contains("bytes_total{direction=\"up\"} 2\n")
                    && CloseReason::CleanEof.as_str() == "clean_eof"
            );
            assert_eq!(
                RelayConfig::from_config(&Config::default()).copy_chunk_bytes,
                65_536
            );
        });
    }
}
