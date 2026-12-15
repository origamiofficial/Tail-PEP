#![allow(dead_code)]
use crate::{
    config::types::{Config, LogLevel},
    error::AppError,
    guard::SourceGuard,
    log::Logger,
    metrics::{LogStats, Metrics, sample_proc_self},
};
use std::{future::poll_fn, io, net::SocketAddr, pin::pin, sync::Arc, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
};

pub const TELEMETRY_MAX_CLIENTS: usize = 16;
pub const TELEMETRY_MAX_HEADER_BYTES: usize = 4_096;
pub const TELEMETRY_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const CT_PROM: &str = "text/plain; version=0.0.4; charset=utf-8";
const CT_TEXT: &str = "text/plain; charset=utf-8";

#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub bind_addr: SocketAddr,
    pub path: String,
    pub source_guard: SourceGuard,
    pub resource_metrics: bool,
    pub max_clients: usize,
    pub max_header_bytes: usize,
    pub io_timeout: Duration,
}
impl TelemetryConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            bind_addr: SocketAddr::from((cfg.telemetry_bind_ipv4, cfg.telemetry_port)),
            path: cfg.telemetry_path.clone(),
            source_guard: SourceGuard::from_config(cfg),
            resource_metrics: cfg.resource_metrics_enabled,
            max_clients: TELEMETRY_MAX_CLIENTS,
            max_header_bytes: TELEMETRY_MAX_HEADER_BYTES,
            io_timeout: TELEMETRY_IO_TIMEOUT,
        }
    }
}
pub struct TelemetryServer {
    listener: TcpListener,
    cfg: Arc<TelemetryConfig>,
    metrics: Arc<Metrics>,
    logger: Arc<Logger>,
    sem: Arc<Semaphore>,
}
impl TelemetryServer {
    pub async fn bind(
        cfg: TelemetryConfig,
        metrics: Arc<Metrics>,
        logger: Arc<Logger>,
    ) -> Result<Self, AppError> {
        if cfg.bind_addr.ip().is_unspecified() {
            return Err(AppError::Config(
                "telemetry bind address must not be unspecified".into(),
            ));
        }
        let listener = TcpListener::bind(cfg.bind_addr).await?;
        let sem = Arc::new(Semaphore::new(cfg.max_clients.max(1)));
        Ok(Self {
            listener,
            cfg: Arc::new(cfg),
            metrics,
            logger,
            sem,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub(crate) fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.sem)
    }
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) {
        while let Some(res) = accept_or_stop(&self.listener, &mut shutdown).await {
            let (stream, peer) = match res {
                Ok(pair) => pair,
                Err(e) => {
                    self.logger.log_rate_limited(
                        LogLevel::Warning,
                        "telemetry_accept",
                        "telemetry_accept_error",
                        &[("err", &e.to_string())],
                    );
                    tokio::time::sleep(ACCEPT_ERR_BACKOFF).await;
                    continue;
                }
            };
            if self.cfg.source_guard.check(peer.ip()).is_err() {
                self.logger.log_rate_limited(
                    LogLevel::Debug,
                    "telemetry_source",
                    "telemetry_rejected",
                    &[("reason", "source_guard")],
                );
                continue;
            }
            let Ok(permit) = Arc::clone(&self.sem).try_acquire_owned() else {
                self.logger.log_rate_limited(
                    LogLevel::Warning,
                    "telemetry_cap",
                    "telemetry_rejected",
                    &[("reason", "max_clients")],
                );
                continue;
            };
            let (cfg, metrics, logger) = (
                Arc::clone(&self.cfg),
                Arc::clone(&self.metrics),
                Arc::clone(&self.logger),
            );
            tokio::spawn(async move {
                let _permit = permit;
                handle_client(stream, &cfg, &metrics, &logger).await;
            });
        }
    }
}
async fn accept_or_stop(
    listener: &TcpListener,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<io::Result<(TcpStream, SocketAddr)>> {
    loop {
        if *shutdown.borrow() {
            return None;
        }
        let step = {
            let mut stop = pin!(shutdown.changed());
            poll_fn(|cx| {
                if let Poll::Ready(res) = stop.as_mut().poll(cx) {
                    return Poll::Ready(Err(res.is_err()));
                }
                match listener.poll_accept(cx) {
                    Poll::Ready(r) => Poll::Ready(Ok(r)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        };
        match step {
            Ok(res) => return Some(res),
            Err(closed) => {
                if closed || *shutdown.borrow() {
                    return None;
                }
            }
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedReq {
    Get,
    Head,
    BadRequest,
    NotFound,
    MethodNotAllowed,
}
fn parse_request(raw: &[u8], expected_path: &str) -> ParsedReq {
    let Some(line_end) = raw.windows(2).position(|w| w == b"\r\n") else {
        return ParsedReq::BadRequest;
    };
    let Ok(line) = std::str::from_utf8(&raw[..line_end]) else {
        return ParsedReq::BadRequest;
    };
    if line.bytes().any(|b| b.is_ascii_control()) {
        return ParsedReq::BadRequest;
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParsedReq::BadRequest;
    };
    if !matches!(ver, "HTTP/1.1" | "HTTP/1.0")
        || target.is_empty()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return ParsedReq::BadRequest;
    }
    match method {
        "GET" => {
            if target == expected_path {
                ParsedReq::Get
            } else {
                ParsedReq::NotFound
            }
        }
        "HEAD" => {
            if target == expected_path {
                ParsedReq::Head
            } else {
                ParsedReq::NotFound
            }
        }
        _ => ParsedReq::MethodNotAllowed,
    }
}
enum ReadHeaders {
    Complete(usize),
    TooLarge,
    Closed,
}
async fn read_headers(
    stream: &mut TcpStream,
    buf: &mut [u8],
    limit: usize,
) -> io::Result<ReadHeaders> {
    let (mut used, max_read) = (0usize, (limit + 1).min(buf.len()));
    loop {
        if let Some(pos) = buf[..used].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(if pos + 4 <= limit {
                ReadHeaders::Complete(pos + 4)
            } else {
                ReadHeaders::TooLarge
            });
        }
        if used >= max_read {
            return Ok(ReadHeaders::TooLarge);
        }
        let n = stream.read(&mut buf[used..max_read]).await?;
        if n == 0 {
            return Ok(ReadHeaders::Closed);
        }
        used += n;
    }
}
async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    ct: &str,
    extra: &str,
    body: &[u8],
    send_body: bool,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if send_body && !body.is_empty() {
        stream.write_all(body).await?;
    }
    let _ = stream.shutdown().await;
    Ok(())
}
async fn handle_client(
    mut stream: TcpStream,
    cfg: &TelemetryConfig,
    metrics: &Metrics,
    logger: &Logger,
) {
    let limit = cfg.max_header_bytes.clamp(64, TELEMETRY_MAX_HEADER_BYTES);
    let _ = tokio::time::timeout(cfg.io_timeout, async {
        let mut buf = [0u8; TELEMETRY_MAX_HEADER_BYTES + 1];
        let end = match read_headers(&mut stream, &mut buf, limit).await {
            Ok(ReadHeaders::Complete(n)) => n,
            Ok(ReadHeaders::TooLarge) => {
                let _ = write_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    CT_TEXT,
                    "",
                    b"headers too large\n",
                    true,
                )
                .await;
                return;
            }
            Ok(ReadHeaders::Closed) | Err(_) => return,
        };
        let req = parse_request(&buf[..end], &cfg.path);
        match req {
            ParsedReq::Get | ParsedReq::Head => {
                let ps = cfg.resource_metrics.then(sample_proc_self);
                let body = metrics.render_prometheus(LogStats::from_logger(logger), ps);
                let _ = write_response(
                    &mut stream,
                    "200 OK",
                    CT_PROM,
                    "",
                    body.as_bytes(),
                    req == ParsedReq::Get,
                )
                .await;
            }
            ParsedReq::BadRequest => {
                let _ = write_response(
                    &mut stream,
                    "400 Bad Request",
                    CT_TEXT,
                    "",
                    b"bad request\n",
                    true,
                )
                .await;
            }
            ParsedReq::NotFound => {
                let _ = write_response(
                    &mut stream,
                    "404 Not Found",
                    CT_TEXT,
                    "",
                    b"not found\n",
                    true,
                )
                .await;
            }
            ParsedReq::MethodNotAllowed => {
                let _ = write_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    CT_TEXT,
                    "Allow: GET, HEAD\r\n",
                    b"method not allowed\n",
                    true,
                )
                .await;
            }
        }
    })
    .await;
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{log::LogConfig, metrics::SniBucket};
    use std::path::PathBuf;
    fn run_rt<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }
    fn test_logger() -> Arc<Logger> {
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
    fn test_cfg(
        allow_loopback: bool,
        resource_metrics: bool,
        max_clients: usize,
        timeout_ms: u64,
    ) -> TelemetryConfig {
        let v4 = if allow_loopback {
            "127.0.0.0/8"
        } else {
            "100.64.0.0/10"
        }
        .parse()
        .unwrap();
        let v6 = "fd7a:115c:a1e0::/48".parse().unwrap();
        TelemetryConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            path: "/metrics".into(),
            source_guard: SourceGuard::new(v4, v6, &[]),
            resource_metrics,
            max_clients,
            max_header_bytes: TELEMETRY_MAX_HEADER_BYTES,
            io_timeout: Duration::from_millis(timeout_ms),
        }
    }
    async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let _ = s.write_all(req).await;
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }
    #[test]
    fn get_head_errors_oversize_and_no_sni_leak() {
        run_rt(async {
            let dc = TelemetryConfig::from_config(&Config::default());
            assert_eq!(
                (dc.max_clients, dc.max_header_bytes, dc.io_timeout),
                (16, 4_096, Duration::from_secs(5))
            );
            let (m, log) = (Arc::new(Metrics::new()), test_logger());
            m.on_accept();
            m.inc_sni_local(SniBucket::NflxVideo);
            m.inc_sni_local(SniBucket::Netflix);
            let bad = TelemetryConfig {
                bind_addr: "0.0.0.0:0".parse().unwrap(),
                ..test_cfg(true, false, 16, 2_000)
            };
            assert!(
                TelemetryServer::bind(bad, Arc::clone(&m), Arc::clone(&log))
                    .await
                    .is_err()
            );
            let srv = TelemetryServer::bind(test_cfg(true, false, 16, 2_000), Arc::clone(&m), log)
                .await
                .unwrap();
            let (addr, (tx, rx)) = (srv.local_addr().unwrap(), watch::channel(false));
            let task = tokio::spawn(srv.serve(rx));
            let get = send_raw(addr, b"GET /metrics HTTP/1.1\r\nHost: local\r\n\r\n").await;
            let (gh, gb) = get.split_once("\r\n\r\n").unwrap();
            assert!(
                gh.starts_with("HTTP/1.1 200 OK")
                    && gb.contains("tailscale_splitter_connections_accepted_total 1\n")
            );
            let low = get.to_ascii_lowercase();
            for bad_tok in ["sni", "nflx", "netflix", "hostname", "destination="] {
                assert!(!low.contains(bad_tok));
            }
            let head = send_raw(addr, b"HEAD /metrics HTTP/1.1\r\nHost: local\r\n\r\n").await;
            let (hh, hb) = head.split_once("\r\n\r\n").unwrap();
            assert!(
                hh.starts_with("HTTP/1.1 200 OK")
                    && hh.contains(&format!("Content-Length: {}", gb.len()))
                    && hb.is_empty()
            );
            let post = send_raw(addr, b"POST /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
            assert!(
                post.starts_with("HTTP/1.1 405 Method Not Allowed")
                    && post.contains("Allow: GET, HEAD\r\n")
            );
            assert!(
                send_raw(addr, b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n")
                    .await
                    .starts_with("HTTP/1.1 404 Not Found")
            );
            assert!(
                send_raw(addr, b"GET /metrics?q=1 HTTP/1.1\r\nHost: x\r\n\r\n")
                    .await
                    .starts_with("HTTP/1.1 404 Not Found")
            );
            assert!(
                send_raw(addr, b"BROKEN\r\n\r\n")
                    .await
                    .starts_with("HTTP/1.1 400 Bad Request")
            );
            let big = format!("GET /metrics HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(4_100));
            assert!(
                send_raw(addr, big.as_bytes())
                    .await
                    .starts_with("HTTP/1.1 431 Request Header Fields Too Large")
            );
            let _ = tx.send(true);
            task.await.unwrap();
        });
    }
    #[test]
    fn source_guard_client_cap_and_io_timeout() {
        run_rt(async {
            let (m, log) = (Arc::new(Metrics::new()), test_logger());
            let s1 = TelemetryServer::bind(
                test_cfg(false, false, 16, 2_000),
                Arc::clone(&m),
                Arc::clone(&log),
            )
            .await
            .unwrap();
            let (a1, (tx1, rx1)) = (s1.local_addr().unwrap(), watch::channel(false));
            let t1 = tokio::spawn(s1.serve(rx1));
            assert!(
                send_raw(a1, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
                    .await
                    .is_empty()
            );
            let _ = tx1.send(true);
            t1.await.unwrap();
            let s2 = TelemetryServer::bind(test_cfg(true, true, 2, 120), m, log)
                .await
                .unwrap();
            let (a2, sem, (tx2, rx2)) = (
                s2.local_addr().unwrap(),
                s2.semaphore(),
                watch::channel(false),
            );
            let t2 = tokio::spawn(s2.serve(rx2));
            let mut h1 = TcpStream::connect(a2).await.unwrap();
            let mut h2 = TcpStream::connect(a2).await.unwrap();
            for _ in 0..40 {
                if sem.available_permits() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(sem.available_permits(), 0);
            assert!(
                send_raw(a2, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
                    .await
                    .is_empty()
            );
            let mut b = Vec::new();
            assert_eq!(h1.read_to_end(&mut b).await.unwrap(), 0);
            assert_eq!(h2.read_to_end(&mut b).await.unwrap(), 0);
            for _ in 0..40 {
                if sem.available_permits() == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(sem.available_permits(), 2);
            let ok = send_raw(a2, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
            assert!(
                ok.starts_with("HTTP/1.1 200 OK")
                    && ok.contains("tailscale_splitter_process_resident_memory_bytes ")
            );
            let _ = tx2.send(true);
            t2.await.unwrap();
        });
    }
}
