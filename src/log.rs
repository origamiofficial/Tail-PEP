#![allow(dead_code)]
use crate::config::types::{Config, LogLevel};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
const MAX_KEY_CHARS: usize = 64;
const MAX_VAL_CHARS: usize = 256;
const MAX_RATE_CLASSES: usize = 256;
#[derive(Debug, Clone)]
pub struct LogConfig {
    pub stderr_enabled: bool,
    pub stderr_level: LogLevel,
    pub file_enabled: bool,
    pub file_path: PathBuf,
    pub file_level: LogLevel,
    pub max_bytes: u64,
    pub backup_count: u32,
    pub max_age_days: u32,
    pub file_mode: u32,
    pub rate_limit_per_min: u32,
}
impl LogConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            stderr_enabled: true,
            stderr_level: cfg.log_level,
            file_enabled: cfg.debug_log_enabled,
            file_path: cfg.debug_log_path.clone(),
            file_level: cfg.debug_log_level,
            max_bytes: cfg.debug_log_max_bytes,
            backup_count: cfg.debug_log_backup_count,
            max_age_days: cfg.debug_log_max_age_days,
            file_mode: cfg.debug_log_mode,
            rate_limit_per_min: cfg.error_log_rate_limit_per_min,
        }
    }
}
fn level_rank(l: LogLevel) -> u8 {
    match l {
        LogLevel::Debug => 0,
        LogLevel::Info => 1,
        LogLevel::Warning => 2,
        LogLevel::Error => 3,
    }
}
fn level_name(l: LogLevel) -> &'static str {
    match l {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warning => "warning",
        LogLevel::Error => "error",
    }
}
pub fn format_utc_iso8601(ts: SystemTime) -> String {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (dur.as_secs(), dur.subsec_millis());
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (h, m, s) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}
pub fn sanitize_key(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .take(MAX_KEY_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push('_');
    }
    out
}
pub fn sanitize_value(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .take(MAX_VAL_CHARS)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if !clean.is_empty()
        && !clean
            .bytes()
            .any(|b| matches!(b, b' ' | b'=' | b'"' | b'\\'))
    {
        return clean;
    }
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    for c in clean.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}
pub fn format_kv_line(
    ts: SystemTime,
    level: LogLevel,
    event: &str,
    fields: &[(&str, &str)],
    suppressed: Option<u64>,
) -> String {
    let mut line = format!(
        "ts={} level={} event={}",
        format_utc_iso8601(ts),
        level_name(level),
        sanitize_key(event)
    );
    for &(k, v) in fields {
        line.push(' ');
        line.push_str(&sanitize_key(k));
        line.push('=');
        line.push_str(&sanitize_value(v));
    }
    if let Some(n) = suppressed.filter(|&n| n > 0) {
        line.push_str(" suppressed=");
        line.push_str(&n.to_string());
    }
    line.push('\n');
    line
}
struct RateBucket {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}
struct RateLimiter {
    limit: u32,
    window: Duration,
    buckets: HashMap<String, RateBucket>,
}
impl RateLimiter {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit: limit_per_min.max(1),
            window: Duration::from_secs(60),
            buckets: HashMap::new(),
        }
    }
    fn allow_at(&mut self, class: &str, now: Instant) -> Option<u64> {
        if !self.buckets.contains_key(class) && self.buckets.len() >= MAX_RATE_CLASSES {
            self.buckets
                .retain(|_, b| now.duration_since(b.window_start) < self.window);
        }
        let key = if self.buckets.contains_key(class) || self.buckets.len() < MAX_RATE_CLASSES {
            class
        } else {
            "_overflow"
        };
        let b = self.buckets.entry(key.to_owned()).or_insert(RateBucket {
            window_start: now,
            emitted: 0,
            suppressed: 0,
        });
        if now.duration_since(b.window_start) >= self.window {
            let prev = b.suppressed;
            b.window_start = now;
            b.emitted = 1;
            b.suppressed = 0;
            return Some(prev);
        }
        if b.emitted < self.limit {
            b.emitted += 1;
            Some(0)
        } else {
            b.suppressed = b.suppressed.saturating_add(1);
            None
        }
    }
}
fn backup_path(base: &Path, idx: u32) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(format!(".{idx}"));
    PathBuf::from(s)
}
pub(crate) fn prune_expired_backups(base: &Path, max_age_days: u32, now: SystemTime) -> usize {
    if max_age_days == 0 {
        return 0;
    }
    let (Some(parent), Some(name)) = (base.parent(), base.file_name().and_then(|n| n.to_str()))
    else {
        return 0;
    };
    let prefix = format!("{name}.");
    let max_age = Duration::from_secs(u64::from(max_age_days).saturating_mul(86_400));
    let Ok(entries) = fs::read_dir(parent) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(suffix) = fname.to_str().and_then(|s| s.strip_prefix(&prefix)) else {
            continue;
        };
        if !suffix.parse::<u32>().is_ok_and(|n| n >= 1) {
            continue;
        }
        let expired = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > max_age);
        if expired && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}
struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    backup_count: u32,
    max_age_days: u32,
    mode: u32,
    file: Option<File>,
    size: u64,
}
impl RotatingFile {
    fn new(cfg: &LogConfig) -> Self {
        Self {
            path: cfg.file_path.clone(),
            max_bytes: cfg.max_bytes.max(1),
            backup_count: cfg.backup_count,
            max_age_days: cfg.max_age_days,
            mode: cfg.file_mode & 0o777,
            file: None,
            size: 0,
        }
    }
    fn open_active(&mut self, truncate: bool) -> io::Result<()> {
        if let Some(p) = self.path.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).mode(self.mode);
        if truncate {
            opts.truncate(true);
        } else {
            opts.append(true);
        }
        let f = opts.open(&self.path)?;
        f.set_permissions(fs::Permissions::from_mode(self.mode))?;
        self.size = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }
    fn rotate(&mut self, now: SystemTime) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        if self.backup_count > 0 {
            let oldest = backup_path(&self.path, self.backup_count);
            if oldest.exists() {
                let _ = fs::remove_file(&oldest);
            }
            for i in (1..self.backup_count).rev() {
                let src = backup_path(&self.path, i);
                if src.exists() {
                    fs::rename(&src, backup_path(&self.path, i + 1))?;
                }
            }
            if self.path.exists() {
                fs::rename(&self.path, backup_path(&self.path, 1))?;
            }
        }
        self.open_active(true)?;
        prune_expired_backups(&self.path, self.max_age_days, now);
        Ok(())
    }
    fn write_line(&mut self, bytes: &[u8], now: SystemTime) -> io::Result<()> {
        if self.file.is_none() {
            self.open_active(false)?;
        }
        if self.size > 0 && self.size.saturating_add(bytes.len() as u64) > self.max_bytes {
            self.rotate(now)?;
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file closed"))?;
        if let Err(err) = f.write_all(bytes) {
            self.file = None;
            return Err(err);
        }
        self.size = self.size.saturating_add(bytes.len() as u64);
        Ok(())
    }
}
pub fn is_stdout_path(path: &Path) -> bool {
    let raw = path.as_os_str();
    raw.is_empty()
        || raw
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("stdout"))
}
enum DebugSink {
    Disabled,
    Stdout,
    File(Mutex<RotatingFile>),
}
pub struct Logger {
    cfg: LogConfig,
    sink: DebugSink,
    limiter: Mutex<RateLimiter>,
    dropped: AtomicU64,
    suppressed_total: AtomicU64,
}
impl Logger {
    pub fn new(cfg: LogConfig) -> Self {
        let sink = if !cfg.file_enabled {
            DebugSink::Disabled
        } else if is_stdout_path(&cfg.file_path) {
            DebugSink::Stdout
        } else {
            DebugSink::File(Mutex::new(RotatingFile::new(&cfg)))
        };
        let rate = cfg.rate_limit_per_min;
        Self {
            cfg,
            sink,
            limiter: Mutex::new(RateLimiter::new(rate)),
            dropped: AtomicU64::new(0),
            suppressed_total: AtomicU64::new(0),
        }
    }
    pub fn from_config(cfg: &Config) -> Self {
        Self::new(LogConfig::from_config(cfg))
    }
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn suppressed_count(&self) -> u64 {
        self.suppressed_total.load(Ordering::Relaxed)
    }
    pub fn log(&self, level: LogLevel, event: &str, fields: &[(&str, &str)]) {
        self.emit_at(SystemTime::now(), level, event, fields, None);
    }
    pub fn log_rate_limited(
        &self,
        level: LogLevel,
        class: &str,
        event: &str,
        fields: &[(&str, &str)],
    ) {
        self.log_rate_limited_at(
            (Instant::now(), SystemTime::now()),
            level,
            class,
            event,
            fields,
        );
    }
    pub(crate) fn log_rate_limited_at(
        &self,
        now: (Instant, SystemTime),
        level: LogLevel,
        class: &str,
        event: &str,
        fields: &[(&str, &str)],
    ) {
        if !self.would_emit(level) {
            return;
        }
        match self
            .limiter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allow_at(class, now.0)
        {
            Some(sup) => self.emit_at(now.1, level, event, fields, Some(sup)),
            None => {
                self.suppressed_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    fn would_emit(&self, level: LogLevel) -> bool {
        (self.cfg.stderr_enabled && level_rank(level) >= level_rank(self.cfg.stderr_level))
            || (self.cfg.file_enabled && level_rank(level) >= level_rank(self.cfg.file_level))
    }
    pub(crate) fn emit_at(
        &self,
        now: SystemTime,
        level: LogLevel,
        event: &str,
        fields: &[(&str, &str)],
        suppressed: Option<u64>,
    ) {
        let mut out = io::stdout();
        let mut err = io::stderr();
        self.emit_at_to(now, level, event, fields, suppressed, (&mut out, &mut err));
    }
    fn emit_at_to<WOut: Write, WErr: Write>(
        &self,
        now: SystemTime,
        level: LogLevel,
        event: &str,
        fields: &[(&str, &str)],
        suppressed: Option<u64>,
        (out, err): (&mut WOut, &mut WErr),
    ) {
        let to_stderr =
            self.cfg.stderr_enabled && level_rank(level) >= level_rank(self.cfg.stderr_level);
        let to_debug =
            self.cfg.file_enabled && level_rank(level) >= level_rank(self.cfg.file_level);
        if !to_stderr && !to_debug {
            return;
        }
        let to_stdout = to_debug && matches!(self.sink, DebugSink::Stdout);
        let line = format_kv_line(now, level, event, fields, suppressed);
        if to_stderr && !to_stdout && err.write_all(line.as_bytes()).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        if to_debug {
            match &self.sink {
                DebugSink::Disabled => {}
                DebugSink::Stdout => {
                    if out.write_all(line.as_bytes()).is_err() {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                DebugSink::File(mtx) => {
                    let mut guard = mtx.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.write_line(line.as_bytes(), now).is_err() {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ts-log-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn file_cfg(path: PathBuf, max_bytes: u64, backups: u32, rate: u32) -> LogConfig {
        LogConfig {
            stderr_enabled: false,
            stderr_level: LogLevel::Error,
            file_enabled: true,
            file_path: path,
            file_level: LogLevel::Info,
            max_bytes,
            backup_count: backups,
            max_age_days: 7,
            file_mode: 0o640,
            rate_limit_per_min: rate,
        }
    }
    #[test]
    fn utc_iso8601_and_sanitizer() {
        assert_eq!(format_utc_iso8601(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_iso8601(UNIX_EPOCH + Duration::from_millis(1_709_210_096_789)),
            "2024-02-29T12:34:56.789Z"
        );
        assert_eq!(
            format_utc_iso8601(UNIX_EPOCH + Duration::from_secs(1_797_206_400)),
            "2026-12-14T00:00:00.000Z"
        );
        assert_eq!(
            sanitize_value("ok\nlevel=error\r\0\x1b"),
            "\"ok_level=error___\""
        );
        let line = format_kv_line(
            UNIX_EPOCH,
            LogLevel::Warning,
            "bad\nevt",
            &[("msg", "a b")],
            Some(4),
        );
        assert_eq!(
            line,
            "ts=1970-01-01T00:00:00.000Z level=warning event=bad_evt msg=\"a b\" suppressed=4\n"
        );
        assert_eq!(LogConfig::from_config(&Config::default()).file_mode, 0o640);
    }
    #[test]
    fn rate_limit_suppressed_and_level_filter() {
        let dir = tmp_dir("rate");
        let path = dir.join("debug.log");
        let log = Logger::new(file_cfg(path.clone(), 10_000, 2, 2));
        let t0 = Instant::now();
        log.log(LogLevel::Debug, "skip_me", &[("k", "v")]);
        for i in 0..4 {
            log.log_rate_limited_at(
                (t0 + Duration::from_secs(i), UNIX_EPOCH),
                LogLevel::Error,
                "e_rst",
                "conn_err",
                &[("n", "1")],
            );
        }
        assert_eq!(log.suppressed_count(), 2);
        log.log_rate_limited_at(
            (t0 + Duration::from_secs(61), UNIX_EPOCH),
            LogLevel::Error,
            "e_rst",
            "conn_err",
            &[("n", "2")],
        );
        let txt = fs::read_to_string(&path).unwrap();
        assert!(
            !txt.contains("skip_me") && txt.lines().count() == 3 && txt.contains("suppressed=2")
        );
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn rotation_mode_age_prune_threads_and_write_error() {
        let dir = tmp_dir("rot");
        let path = dir.join("debug.log");
        let log = Arc::new(Logger::new(file_cfg(path.clone(), 120, 2, 30)));
        let handles: Vec<_> = (0..2)
            .map(|t| {
                let l = Arc::clone(&log);
                std::thread::spawn(move || {
                    for i in 0..4 {
                        l.log(
                            LogLevel::Info,
                            "tick",
                            &[("t", &t.to_string()), ("i", &i.to_string())],
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(
            backup_path(&path, 1).exists()
                && backup_path(&path, 2).exists()
                && !backup_path(&path, 3).exists()
        );
        assert_eq!(
            prune_expired_backups(
                &path,
                7,
                SystemTime::now() + Duration::from_secs(8 * 86_400)
            ),
            2
        );
        assert!(path.exists() && !backup_path(&path, 1).exists());
        let blocker = dir.join("not_a_dir");
        fs::write(&blocker, b"x").unwrap();
        let bad = Logger::new(file_cfg(blocker.join("debug.log"), 1024, 1, 10));
        bad.log(LogLevel::Error, "fail_open", &[("code", "1")]);
        assert_eq!(bad.dropped_count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
