#![allow(dead_code)]
use crate::{
    config::types::Config,
    error::AppError,
    guard::{NetflixCidrClassifier, is_public_global_ip},
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write as _},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub const DEFAULT_ASNS: &[&str] = &["AS2906", "AS40027"];
pub const RIPESTAT_HOST: &str = "stat.ripe.net";
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_CIDR_ENTRIES: usize = 4_096;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnRefreshOptions {
    pub asns: Vec<String>,
    pub target_path: PathBuf,
    pub apply: bool,
    pub timeout: Duration,
}
impl AsnRefreshOptions {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            asns: cfg
                .asn_refresh_asns
                .iter()
                .map(|n| format!("AS{n}"))
                .collect(),
            target_path: cfg.netflix_cidr_file.clone(),
            apply: false,
            timeout: Duration::from_secs(15),
        }
    }
}
impl Default for AsnRefreshOptions {
    fn default() -> Self {
        Self::from_config(&Config::default())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsnRefreshReport {
    pub applied: bool,
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: usize,
}
impl AsnRefreshReport {
    pub fn render_diff(&self) -> String {
        let mut out = format!(
            "asn-refresh mode={} target={} v4={} v6={} added={} removed={} unchanged={}\n",
            if self.applied { "apply" } else { "dry-run" },
            self.target_path.display(),
            self.v4.len(),
            self.v6.len(),
            self.added.len(),
            self.removed.len(),
            self.unchanged
        );
        if let Some(ref bak) = self.backup_path {
            let _ = writeln!(out, "backup={}", bak.display());
        }
        for r in &self.removed {
            let _ = writeln!(out, "- {r}");
        }
        for a in &self.added {
            let _ = writeln!(out, "+ {a}");
        }
        out
    }
}
pub trait AsnFetcher {
    fn fetch_announced_prefixes(&self, asn: &str) -> Result<Vec<u8>, AppError>;
}
#[derive(Debug, Clone)]
pub struct RipeStatFetcher {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
}
impl RipeStatFetcher {
    pub fn new(timeout: Duration) -> Self {
        Self {
            host: RIPESTAT_HOST.to_owned(),
            port: 443,
            timeout,
        }
    }
}
fn load_system_roots() -> Result<RootCertStore, AppError> {
    let mut roots = RootCertStore::empty();
    for p in std::env::var_os("SSL_CERT_FILE")
        .map(PathBuf::from)
        .into_iter()
        .chain(
            [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ]
            .into_iter()
            .map(PathBuf::from),
        )
    {
        if let Ok(it) = CertificateDer::pem_file_iter(&p)
            && roots.add_parsable_certificates(it.filter_map(Result::ok)).0 > 0
        {
            return Ok(roots);
        }
    }
    Err(AppError::Runtime(
        "no system CA bundle found for rustls".into(),
    ))
}
impl AsnFetcher for RipeStatFetcher {
    fn fetch_announced_prefixes(&self, asn: &str) -> Result<Vec<u8>, AppError> {
        let clean = validate_asn(asn)?;
        let (mut tcp, mut last_err) = (None, None);
        for a in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, self.timeout) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            AppError::Runtime(format!(
                "connect {}: {}",
                self.host,
                last_err.map_or_else(|| "no addresses".into(), |e| e.to_string())
            ))
        })?;
        tcp.set_read_timeout(Some(self.timeout))?;
        tcp.set_write_timeout(Some(self.timeout))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| AppError::Runtime(format!("rustls config: {e}")))?
                .with_root_certificates(load_system_roots()?)
                .with_no_client_auth(),
        );
        let server = ServerName::try_from(self.host.clone())
            .map_err(|e| AppError::Config(format!("invalid TLS host: {e}")))?;
        let mut tls = StreamOwned::new(
            ClientConnection::new(cfg, server)
                .map_err(|e| AppError::Runtime(format!("rustls init: {e}")))?,
            tcp,
        );
        let req = format!(
            "GET /data/announced-prefixes/data.json?resource={clean} HTTP/1.1\r\nHost: {}\r\nUser-Agent: tailscale-splitter\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            self.host
        );
        tls.write_all(req.as_bytes())?;
        tls.flush()?;
        let mut raw = Vec::new();
        tls.take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err(AppError::Runtime(
                "RIPEstat response exceeds 4 MiB limit".into(),
            ));
        }
        parse_http_response(&raw)
    }
}
pub fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, AppError> {
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(AppError::Runtime(
            "HTTP response exceeds 4 MiB limit".into(),
        ));
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AppError::Runtime("malformed HTTP headers".into()))?;
    let mut lines = std::str::from_utf8(&raw[..pos])
        .map_err(|_| AppError::Runtime("non-UTF-8 HTTP headers".into()))?
        .split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut sp = status.split_whitespace();
    if !sp.next().unwrap_or_default().starts_with("HTTP/1.") || sp.next() != Some("200") {
        return Err(AppError::Runtime(format!("HTTP status failed: {status}")));
    }
    let (mut chunked, mut content_len) = (false, None);
    for (k, v) in lines.filter_map(|l| l.split_once(':')) {
        let kl = k.trim().to_ascii_lowercase();
        if kl == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
        if kl == "content-length" {
            content_len = Some(
                v.trim()
                    .parse::<usize>()
                    .map_err(|_| AppError::Runtime("invalid Content-Length".into()))?,
            );
        }
    }
    let body = &raw[pos + 4..];
    if chunked {
        return decode_chunked(body);
    }
    if let Some(n) = content_len
        && body.len() != n
    {
        return Err(AppError::Runtime(format!(
            "truncated HTTP body: {} != {n}",
            body.len()
        )));
    }
    Ok(body.to_vec())
}
fn decode_chunked(mut b: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    loop {
        let nl = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| AppError::Runtime("invalid chunked framing".into()))?;
        let hex = std::str::from_utf8(&b[..nl])
            .map_err(|_| AppError::Runtime("invalid chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let sz = usize::from_str_radix(hex, 16)
            .map_err(|_| AppError::Runtime("invalid chunk hex".into()))?;
        b = &b[nl + 2..];
        if sz == 0 {
            return Ok(out);
        }
        if b.len() < sz + 2 || &b[sz..sz + 2] != b"\r\n" {
            return Err(AppError::Runtime("truncated chunk body".into()));
        }
        if out.len().saturating_add(sz) > MAX_RESPONSE_BYTES {
            return Err(AppError::Runtime("chunked body exceeds 4 MiB limit".into()));
        }
        out.extend_from_slice(&b[..sz]);
        b = &b[sz + 2..];
    }
}
struct Json<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Json<'a> {
    fn err(m: &str) -> AppError {
        AppError::Runtime(format!("RIPEstat JSON error: {m}"))
    }
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) -> Result<(), AppError> {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(Self::err("unexpected token"))
        }
    }
    fn string(&mut self) -> Result<String, AppError> {
        self.eat(b'"')?;
        let mut out = String::new();
        while let Some(&ch) = self.b.get(self.i) {
            self.i += 1;
            match ch {
                b'"' => return Ok(out),
                b'\\' => match self.b.get(self.i).copied() {
                    Some(c @ (b'"' | b'\\' | b'/')) => {
                        self.i += 1;
                        out.push(c as char);
                    }
                    Some(b'n') => {
                        self.i += 1;
                        out.push('\n');
                    }
                    Some(b'r') => {
                        self.i += 1;
                        out.push('\r');
                    }
                    Some(b't') => {
                        self.i += 1;
                        out.push('\t');
                    }
                    Some(b'b' | b'f') => {
                        self.i += 1;
                    }
                    Some(b'u') => {
                        self.i += 1;
                        let hx = self
                            .b
                            .get(self.i..self.i + 4)
                            .and_then(|s| std::str::from_utf8(s).ok())
                            .ok_or_else(|| Self::err("bad \\u"))?;
                        self.i += 4;
                        out.push(
                            char::from_u32(
                                u32::from_str_radix(hx, 16).map_err(|_| Self::err("bad \\u"))?,
                            )
                            .unwrap_or('\u{FFFD}'),
                        );
                    }
                    _ => return Err(Self::err("bad escape")),
                },
                0..=0x1f => return Err(Self::err("control char")),
                b if b.is_ascii() => out.push(b as char),
                _ => {
                    let s = self.i - 1;
                    while let Some(&n) = self.b.get(self.i)
                        && !n.is_ascii()
                    {
                        self.i += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.b[s..self.i])
                            .map_err(|_| Self::err("invalid UTF-8"))?,
                    );
                }
            }
        }
        Err(Self::err("unterminated string"))
    }
    fn skip(&mut self, d: usize) -> Result<(), AppError> {
        if d > MAX_JSON_DEPTH {
            return Err(Self::err("depth exceeded"));
        }
        self.ws();
        match self.b.get(self.i).copied() {
            Some(b'"') => {
                self.string()?;
                Ok(())
            }
            Some(b'{') => self.object(d + 1, |j, _| j.skip(d + 1)),
            Some(b'[') => self.array(d + 1, |j| j.skip(d + 1)),
            Some(b't') if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(())
            }
            Some(b'f') if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(())
            }
            Some(b'n') if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                let d0 = self.i;
                while matches!(
                    self.b.get(self.i),
                    Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                ) {
                    self.i += 1;
                }
                if self.i == d0 || self.b.get(d0).is_none_or(|b| !b.is_ascii_digit()) {
                    return Err(Self::err("bad number"));
                }
                Ok(())
            }
            _ => Err(Self::err("invalid value")),
        }
    }
    fn object<F: FnMut(&mut Self, &str) -> Result<(), AppError>>(
        &mut self,
        d: usize,
        mut f: F,
    ) -> Result<(), AppError> {
        if d > MAX_JSON_DEPTH {
            return Err(Self::err("depth exceeded"));
        }
        self.eat(b'{')?;
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(());
        }
        loop {
            let k = self.string()?;
            self.eat(b':')?;
            f(self, &k)?;
            self.ws();
            match self.b.get(self.i).copied() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return Err(Self::err("expected ',' or '}'")),
            }
        }
    }
    fn array<F: FnMut(&mut Self) -> Result<(), AppError>>(
        &mut self,
        d: usize,
        mut f: F,
    ) -> Result<(), AppError> {
        if d > MAX_JSON_DEPTH {
            return Err(Self::err("depth exceeded"));
        }
        self.eat(b'[')?;
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(());
        }
        loop {
            f(self)?;
            self.ws();
            match self.b.get(self.i).copied() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return Err(Self::err("expected ',' or ']'")),
            }
        }
    }
}
pub fn parse_ripestat_prefixes(raw: &[u8]) -> Result<Vec<String>, AppError> {
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(Json::err("payload exceeds 4 MiB limit"));
    }
    let (mut j, mut prefixes) = (Json { b: raw, i: 0 }, None);
    j.object(1, |j, k| match k {
        "status" => {
            if j.string()? == "ok" {
                Ok(())
            } else {
                Err(Json::err("status != ok"))
            }
        }
        "data" => j.object(2, |j, dk| {
            if dk != "prefixes" {
                return j.skip(3);
            }
            let mut list = Vec::new();
            j.array(3, |j| {
                let mut found = None;
                j.object(4, |j, pk| {
                    if pk == "prefix" {
                        found = Some(j.string()?);
                        Ok(())
                    } else {
                        j.skip(5)
                    }
                })?;
                list.push(found.ok_or_else(|| Json::err("missing prefix"))?);
                Ok(())
            })?;
            prefixes = Some(list);
            Ok(())
        }),
        _ => j.skip(2),
    })?;
    j.ws();
    if j.i != j.b.len() {
        return Err(Json::err("trailing data"));
    }
    prefixes.ok_or_else(|| Json::err("missing data.prefixes"))
}
pub fn validate_asn(asn: &str) -> Result<String, AppError> {
    let d = asn
        .strip_prefix("AS")
        .ok_or_else(|| AppError::Config(format!("invalid ASN '{asn}'")))?;
    if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::Config(format!("invalid ASN '{asn}'")));
    }
    let n: u32 = d
        .parse()
        .map_err(|_| AppError::Config(format!("invalid ASN '{asn}'")))?;
    if n == 0 {
        return Err(AppError::Config(format!("invalid ASN '{asn}'")));
    }
    Ok(format!("AS{n}"))
}
pub fn collapse_and_validate_cidrs(
    raw: &[String],
) -> Result<(Vec<Ipv4Net>, Vec<Ipv6Net>), AppError> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for s in raw {
        match s
            .parse::<IpNet>()
            .map_err(|_| AppError::Runtime(format!("invalid CIDR '{s}'")))?
        {
            IpNet::V4(n)
                if n == n.trunc()
                    && n.prefix_len() > 0
                    && is_public_global_ip(IpAddr::V4(n.network())) =>
            {
                v4.push(n)
            }
            IpNet::V6(n)
                if n == n.trunc()
                    && n.prefix_len() > 0
                    && is_public_global_ip(IpAddr::V6(n.network())) =>
            {
                v6.push(n)
            }
            _ => return Err(AppError::Runtime(format!("rejected CIDR '{s}'"))),
        }
    }
    let (v4, v6) = (Ipv4Net::aggregate(&v4), Ipv6Net::aggregate(&v6));
    if v4.is_empty() && v6.is_empty() {
        return Err(AppError::Runtime("refusing empty CIDR refresh".into()));
    }
    if v4.len() + v6.len() > MAX_CIDR_ENTRIES {
        return Err(AppError::Runtime("CIDR refresh exceeds max entries".into()));
    }
    Ok((v4, v6))
}
fn write_atomic_file(path: &Path, data: &[u8]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("netflix-cidrs.txt");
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
        f.write_all(data)?;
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
pub fn refresh_netflix_cidrs<F: AsnFetcher>(
    fetcher: &F,
    opts: &AsnRefreshOptions,
) -> Result<AsnRefreshReport, AppError> {
    if opts.asns.is_empty() {
        return Err(AppError::Config("at least one ASN is required".into()));
    }
    let (mut raw, mut clean_asns) = (Vec::new(), Vec::with_capacity(opts.asns.len()));
    for asn in &opts.asns {
        let c = validate_asn(asn)?;
        raw.extend(parse_ripestat_prefixes(
            &fetcher.fetch_announced_prefixes(&c)?,
        )?);
        clean_asns.push(c);
    }
    let (v4, v6) = collapse_and_validate_cidrs(&raw)?;
    let existing = NetflixCidrClassifier::load_file(&opts.target_path)?;
    let old_list: Vec<String> = existing
        .v4_nets()
        .iter()
        .map(ToString::to_string)
        .chain(existing.v6_nets().iter().map(ToString::to_string))
        .collect();
    let new_list: Vec<String> = v4
        .iter()
        .map(ToString::to_string)
        .chain(v6.iter().map(ToString::to_string))
        .collect();
    let added: Vec<String> = new_list
        .iter()
        .filter(|c| !old_list.contains(c))
        .cloned()
        .collect();
    let removed: Vec<String> = old_list
        .iter()
        .filter(|c| !new_list.contains(c))
        .cloned()
        .collect();
    let unchanged = new_list.len().saturating_sub(added.len());
    let mut rendered = format!("# Netflix announced prefixes ({})\n", clean_asns.join(", "));
    for c in &new_list {
        rendered.push_str(c);
        rendered.push('\n');
    }
    NetflixCidrClassifier::parse_str("asn-refresh", &rendered)?;
    let mut backup_path = None;
    if opts.apply {
        if opts.target_path.exists() {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let fname = opts
                .target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("netflix-cidrs.txt");
            let parent = opts
                .target_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let mut bak = parent.join(format!("{fname}.bak.{ts}"));
            if bak.exists() {
                bak = parent.join(format!(
                    "{fname}.bak.{ts}.{}",
                    TMP_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
            }
            write_atomic_file(&bak, &fs::read(&opts.target_path)?)?;
            backup_path = Some(bak);
        }
        write_atomic_file(&opts.target_path, rendered.as_bytes())?;
    }
    Ok(AsnRefreshReport {
        applied: opts.apply,
        target_path: opts.target_path.clone(),
        backup_path,
        v4,
        v6,
        added,
        removed,
        unchanged,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    struct FixtureFetcher {
        as2906: &'static [u8],
        as40027: &'static [u8],
    }
    impl AsnFetcher for FixtureFetcher {
        fn fetch_announced_prefixes(&self, asn: &str) -> Result<Vec<u8>, AppError> {
            match asn {
                "AS2906" => Ok(self.as2906.to_vec()),
                "AS40027" => Ok(self.as40027.to_vec()),
                _ => Err(AppError::Runtime("unknown asn".into())),
            }
        }
    }
    #[test]
    fn ripestat_json_http_collapse_dedupe_and_rejections() {
        let j1 = br#"{"status":"ok","data":{"resource":"2906","prefixes":[{"prefix":"45.57.0.0/18","timelines":[{"starttime":"2026-01-01"}]},{"prefix":"45.57.64.0/18"},{"prefix":"45.57.0.0/19"},{"prefix":"2a00:86c0::/33"}]}}"#;
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            j1.len(),
            std::str::from_utf8(j1).unwrap()
        );
        let mut p =
            parse_ripestat_prefixes(&parse_http_response(chunked.as_bytes()).unwrap()).unwrap();
        p.extend(["2a00:86c0:8000::/33".into(), "45.57.0.0/17".into()]);
        let (v4, v6) = collapse_and_validate_cidrs(&p).unwrap();
        assert_eq!(
            (v4, v6),
            (
                vec!["45.57.0.0/17".parse().unwrap()],
                vec!["2a00:86c0::/32".parse().unwrap()]
            )
        );
        assert!(
            parse_http_response(b"HTTP/1.1 500 Err\r\n\r\n").is_err()
                && parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc").is_err()
        );
        for bad in [
            &br#"{"status":"error","data":{"prefixes":[]}}"#[..],
            b"{\"status\":\"ok\"}",
            b"{\"status\":\"ok\",\"data\":{\"prefixes\":[]}} x",
            b"{\"a\":-",
        ] {
            assert!(parse_ripestat_prefixes(bad).is_err());
        }
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert!(
            parse_ripestat_prefixes(
                format!("{{\"status\":\"ok\",\"x\":{deep},\"data\":{{\"prefixes\":[]}}}}")
                    .as_bytes()
            )
            .is_err()
        );
        for bad_c in [
            "45.57.0.1/17",
            "0.0.0.0/0",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "fe80::/10",
            "bad",
        ] {
            assert!(collapse_and_validate_cidrs(&[bad_c.into()]).is_err());
        }
        assert!(
            collapse_and_validate_cidrs(&[]).is_err()
                && validate_asn("AS0").is_err()
                && validate_asn("2906").is_err()
                && validate_asn("AS2906").unwrap() == "AS2906"
        );
    }
    #[test]
    fn dry_run_default_diff_and_atomic_apply_with_backup() {
        let dir = std::env::temp_dir().join(format!("ts-asn-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("netflix-cidrs.txt");
        let old = "# old\n23.246.0.0/18\n45.57.0.0/17\n";
        fs::write(&target, old).unwrap();
        let f = FixtureFetcher {
            as2906: br#"{"status":"ok","data":{"prefixes":[{"prefix":"45.57.0.0/18"},{"prefix":"45.57.64.0/18"}]}}"#,
            as40027: br#"{"status":"ok","data":{"prefixes":[{"prefix":"2a00:86c0::/32"},{"prefix":"45.57.0.0/17"}]}}"#,
        };
        let mut opts = AsnRefreshOptions {
            target_path: target.clone(),
            ..AsnRefreshOptions::default()
        };
        assert!(!opts.apply && opts.asns == ["AS2906", "AS40027"]);
        let dry = refresh_netflix_cidrs(&f, &opts).unwrap();
        assert!(
            !dry.applied
                && dry.backup_path.is_none()
                && dry.added == ["2a00:86c0::/32"]
                && dry.removed == ["23.246.0.0/18"]
                && dry.unchanged == 1
        );
        assert!(
            fs::read_to_string(&target).unwrap() == old
                && dry.render_diff().contains("+ 2a00:86c0::/32")
                && dry.render_diff().contains("- 23.246.0.0/18")
        );
        opts.apply = true;
        let app = refresh_netflix_cidrs(&f, &opts).unwrap();
        let bak = app.backup_path.as_ref().unwrap();
        assert!(
            app.applied
                && fs::read_to_string(bak).unwrap() == old
                && NetflixCidrClassifier::load_file(&target).unwrap().len() == 2
        );
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().contains(".tmp."))
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
