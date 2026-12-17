#![allow(dead_code)]
use crate::metrics::SniBucket;

pub const SNI_PEEK_BUF_LEN: usize = 4_096;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_MAX_RECORD_LEN: usize = 16_384;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const SNI_NAME_TYPE_HOST: u8 = 0x00;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self(buf)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize))
    }
    fn vec_u8(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }
    fn vec_u16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }
}

pub fn classify_client_hello(buf: &[u8]) -> SniBucket {
    parse_client_hello(buf).unwrap_or(SniBucket::Unknown)
}

fn parse_client_hello(buf: &[u8]) -> Option<SniBucket> {
    let mut rec = Cursor::new(buf);
    if rec.u8()? != TLS_CONTENT_HANDSHAKE {
        return None;
    }
    let rec_ver = rec.take(2)?;
    if rec_ver[0] != 0x03 || rec_ver[1] > 0x04 {
        return None;
    }
    let rec_len = usize::from(rec.u16()?);
    if !(4..=TLS_MAX_RECORD_LEN).contains(&rec_len) {
        return None;
    }
    let mut hs = Cursor::new(rec.take(rec_len)?);
    if hs.u8()? != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = hs.u24()?;
    let mut ch = Cursor::new(hs.take(hs_len)?);
    let ch_ver = ch.take(2)?;
    if ch_ver[0] != 0x03 || ch_ver[1] > 0x04 {
        return None;
    }
    let _random = ch.take(32)?;
    if ch.vec_u8()?.len() > 32 {
        return None;
    }
    let suites = ch.vec_u16()?;
    if suites.len() < 2 || (suites.len() & 1) != 0 {
        return None;
    }
    if ch.vec_u8()?.is_empty() || ch.is_empty() {
        return None;
    }
    let mut exts = Cursor::new(ch.vec_u16()?);
    if !ch.is_empty() {
        return None;
    }
    let mut found: Option<SniBucket> = None;
    while !exts.is_empty() {
        let ext_type = exts.u16()?;
        let ext_data = exts.vec_u16()?;
        if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
            return Some(SniBucket::Unknown);
        }
        if ext_type == EXT_SERVER_NAME {
            if found.is_some() {
                return None;
            }
            found = Some(parse_sni_ext(ext_data)?);
        }
    }
    found
}

fn parse_sni_ext(data: &[u8]) -> Option<SniBucket> {
    let mut outer = Cursor::new(data);
    let mut list = Cursor::new(outer.vec_u16()?);
    if !outer.is_empty() {
        return None;
    }
    let mut bucket: Option<SniBucket> = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.vec_u16()?;
        if name_type == SNI_NAME_TYPE_HOST {
            if bucket.is_some() {
                return None;
            }
            bucket = Some(classify_host_bytes(name)?);
        }
    }
    bucket
}

fn classify_host_bytes(raw: &[u8]) -> Option<SniBucket> {
    let host = raw.strip_suffix(b".").unwrap_or(raw);
    if !is_valid_dns_host(host) {
        return None;
    }
    if matches_domain(host, b"nflxvideo.net") {
        Some(SniBucket::NflxVideo)
    } else if matches_domain(host, b"netflix.com") {
        Some(SniBucket::Netflix)
    } else if matches_domain(host, b"nflxext.com") {
        Some(SniBucket::NflxExt)
    } else if matches_domain(host, b"nflxso.net") {
        Some(SniBucket::NflxSo)
    } else {
        Some(SniBucket::Other)
    }
}

fn is_valid_dns_host(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label[0].is_ascii_alphanumeric() || !label[label.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn matches_domain(host: &[u8], suffix: &[u8]) -> bool {
    if host.len() == suffix.len() {
        return host.eq_ignore_ascii_case(suffix);
    }
    if host.len() > suffix.len() {
        let split = host.len() - suffix.len();
        return host[split - 1] == b'.' && host[split..].eq_ignore_ascii_case(suffix);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_be_bytes());
    }

    fn sni_ext(host: &[u8]) -> Vec<u8> {
        let mut list = vec![SNI_NAME_TYPE_HOST];
        push_u16(&mut list, host.len() as u16);
        list.extend_from_slice(host);
        let mut ext = Vec::new();
        push_u16(&mut ext, list.len() as u16);
        ext.extend_from_slice(&list);
        ext
    }

    fn build_ch(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext_buf = Vec::new();
        for &(ty, data) in exts {
            push_u16(&mut ext_buf, ty);
            push_u16(&mut ext_buf, data.len() as u16);
            ext_buf.extend_from_slice(data);
        }
        let mut ch = vec![0x03, 0x03];
        ch.extend_from_slice(&[0xaa; 32]);
        ch.push(0);
        push_u16(&mut ch, 2);
        push_u16(&mut ch, 0x1301);
        ch.extend_from_slice(&[1, 0]);
        if !exts.is_empty() {
            push_u16(&mut ch, ext_buf.len() as u16);
            ch.extend_from_slice(&ext_buf);
        }
        let n = ch.len();
        let mut hs = vec![
            0x01,
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);
        let mut rec = vec![0x16, 0x03, 0x01];
        push_u16(&mut rec, hs.len() as u16);
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn classifies_netflix_buckets_and_other() {
        let cases: &[(&[u8], SniBucket)] = &[
            (b"nflxvideo.net", SniBucket::NflxVideo),
            (
                b"ipv4-c001-dac001-ix.1.oca.nflxvideo.net",
                SniBucket::NflxVideo,
            ),
            (b"OCA.NFLXVIDEO.NET.", SniBucket::NflxVideo),
            (b"netflix.com", SniBucket::Netflix),
            (b"www.netflix.com", SniBucket::Netflix),
            (b"API-GLOBAL.NETFLIX.COM", SniBucket::Netflix),
            (b"nflxext.com", SniBucket::NflxExt),
            (b"assets.nflxext.com", SniBucket::NflxExt),
            (b"nflxso.net", SniBucket::NflxSo),
            (b"occ-0-1-2.1.nflxso.net", SniBucket::NflxSo),
            (b"notnetflix.com", SniBucket::Other),
            (b"netflix.com.example.org", SniBucket::Other),
            (b"my-nflxvideo.net", SniBucket::Other),
            (b"example.com", SniBucket::Other),
        ];
        for &(host, expected) in cases {
            let ext = sni_ext(host);
            let ch = build_ch(&[(0x002b, &[2, 0x03, 0x04]), (EXT_SERVER_NAME, &ext)]);
            assert_eq!(
                classify_client_hello(&ch),
                expected,
                "host={}",
                String::from_utf8_lossy(host)
            );
        }
        assert_eq!(classify_client_hello(&build_ch(&[])), SniBucket::Unknown);
        assert_eq!(
            classify_client_hello(&build_ch(&[(0x002b, &[2, 0x03, 0x04])])),
            SniBucket::Unknown
        );
    }

    #[test]
    fn ech_fragmented_and_non_tls_return_unknown() {
        let nflx = sni_ext(b"www.netflix.com");
        let ech_after = build_ch(&[
            (EXT_SERVER_NAME, &nflx),
            (EXT_ENCRYPTED_CLIENT_HELLO, &[0, 0, 1, 2]),
        ]);
        let ech_before = build_ch(&[
            (EXT_ENCRYPTED_CLIENT_HELLO, &[0, 1]),
            (EXT_SERVER_NAME, &nflx),
        ]);
        assert_eq!(classify_client_hello(&ech_after), SniBucket::Unknown);
        assert_eq!(classify_client_hello(&ech_before), SniBucket::Unknown);
        let full = build_ch(&[(EXT_SERVER_NAME, &nflx)]);
        assert_eq!(classify_client_hello(&full), SniBucket::Netflix);
        for cut in 0..full.len() {
            assert_eq!(
                classify_client_hello(&full[..cut]),
                SniBucket::Unknown,
                "cut={cut}"
            );
        }
        let non_tls: &[&[u8]] = &[
            b"",
            b"GET / HTTP/1.1\r\nHost: www.netflix.com\r\n\r\n",
            b"SSH-2.0-OpenSSH_9.0\r\n",
            &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5],
            &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00],
        ];
        for sample in non_tls {
            assert_eq!(classify_client_hello(sample), SniBucket::Unknown);
        }
    }

    #[test]
    fn malformed_and_fuzz_inputs_never_panic() {
        let nflx = sni_ext(b"netflix.com");
        let dup = build_ch(&[(EXT_SERVER_NAME, &nflx), (EXT_SERVER_NAME, &nflx)]);
        assert_eq!(classify_client_hello(&dup), SniBucket::Unknown);
        for bad in [
            &b""[..],
            b"bad host",
            b"a..b.com",
            b"-a.com",
            b"a-.com",
            b"a\0.com",
            &[b'a'; 254],
        ] {
            let ext = sni_ext(bad);
            assert_eq!(
                classify_client_hello(&build_ch(&[(EXT_SERVER_NAME, &ext)])),
                SniBucket::Unknown
            );
        }
        let mut odd_suites = build_ch(&[(EXT_SERVER_NAME, &nflx)]);
        odd_suites[45] = 3;
        assert_eq!(classify_client_hello(&odd_suites), SniBucket::Unknown);
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for len in 0..256 {
            let mut buf = vec![0u8; len];
            for byte in &mut buf {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state & 0xff) as u8;
            }
            if len >= 5 {
                buf[0] = 0x16;
                buf[1] = 0x03;
                buf[2] = 0x01;
            }
            let _ = classify_client_hello(&buf);
        }
    }

    proptest! {
        #[test]
        fn prop_arbitrary_bytes_deterministic(buf in prop::collection::vec(any::<u8>(), 0..=2048)) {
            prop_assert_eq!(classify_client_hello(&buf), classify_client_hello(&buf));
        }

        #[test]
        fn prop_truncated_unknown(
            label in "[a-z0-9]([a-z0-9-]{0,15}[a-z0-9])?",
            cut_seed in any::<usize>(),
        ) {
            let host = format!("{label}.netflix.com");
            let ext = sni_ext(host.as_bytes());
            let full = build_ch(&[(0x002b, &[2, 0x03, 0x04]), (EXT_SERVER_NAME, &ext)]);
            prop_assert_eq!(classify_client_hello(&full), SniBucket::Netflix);
            let cut = cut_seed % full.len();
            prop_assert_eq!(classify_client_hello(&full[..cut]), SniBucket::Unknown);
        }

        #[test]
        fn prop_valid_netflix_subdomain_case_trailing_dot(
            label in "[a-zA-Z0-9]([a-zA-Z0-9-]{0,15}[a-zA-Z0-9])?",
            trailing_dot in any::<bool>(),
        ) {
            let mut host = format!("{label}.NETFLIX.COM");
            if trailing_dot { host.push('.'); }
            let ext = sni_ext(host.as_bytes());
            let ch = build_ch(&[(0x002b, &[2, 0x03, 0x04]), (EXT_SERVER_NAME, &ext)]);
            prop_assert_eq!(classify_client_hello(&ch), SniBucket::Netflix);
        }
    }
}
