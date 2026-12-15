use std::{collections::BTreeMap, fmt, fs::File, io::Read, path::Path};

use crate::config::lookup_key;
use crate::error::AppError;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ParsedValue {
    pub value: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ParsedConfig {
    pub entries: BTreeMap<String, ParsedValue>,
}

#[allow(dead_code)]
pub fn parse_file(path: &Path) -> Result<ParsedConfig, AppError> {
    let source = path.display().to_string();
    let file = File::open(path).map_err(|e| AppError::Config(format!("{source}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::Config(format!("{source}: {e}")))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(cfg_err(&source, 0, "config file exceeds 1 MiB size limit"));
    }
    parse_bytes(&source, &bytes)
}

#[allow(dead_code)]
pub fn parse_bytes(source: &str, bytes: &[u8]) -> Result<ParsedConfig, AppError> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        cfg_err(
            source,
            line_of_offset(bytes, e.valid_up_to()),
            "invalid UTF-8",
        )
    })?;
    parse_str(source, text)
}

#[allow(dead_code)]
pub fn parse_str(source: &str, text: &str) -> Result<ParsedConfig, AppError> {
    if let Some(pos) = text.find('\0') {
        return Err(cfg_err(
            source,
            line_of_offset(text.as_bytes(), pos),
            "NUL byte not allowed",
        ));
    }
    if let Some(pos) = text.find('\r') {
        return Err(cfg_err(
            source,
            line_of_offset(text.as_bytes(), pos),
            "CR (\\r) not allowed",
        ));
    }
    if !text.ends_with('\n') {
        return Err(cfg_err(
            source,
            line_of_offset(text.as_bytes(), text.len()),
            "missing final newline",
        ));
    }
    let mut entries: BTreeMap<String, ParsedValue> = BTreeMap::new();
    let body = text.strip_suffix('\n').unwrap_or(text);
    for (idx, line) in body.split('\n').enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(cfg_err(
                source,
                line_no,
                "leading whitespace not allowed on KEY=VALUE",
            ));
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(cfg_err(source, line_no, "expected KEY=VALUE assignment"));
        };
        if !is_valid_key(key) {
            return Err(cfg_err(
                source,
                line_no,
                format_args!("invalid key '{key}'"),
            ));
        }
        if lookup_key(key).is_none() {
            return Err(cfg_err(
                source,
                line_no,
                format_args!("unknown key '{key}'"),
            ));
        }
        if !is_valid_value(val) {
            return Err(cfg_err(
                source,
                line_no,
                format_args!("invalid value syntax for '{key}'"),
            ));
        }
        if let Some(prev) = entries.get(key) {
            return Err(cfg_err(
                source,
                line_no,
                format_args!("duplicate key '{key}' (line {})", prev.line),
            ));
        }
        entries.insert(
            key.to_owned(),
            ParsedValue {
                value: val.to_owned(),
                line: line_no,
            },
        );
    }
    Ok(ParsedConfig { entries })
}

fn is_valid_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

fn is_valid_value(val: &str) -> bool {
    val.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b',' | b'-'))
}

fn line_of_offset(bytes: &[u8], offset: usize) -> usize {
    bytes[..offset].iter().filter(|&&b| b == b'\n').count() + 1
}

fn cfg_err(source: &str, line: usize, msg: impl fmt::Display) -> AppError {
    AppError::Config(format!("{source}:{line}: {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KEY_REGISTRY;
    use std::collections::HashSet;

    #[test]
    fn registry_keys_are_unique_and_valid() {
        let mut seen = HashSet::new();
        assert_eq!(KEY_REGISTRY.len(), 93);
        for spec in KEY_REGISTRY {
            assert!(is_valid_key(spec.name), "bad registry key {}", spec.name);
            assert!(seen.insert(spec.name), "dup registry key {}", spec.name);
            assert_eq!(lookup_key(spec.name), Some(spec));
        }
    }

    #[test]
    fn parses_valid_config_lines() {
        assert!(parse_str("t", "\n").unwrap().entries.is_empty());
        let raw = "# top\n  \t# indented\n\n  \t\nBIND_IPV4=100.64.0.1\n\
                   BIND_IPV6=\nALLOWED_DEST_PORTS=80,443\nFAIL_MODE=fail-open\n\
                   WATCHDOG_HEARTBEAT_RATIO=0.5\nNETFLIX_BYPASS_LOG_PREFIX=TS_PEP_BYPASS:\n";
        let cfg = parse_str("t.conf", raw).unwrap();
        assert_eq!(
            cfg.entries["BIND_IPV4"],
            ParsedValue {
                value: "100.64.0.1".into(),
                line: 5
            }
        );
        assert_eq!(
            cfg.entries["BIND_IPV6"],
            ParsedValue {
                value: String::new(),
                line: 6
            }
        );
        assert_eq!(cfg.entries.len(), 6);
    }

    #[test]
    fn rejects_malformed_and_disallowed_inputs() {
        assert!(
            parse_bytes("t", b"BIND_PORT=1\n\xff\n")
                .unwrap_err()
                .to_string()
                .contains("t:2:")
        );
        let dup = parse_str("t", "BIND_PORT=1\nBIND_PORT=2\n")
            .unwrap_err()
            .to_string();
        assert!(dup.contains("t:2:") && dup.contains("line 1"));
        let cases: &[(&str, &str)] = &[
            ("", "t:1:"),
            ("BIND_PORT=1", "t:1:"),
            ("BIND_PORT=1\r\n", "t:1:"),
            ("# c\nBIND_PORT=1\r\n", "t:2:"),
            ("BIND_PORT=1\0\n", "t:1:"),
            (" BIND_PORT=1\n", "t:1:"),
            ("BIND_PORT\n", "t:1:"),
            ("=1\n", "t:1:"),
            ("BIND_PORT =1\n", "t:1:"),
            ("BIND_PORT= 1\n", "t:1:"),
            ("BIND_PORT=1 # c\n", "t:1:"),
            ("BIND_PORT=1#c\n", "t:1:"),
            ("BIND_PORT=\"1\"\n", "t:1:"),
            ("BIND_PORT='1'\n", "t:1:"),
            ("BIND_PORT=$(id)\n", "t:1:"),
            ("BIND_PORT=1;rm\n", "t:1:"),
            ("BIND_PORT=a|b\n", "t:1:"),
            ("BIND_PORT=a&b\n", "t:1:"),
            ("BIND_PORT=a`b`\n", "t:1:"),
            ("BIND_PORT=a\\b\n", "t:1:"),
            ("BIND_PORT=a<b>\n", "t:1:"),
            ("BIND_PORT=a=b\n", "t:1:"),
            ("bind_port=1\n", "t:1:"),
            ("1KEY=1\n", "t:1:"),
            ("\u{feff}BIND_PORT=1\n", "t:1:"),
            ("UNKNOWN_KEY=1\n", "t:1:"),
        ];
        for (input, expect_loc) in cases {
            let err = parse_str("t", input).unwrap_err().to_string();
            assert!(err.contains(expect_loc), "input={input:?} err={err}");
        }
    }
}
