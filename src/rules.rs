#![allow(dead_code)]
use crate::config::types::Config;
use crate::error::AppError;
use crate::guard::NetflixCidrClassifier;
use crate::sys;
use std::fmt::Write;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

pub const NON_GLOBAL_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}
impl IpFamily {
    pub const fn binary(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepPolicy {
    Required,
    OptionalLog,
    IgnoreIfExists,
    IgnoreIfMissing,
    DeleteAll,
}
impl StepPolicy {
    pub const fn tag(self) -> Option<&'static str> {
        match self {
            Self::Required => None,
            Self::OptionalLog => Some("optional-log"),
            Self::IgnoreIfExists => Some("ignore-if-exists"),
            Self::IgnoreIfMissing => Some("ignore-if-missing"),
            Self::DeleteAll => Some("delete-all"),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCmd {
    pub family: IpFamily,
    pub args: Vec<String>,
    pub policy: StepPolicy,
}
impl RuleCmd {
    pub fn new(family: IpFamily, wait_sec: u32, args: &[&str], policy: StepPolicy) -> Self {
        let mut argv = Vec::with_capacity(args.len() + 2);
        argv.push("-w".to_owned());
        argv.push(wait_sec.to_string());
        argv.extend(args.iter().map(|&s| s.to_owned()));
        Self {
            family,
            args: argv,
            policy,
        }
    }
    pub fn render(&self) -> String {
        let mut out = String::from(self.family.binary());
        for arg in &self.args {
            out.push(' ');
            if arg.is_empty() || arg.bytes().any(|b| b.is_ascii_whitespace()) {
                out.push('\'');
                out.push_str(arg);
                out.push('\'');
            } else {
                out.push_str(arg);
            }
        }
        if let Some(tag) = self.policy.tag() {
            out.push_str(" # ");
            out.push_str(tag);
        }
        out
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulePlan {
    pub steps: Vec<RuleCmd>,
    pub warnings: Vec<String>,
}
impl RulePlan {
    pub fn push(&mut self, cmd: RuleCmd) {
        self.steps.push(cmd);
    }
    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
    pub fn extend(&mut self, other: Self) {
        self.warnings.extend(other.warnings);
        self.steps.extend(other.steps);
    }
    pub fn render_dry_run(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            let _ = writeln!(out, "# warning: {w}");
        }
        for step in &self.steps {
            let _ = writeln!(out, "{}", step.render());
        }
        out
    }
}
pub(crate) fn v4_source_selectors(cfg: &Config, warnings: &mut Vec<String>) -> Vec<String> {
    if cfg.source_allowlist.is_empty() {
        return vec![cfg.source_ipv4_cgnat_cidr.to_string()];
    }
    let mut out = Vec::new();
    for ip in &cfg.source_allowlist {
        if let IpAddr::V4(v4) = ip.to_canonical() {
            if cfg.source_ipv4_cgnat_cidr.contains(&v4) {
                let s = format!("{v4}/32");
                if !out.contains(&s) {
                    out.push(s);
                }
            } else {
                warnings.push(format!(
                    "allowlist IPv4 {v4} outside SOURCE_IPV4_CGNAT_CIDR; skipped"
                ));
            }
        }
    }
    out
}
pub fn plan_ipv4_tcp_setup(cfg: &Config, netflix: &NetflixCidrClassifier) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, ch, iface) = (
        cfg.iptables_wait_sec,
        cfg.iptables_chain_name.as_str(),
        cfg.tailscale_interface.as_str(),
    );
    let cgnat = cfg.source_ipv4_cgnat_cidr.to_string();
    let sources = v4_source_selectors(cfg, &mut plan.warnings);
    for src in &sources {
        plan.push(RuleCmd::new(
            IpFamily::V4,
            w,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                iface,
                "-s",
                src,
                "-p",
                "tcp",
                "-j",
                ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-N", ch],
        StepPolicy::IgnoreIfExists,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-F", ch],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-A", ch, "!", "-s", &cgnat, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    let mut self_ips: Vec<Ipv4Addr> = vec![cfg.bind_ipv4];
    if cfg.telemetry_enabled && cfg.telemetry_bind_ipv4 != cfg.bind_ipv4 {
        self_ips.push(cfg.telemetry_bind_ipv4);
    }
    for ip in self_ips {
        let dst = format!("{ip}/32");
        plan.push(RuleCmd::new(
            IpFamily::V4,
            w,
            &["-t", "nat", "-A", ch, "-d", &dst, "-j", "RETURN"],
            StepPolicy::Required,
        ));
    }
    let non_global: &[&str] = if cfg.dest_require_public_global {
        NON_GLOBAL_V4_CIDRS
    } else {
        &["0.0.0.0/8", "127.0.0.0/8"]
    };
    for &cidr in non_global {
        plan.push(RuleCmd::new(
            IpFamily::V4,
            w,
            &["-t", "nat", "-A", ch, "-d", cidr, "-j", "RETURN"],
            StepPolicy::Required,
        ));
    }
    let target = format!("{}:{}", cfg.bind_ipv4, cfg.bind_port);
    if !cfg.netflix_scoping_enabled {
        for &port in &cfg.allowed_dest_ports {
            let ps = port.to_string();
            plan.push(RuleCmd::new(
                IpFamily::V4,
                w,
                &[
                    "-t",
                    "nat",
                    "-A",
                    ch,
                    "-p",
                    "tcp",
                    "--dport",
                    &ps,
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &target,
                ],
                StepPolicy::Required,
            ));
        }
    } else {
        if netflix.is_degraded_missing() || netflix.v4_nets().is_empty() {
            plan.warn(
                "netflix scoping enabled with no IPv4 CIDRs; bypassing IPv4 TCP flows (fail-open)",
            );
        } else {
            for net in netflix.v4_nets() {
                let cidr = net.to_string();
                for &port in &cfg.allowed_dest_ports {
                    let ps = port.to_string();
                    plan.push(RuleCmd::new(
                        IpFamily::V4,
                        w,
                        &[
                            "-t",
                            "nat",
                            "-A",
                            ch,
                            "-d",
                            &cidr,
                            "-p",
                            "tcp",
                            "--dport",
                            &ps,
                            "-j",
                            "DNAT",
                            "--to-destination",
                            &target,
                        ],
                        StepPolicy::Required,
                    ));
                }
            }
        }
        let burst = cfg.netflix_bypass_log_burst.to_string();
        let prefix = format!("{} ", cfg.netflix_bypass_log_prefix);
        for &port in &cfg.allowed_dest_ports {
            let ps = port.to_string();
            if cfg.netflix_bypass_log_enabled {
                plan.push(RuleCmd::new(
                    IpFamily::V4,
                    w,
                    &[
                        "-t",
                        "nat",
                        "-A",
                        ch,
                        "-p",
                        "tcp",
                        "--dport",
                        &ps,
                        "-m",
                        "limit",
                        "--limit",
                        &cfg.netflix_bypass_log_limit,
                        "--limit-burst",
                        &burst,
                        "-j",
                        "LOG",
                        "--log-prefix",
                        &prefix,
                    ],
                    StepPolicy::OptionalLog,
                ));
            }
            plan.push(RuleCmd::new(
                IpFamily::V4,
                w,
                &[
                    "-t", "nat", "-A", ch, "-p", "tcp", "--dport", &ps, "-j", "RETURN",
                ],
                StepPolicy::Required,
            ));
        }
    }
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-A", ch, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    if sources.is_empty() {
        plan.warn(
            "source allowlist contains no eligible IPv4 entries; skipping IPv4 PREROUTING jump",
        );
    } else {
        for src in &sources {
            plan.push(RuleCmd::new(
                IpFamily::V4,
                w,
                &[
                    "-t",
                    "nat",
                    "-A",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-s",
                    src,
                    "-p",
                    "tcp",
                    "-j",
                    ch,
                ],
                StepPolicy::Required,
            ));
        }
    }
    plan
}
pub fn plan_ipv4_tcp_teardown(cfg: &Config) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, ch, iface) = (
        cfg.iptables_wait_sec,
        cfg.iptables_chain_name.as_str(),
        cfg.tailscale_interface.as_str(),
    );
    let sources = v4_source_selectors(cfg, &mut plan.warnings);
    for src in &sources {
        plan.push(RuleCmd::new(
            IpFamily::V4,
            w,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                iface,
                "-s",
                src,
                "-p",
                "tcp",
                "-j",
                ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-F", ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V4,
        w,
        &["-t", "nat", "-X", ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan
}
pub const NON_GLOBAL_V6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];
pub(crate) fn v6_source_selectors(cfg: &Config, warnings: &mut Vec<String>) -> Vec<String> {
    if cfg.source_allowlist.is_empty() {
        return vec![cfg.source_ipv6_tailnet_cidr.to_string()];
    }
    let mut out = Vec::new();
    for ip in &cfg.source_allowlist {
        if let IpAddr::V6(v6) = ip.to_canonical() {
            if cfg.source_ipv6_tailnet_cidr.contains(&v6) {
                let s = format!("{v6}/128");
                if !out.contains(&s) {
                    out.push(s);
                }
            } else {
                warnings.push(format!(
                    "allowlist IPv6 {v6} outside SOURCE_IPV6_TAILNET_CIDR; skipped"
                ));
            }
        }
    }
    out
}
fn family_sources(
    f: IpFamily,
    cfg: &Config,
    w: &mut Vec<String>,
) -> (String, Vec<String>, &'static [&'static str]) {
    match f {
        IpFamily::V4 => (
            cfg.source_ipv4_cgnat_cidr.to_string(),
            v4_source_selectors(cfg, w),
            if cfg.dest_require_public_global {
                NON_GLOBAL_V4_CIDRS
            } else {
                &["0.0.0.0/8", "127.0.0.0/8"]
            },
        ),
        IpFamily::V6 => (
            cfg.source_ipv6_tailnet_cidr.to_string(),
            v6_source_selectors(cfg, w),
            if cfg.dest_require_public_global {
                NON_GLOBAL_V6_CIDRS
            } else {
                &["::/128", "::1/128"]
            },
        ),
    }
}
fn is_routable_dns_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}
fn is_routable_dns_v6(ip: Ipv6Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && (ip.segments()[0] & 0xffc0) != 0xfe80
}
fn resolv_tokens(resolv_conf: &str) -> impl Iterator<Item = &str> {
    resolv_conf.lines().filter_map(|l| {
        let mut p = l.split(['#', ';']).next()?.split_whitespace();
        (p.next() == Some("nameserver")).then(|| p.next()).flatten()
    })
}
pub fn resolve_dns_v4(cfg: &Config, resolv_conf: &str) -> Ipv4Addr {
    cfg.dns_resolver_ipv4
        .or_else(|| {
            resolv_tokens(resolv_conf)
                .filter_map(|t| t.parse::<Ipv4Addr>().ok())
                .find(|&ip| is_routable_dns_v4(ip) && !cfg.dns_exempt_ipv4.contains(&ip))
        })
        .unwrap_or(cfg.dns_fallback_ipv4)
}
pub fn resolve_dns_v6(cfg: &Config, resolv_conf: &str) -> Ipv6Addr {
    cfg.dns_resolver_ipv6
        .or_else(|| {
            resolv_tokens(resolv_conf)
                .filter_map(|t| t.parse::<Ipv6Addr>().ok())
                .find(|&ip| is_routable_dns_v6(ip) && !cfg.dns_exempt_ipv6.contains(&ip))
        })
        .unwrap_or(cfg.dns_fallback_ipv6)
}
pub fn plan_quic_setup(family: IpFamily, cfg: &Config) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, iface, ch) = (
        cfg.iptables_wait_sec,
        cfg.tailscale_interface.as_str(),
        format!("{}_QUIC", cfg.iptables_chain_name),
    );
    let (guard, sources, non_global) = family_sources(family, cfg, &mut plan.warnings);
    for s in &sources {
        plan.push(RuleCmd::new(
            family,
            w,
            &[
                "-t", "filter", "-D", "FORWARD", "-i", iface, "-s", s, "-p", "udp", "--dport",
                "443", "-j", &ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-N", &ch],
        StepPolicy::IgnoreIfExists,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-F", &ch],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-A", &ch, "!", "-s", &guard, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    for &cidr in non_global {
        plan.push(RuleCmd::new(
            family,
            w,
            &["-t", "filter", "-A", &ch, "-d", cidr, "-j", "RETURN"],
            StepPolicy::Required,
        ));
    }
    if cfg.quic_block_log_enabled {
        let (burst, prefix) = (
            cfg.quic_block_log_burst.to_string(),
            format!("{} ", cfg.quic_block_log_prefix),
        );
        plan.push(RuleCmd::new(
            family,
            w,
            &[
                "-t",
                "filter",
                "-A",
                &ch,
                "-p",
                "udp",
                "--dport",
                "443",
                "-m",
                "limit",
                "--limit",
                &cfg.quic_block_log_limit,
                "--limit-burst",
                &burst,
                "-j",
                "LOG",
                "--log-prefix",
                &prefix,
            ],
            StepPolicy::OptionalLog,
        ));
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &[
            "-t", "filter", "-A", &ch, "-p", "udp", "--dport", "443", "-j", "DROP",
        ],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-A", &ch, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    if sources.is_empty() {
        plan.warn(format!(
            "no eligible {family:?} allowlist entries; skipping QUIC FORWARD jump"
        ));
    } else {
        for s in &sources {
            plan.push(RuleCmd::new(
                family,
                w,
                &[
                    "-t", "filter", "-A", "FORWARD", "-i", iface, "-s", s, "-p", "udp", "--dport",
                    "443", "-j", &ch,
                ],
                StepPolicy::Required,
            ));
        }
    }
    plan
}
pub fn plan_quic_teardown(family: IpFamily, cfg: &Config) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, iface, ch) = (
        cfg.iptables_wait_sec,
        cfg.tailscale_interface.as_str(),
        format!("{}_QUIC", cfg.iptables_chain_name),
    );
    let (_, sources, _) = family_sources(family, cfg, &mut plan.warnings);
    for s in &sources {
        plan.push(RuleCmd::new(
            family,
            w,
            &[
                "-t", "filter", "-D", "FORWARD", "-i", iface, "-s", s, "-p", "udp", "--dport",
                "443", "-j", &ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-F", &ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "filter", "-X", &ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan
}
pub fn plan_dns_setup(family: IpFamily, cfg: &Config, resolv_conf: &str) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, iface, ch) = (
        cfg.iptables_wait_sec,
        cfg.tailscale_interface.as_str(),
        format!("{}_DNS", cfg.iptables_chain_name),
    );
    let (guard, sources, _) = family_sources(family, cfg, &mut plan.warnings);
    let (exempt, r_cidr, target) = match family {
        IpFamily::V4 => {
            let r = resolve_dns_v4(cfg, resolv_conf);
            (
                cfg.dns_exempt_ipv4.to_string(),
                format!("{r}/32"),
                format!("{r}:53"),
            )
        }
        IpFamily::V6 => {
            let r = resolve_dns_v6(cfg, resolv_conf);
            (
                cfg.dns_exempt_ipv6.to_string(),
                format!("{r}/128"),
                format!("[{r}]:53"),
            )
        }
    };
    for s in &sources {
        for p in ["udp", "tcp"] {
            plan.push(RuleCmd::new(
                family,
                w,
                &[
                    "-t",
                    "nat",
                    "-D",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-s",
                    s,
                    "-p",
                    p,
                    "--dport",
                    "53",
                    "-j",
                    &ch,
                ],
                StepPolicy::DeleteAll,
            ));
        }
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-N", &ch],
        StepPolicy::IgnoreIfExists,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-F", &ch],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-A", &ch, "!", "-s", &guard, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-A", &ch, "-d", &exempt, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-A", &ch, "-d", &r_cidr, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    for p in ["udp", "tcp"] {
        plan.push(RuleCmd::new(
            family,
            w,
            &[
                "-t",
                "nat",
                "-A",
                &ch,
                "-p",
                p,
                "--dport",
                "53",
                "-j",
                "DNAT",
                "--to-destination",
                &target,
            ],
            StepPolicy::Required,
        ));
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-A", &ch, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    if sources.is_empty() {
        plan.warn(format!(
            "no eligible {family:?} allowlist entries; skipping DNS PREROUTING jump"
        ));
    } else {
        for s in &sources {
            for p in ["udp", "tcp"] {
                plan.push(RuleCmd::new(
                    family,
                    w,
                    &[
                        "-t",
                        "nat",
                        "-A",
                        "PREROUTING",
                        "-i",
                        iface,
                        "-s",
                        s,
                        "-p",
                        p,
                        "--dport",
                        "53",
                        "-j",
                        &ch,
                    ],
                    StepPolicy::Required,
                ));
            }
        }
    }
    plan
}
pub fn plan_dns_teardown(family: IpFamily, cfg: &Config) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, iface, ch) = (
        cfg.iptables_wait_sec,
        cfg.tailscale_interface.as_str(),
        format!("{}_DNS", cfg.iptables_chain_name),
    );
    let (_, sources, _) = family_sources(family, cfg, &mut plan.warnings);
    for s in &sources {
        for p in ["udp", "tcp"] {
            plan.push(RuleCmd::new(
                family,
                w,
                &[
                    "-t",
                    "nat",
                    "-D",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-s",
                    s,
                    "-p",
                    p,
                    "--dport",
                    "53",
                    "-j",
                    &ch,
                ],
                StepPolicy::DeleteAll,
            ));
        }
    }
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-F", &ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan.push(RuleCmd::new(
        family,
        w,
        &["-t", "nat", "-X", &ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan
}
pub fn plan_ipv6_tcp_setup(
    cfg: &Config,
    bind_v6: Ipv6Addr,
    netflix: &NetflixCidrClassifier,
) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, ch, iface) = (
        cfg.iptables_wait_sec,
        cfg.iptables_chain_name.as_str(),
        cfg.tailscale_interface.as_str(),
    );
    let (guard, sources, non_global) = family_sources(IpFamily::V6, cfg, &mut plan.warnings);
    for s in &sources {
        plan.push(RuleCmd::new(
            IpFamily::V6,
            w,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                iface,
                "-s",
                s,
                "-p",
                "tcp",
                "-j",
                ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-N", ch],
        StepPolicy::IgnoreIfExists,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-F", ch],
        StepPolicy::Required,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-A", ch, "!", "-s", &guard, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    let self_dst = format!("{bind_v6}/128");
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-A", ch, "-d", &self_dst, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    for &cidr in non_global {
        plan.push(RuleCmd::new(
            IpFamily::V6,
            w,
            &["-t", "nat", "-A", ch, "-d", cidr, "-j", "RETURN"],
            StepPolicy::Required,
        ));
    }
    let target = format!("[{bind_v6}]:{}", cfg.bind_port);
    if !cfg.netflix_scoping_enabled {
        for &port in &cfg.allowed_dest_ports {
            let ps = port.to_string();
            plan.push(RuleCmd::new(
                IpFamily::V6,
                w,
                &[
                    "-t",
                    "nat",
                    "-A",
                    ch,
                    "-p",
                    "tcp",
                    "--dport",
                    &ps,
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &target,
                ],
                StepPolicy::Required,
            ));
        }
    } else {
        if netflix.is_degraded_missing() || netflix.v6_nets().is_empty() {
            plan.warn(
                "netflix scoping enabled with no IPv6 CIDRs; bypassing IPv6 TCP flows (fail-open)",
            );
        } else {
            for net in netflix.v6_nets() {
                let cidr = net.to_string();
                for &port in &cfg.allowed_dest_ports {
                    let ps = port.to_string();
                    plan.push(RuleCmd::new(
                        IpFamily::V6,
                        w,
                        &[
                            "-t",
                            "nat",
                            "-A",
                            ch,
                            "-d",
                            &cidr,
                            "-p",
                            "tcp",
                            "--dport",
                            &ps,
                            "-j",
                            "DNAT",
                            "--to-destination",
                            &target,
                        ],
                        StepPolicy::Required,
                    ));
                }
            }
        }
        let (burst, prefix) = (
            cfg.netflix_bypass_log_burst.to_string(),
            format!("{} ", cfg.netflix_bypass_log_prefix),
        );
        for &port in &cfg.allowed_dest_ports {
            let ps = port.to_string();
            if cfg.netflix_bypass_log_enabled {
                plan.push(RuleCmd::new(
                    IpFamily::V6,
                    w,
                    &[
                        "-t",
                        "nat",
                        "-A",
                        ch,
                        "-p",
                        "tcp",
                        "--dport",
                        &ps,
                        "-m",
                        "limit",
                        "--limit",
                        &cfg.netflix_bypass_log_limit,
                        "--limit-burst",
                        &burst,
                        "-j",
                        "LOG",
                        "--log-prefix",
                        &prefix,
                    ],
                    StepPolicy::OptionalLog,
                ));
            }
            plan.push(RuleCmd::new(
                IpFamily::V6,
                w,
                &[
                    "-t", "nat", "-A", ch, "-p", "tcp", "--dport", &ps, "-j", "RETURN",
                ],
                StepPolicy::Required,
            ));
        }
    }
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-A", ch, "-j", "RETURN"],
        StepPolicy::Required,
    ));
    if sources.is_empty() {
        plan.warn("no eligible IPv6 allowlist entries; skipping IPv6 PREROUTING jump");
    } else {
        for s in &sources {
            plan.push(RuleCmd::new(
                IpFamily::V6,
                w,
                &[
                    "-t",
                    "nat",
                    "-A",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-s",
                    s,
                    "-p",
                    "tcp",
                    "-j",
                    ch,
                ],
                StepPolicy::Required,
            ));
        }
    }
    plan
}
pub fn plan_ipv6_tcp_teardown(cfg: &Config) -> RulePlan {
    let mut plan = RulePlan::default();
    let (w, ch, iface) = (
        cfg.iptables_wait_sec,
        cfg.iptables_chain_name.as_str(),
        cfg.tailscale_interface.as_str(),
    );
    let (_, sources, _) = family_sources(IpFamily::V6, cfg, &mut plan.warnings);
    for s in &sources {
        plan.push(RuleCmd::new(
            IpFamily::V6,
            w,
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                iface,
                "-s",
                s,
                "-p",
                "tcp",
                "-j",
                ch,
            ],
            StepPolicy::DeleteAll,
        ));
    }
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-F", ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan.push(RuleCmd::new(
        IpFamily::V6,
        w,
        &["-t", "nat", "-X", ch],
        StepPolicy::IgnoreIfMissing,
    ));
    plan
}
#[derive(Debug, Clone, Default)]
pub struct RulesEnv {
    pub detected_bind_v6: Option<Ipv6Addr>,
    pub resolv_conf: String,
}
impl RulesEnv {
    pub fn detect(cfg: &Config) -> Self {
        let detected_bind_v6 = (cfg.ipv6_enabled && cfg.bind_ipv6.is_none())
            .then(|| {
                sys::detect_tailnet_ipv6(&cfg.tailscale_interface, cfg.bind_ipv6_prefix)
                    .ok()
                    .flatten()
            })
            .flatten();
        let resolv_conf = if cfg.dns_redirect_enabled {
            fs::read_to_string("/etc/resolv.conf").unwrap_or_default()
        } else {
            String::new()
        };
        Self {
            detected_bind_v6,
            resolv_conf,
        }
    }
}
pub fn plan_setup(cfg: &Config, netflix: &NetflixCidrClassifier, env: &RulesEnv) -> RulePlan {
    let mut plan = plan_ipv4_tcp_setup(cfg, netflix);
    if cfg.quic_block_enabled {
        plan.extend(plan_quic_setup(IpFamily::V4, cfg));
    }
    if cfg.dns_redirect_enabled {
        plan.extend(plan_dns_setup(IpFamily::V4, cfg, &env.resolv_conf));
    }
    if cfg.ipv6_enabled {
        if let Some(bind_v6) = cfg.bind_ipv6.or(env.detected_bind_v6) {
            plan.extend(plan_ipv6_tcp_setup(cfg, bind_v6, netflix));
            if cfg.quic_block_enabled {
                plan.extend(plan_quic_setup(IpFamily::V6, cfg));
            }
            if cfg.dns_redirect_enabled {
                plan.extend(plan_dns_setup(IpFamily::V6, cfg, &env.resolv_conf));
            }
        } else {
            plan.warn(
                "IPV6_ENABLED=true but no tailnet IPv6 bind address detected; skipping IPv6 rules",
            );
        }
    }
    plan
}
pub fn plan_teardown(cfg: &Config) -> RulePlan {
    let mut plan = plan_ipv4_tcp_teardown(cfg);
    plan.extend(plan_quic_teardown(IpFamily::V4, cfg));
    plan.extend(plan_dns_teardown(IpFamily::V4, cfg));
    plan.extend(plan_ipv6_tcp_teardown(cfg));
    plan.extend(plan_quic_teardown(IpFamily::V6, cfg));
    plan.extend(plan_dns_teardown(IpFamily::V6, cfg));
    plan
}

pub const MAX_DELETE_ALL_ITERS: usize = 64;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}
impl CmdOutput {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}
pub trait RuleRunner {
    fn run(&self, family: IpFamily, args: &[String]) -> io::Result<CmdOutput>;
}
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRuleRunner;
impl RuleRunner for SystemRuleRunner {
    fn run(&self, family: IpFamily, args: &[String]) -> io::Result<CmdOutput> {
        let o = Command::new(family.binary()).args(args).output()?;
        Ok(CmdOutput {
            status: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecReport {
    pub executed: usize,
    pub log_fallbacks: usize,
    pub warnings: Vec<String>,
}
fn is_perm_err(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("permission denied")
        || s.contains("must be root")
        || s.contains("operation not permitted")
}
fn is_exists_err(stderr: &str) -> bool {
    stderr.to_ascii_lowercase().contains("already exists")
}
fn is_lock_timeout_err(out: &CmdOutput) -> bool {
    if out.status == Some(4) {
        return true;
    }
    let s = out.stderr.to_ascii_lowercase();
    s.contains("xtables lock")
        || s.contains("holding the lock")
        || s.contains("lock timeout")
        || s.contains("stopped waiting")
        || s.contains("resource temporarily unavailable")
}
fn is_missing_err(out: &CmdOutput) -> bool {
    if is_perm_err(&out.stderr) || is_lock_timeout_err(out) {
        return false;
    }
    let s = out.stderr.to_ascii_lowercase();
    s.contains("no chain/target/match")
        || s.contains("bad rule")
        || s.contains("does not exist")
        || s.contains("no such file")
}
fn cmd_err(step: &RuleCmd, out: &CmdOutput) -> AppError {
    AppError::Runtime(format!(
        "rule failed (exit={:?}): {} ({})",
        out.status,
        step.render(),
        out.stderr.trim()
    ))
}
pub fn execute_plan<R: RuleRunner>(runner: &R, plan: &RulePlan) -> Result<ExecReport, AppError> {
    let mut rep = ExecReport {
        executed: 0,
        log_fallbacks: 0,
        warnings: plan.warnings.clone(),
    };
    for step in &plan.steps {
        let call = || {
            runner
                .run(step.family, &step.args)
                .map_err(|e| AppError::Runtime(format!("exec {}: {e}", step.render())))
        };
        match step.policy {
            StepPolicy::Required => {
                let out = call()?;
                rep.executed += 1;
                if !out.success() {
                    return Err(cmd_err(step, &out));
                }
            }
            StepPolicy::OptionalLog => {
                let out = call()?;
                rep.executed += 1;
                if !out.success() {
                    if is_perm_err(&out.stderr) || is_lock_timeout_err(&out) {
                        return Err(cmd_err(step, &out));
                    }
                    rep.log_fallbacks += 1;
                    rep.warnings.push(format!(
                        "optional LOG rule skipped (counters-only): {}",
                        step.render()
                    ));
                }
            }
            StepPolicy::IgnoreIfExists => {
                let out = call()?;
                rep.executed += 1;
                if !out.success() && (is_lock_timeout_err(&out) || !is_exists_err(&out.stderr)) {
                    return Err(cmd_err(step, &out));
                }
            }
            StepPolicy::IgnoreIfMissing => {
                let out = call()?;
                rep.executed += 1;
                if !out.success() && !is_missing_err(&out) {
                    return Err(cmd_err(step, &out));
                }
            }
            StepPolicy::DeleteAll => {
                let mut deleted = 0usize;
                loop {
                    let out = call()?;
                    rep.executed += 1;
                    if !out.success() {
                        if !is_missing_err(&out) {
                            return Err(cmd_err(step, &out));
                        }
                        break;
                    }
                    deleted += 1;
                    if deleted >= MAX_DELETE_ALL_ITERS {
                        return Err(AppError::Runtime(format!(
                            "delete-all exceeded {MAX_DELETE_ALL_ITERS} iterations: {}",
                            step.render()
                        )));
                    }
                }
            }
        }
    }
    Ok(rep)
}
pub fn count_chain_jumps(spec_out: &str, chain: &str) -> usize {
    spec_out
        .lines()
        .filter(|l| {
            let mut it = l.split_whitespace();
            while let Some(tok) = it.next() {
                if tok == "-j" && it.next() == Some(chain) {
                    return true;
                }
            }
            false
        })
        .count()
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCounter {
    pub pkts: u64,
    pub bytes: u64,
    pub target: String,
    pub detail: String,
}
pub fn parse_verbose_counters(out: &str) -> Vec<RuleCounter> {
    out.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let (p, b, t) = (it.next()?, it.next()?, it.next()?);
            let (pkts, bytes) = (p.parse::<u64>().ok()?, b.parse::<u64>().ok()?);
            Some(RuleCounter {
                pkts,
                bytes,
                target: t.to_owned(),
                detail: it.collect::<Vec<_>>().join(" "),
            })
        })
        .collect()
}
fn run_query<R: RuleRunner>(
    runner: &R,
    f: IpFamily,
    w: u32,
    args: &[&str],
) -> Result<CmdOutput, AppError> {
    let cmd = RuleCmd::new(f, w, args, StepPolicy::Required);
    runner
        .run(f, &cmd.args)
        .map_err(|e| AppError::Runtime(format!("exec {}: {e}", cmd.render())))
}
fn verify_chain<R: RuleRunner>(
    runner: &R,
    f: IpFamily,
    w: u32,
    target: (&str, &str, &str),
    need: usize,
) -> Result<(), AppError> {
    let (table, parent, ch) = target;
    let spec = run_query(runner, f, w, &["-t", table, "-S", ch])?;
    let hdr = format!("-N {ch}");
    if !spec.success() || !spec.stdout.lines().any(|l| l.trim() == hdr) {
        return Err(AppError::Runtime(format!(
            "verify failed: missing chain {ch} ({f:?}/{table})"
        )));
    }
    if need > 0 {
        let par = run_query(runner, f, w, &["-t", table, "-S", parent])?;
        if !par.success() || count_chain_jumps(&par.stdout, ch) != need {
            return Err(AppError::Runtime(format!(
                "verify failed: expected {need} {parent} jump(s) to {ch} ({f:?}/{table})"
            )));
        }
    }
    Ok(())
}
pub fn verify_setup<R: RuleRunner>(
    runner: &R,
    cfg: &Config,
    env: &RulesEnv,
) -> Result<(), AppError> {
    let (w, ch) = (cfg.iptables_wait_sec, cfg.iptables_chain_name.as_str());
    let (qch, dch) = (format!("{ch}_QUIC"), format!("{ch}_DNS"));
    let mut families = vec![IpFamily::V4];
    if cfg.ipv6_enabled && cfg.bind_ipv6.or(env.detected_bind_v6).is_some() {
        families.push(IpFamily::V6);
    }
    for f in families {
        let (_, srcs, _) = family_sources(f, cfg, &mut Vec::new());
        let n = srcs.len();
        verify_chain(runner, f, w, ("nat", "PREROUTING", ch), n)?;
        if cfg.quic_block_enabled {
            verify_chain(runner, f, w, ("filter", "FORWARD", &qch), n)?;
        }
        if cfg.dns_redirect_enabled {
            verify_chain(
                runner,
                f,
                w,
                ("nat", "PREROUTING", &dch),
                n.saturating_mul(2),
            )?;
        }
    }
    Ok(())
}
pub fn teardown_rules<R: RuleRunner>(runner: &R, cfg: &Config) -> Result<ExecReport, AppError> {
    let plan = plan_teardown(cfg);
    let mut rep = ExecReport {
        executed: 0,
        log_fallbacks: 0,
        warnings: plan.warnings.clone(),
    };
    let mut errors = Vec::new();
    for step in &plan.steps {
        let mut single = RulePlan::default();
        single.push(step.clone());
        match execute_plan(runner, &single) {
            Ok(r) => {
                rep.executed += r.executed;
                rep.log_fallbacks += r.log_fallbacks;
                rep.warnings.extend(r.warnings);
            }
            Err(e) => {
                let msg = e.to_string();
                if !cfg.ipv6_enabled && step.family == IpFamily::V6 && msg.contains("No such file")
                {
                    let w = "ip6tables binary not found; skipped".to_string();
                    if !rep.warnings.contains(&w) {
                        rep.warnings.push(w);
                    }
                } else {
                    errors.push(msg);
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(rep)
    } else {
        Err(AppError::Runtime(format!(
            "rules teardown failed ({} error(s)): {}",
            errors.len(),
            errors.join("; ")
        )))
    }
}
pub fn setup_rules<R: RuleRunner>(
    runner: &R,
    cfg: &Config,
    netflix: &NetflixCidrClassifier,
    env: &RulesEnv,
) -> Result<ExecReport, AppError> {
    let plan = plan_setup(cfg, netflix, env);
    match execute_plan(runner, &plan).and_then(|rep| verify_setup(runner, cfg, env).map(|()| rep)) {
        Ok(rep) => Ok(rep),
        Err(err) => {
            let rb = match teardown_rules(runner, cfg) {
                Ok(_) => "ok".to_owned(),
                Err(re) => format!("failed({re})"),
            };
            Err(AppError::Runtime(format!(
                "rules setup failed ({err}); fail-open rollback={rb}"
            )))
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatus {
    pub family: IpFamily,
    pub table: &'static str,
    pub chain: String,
    pub exists: bool,
    pub jump_count: usize,
    pub specs: Vec<String>,
    pub counters: Vec<RuleCounter>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesStatus {
    pub chains: Vec<ChainStatus>,
}
impl RulesStatus {
    pub fn has_any_active(&self) -> bool {
        self.chains.iter().any(|c| c.exists || c.jump_count > 0)
    }
    pub fn render(&self) -> String {
        let mut out = String::new();
        for c in &self.chains {
            let _ = writeln!(
                out,
                "[{} {} {}] exists={} jumps={} rules={}",
                c.family.binary(),
                c.table,
                c.chain,
                c.exists,
                c.jump_count,
                c.specs.len()
            );
            for r in &c.counters {
                let _ = writeln!(
                    out,
                    "  pkts={} bytes={} target={} {}",
                    r.pkts, r.bytes, r.target, r.detail
                );
            }
        }
        out
    }
}
pub fn query_status<R: RuleRunner>(runner: &R, cfg: &Config) -> Result<RulesStatus, AppError> {
    let (w, ch) = (cfg.iptables_wait_sec, cfg.iptables_chain_name.as_str());
    let (qch, dch) = (format!("{ch}_QUIC"), format!("{ch}_DNS"));
    let families: &[IpFamily] = if cfg.ipv6_enabled {
        &[IpFamily::V4, IpFamily::V6]
    } else {
        &[IpFamily::V4]
    };
    let mut status = RulesStatus::default();
    for &f in families {
        for (table, parent, name) in [
            ("nat", "PREROUTING", ch),
            ("filter", "FORWARD", qch.as_str()),
            ("nat", "PREROUTING", dch.as_str()),
        ] {
            let par = run_query(runner, f, w, &["-t", table, "-S", parent])?;
            let jump_count = if par.success() {
                count_chain_jumps(&par.stdout, name)
            } else {
                0
            };
            let sp = run_query(runner, f, w, &["-t", table, "-S", name])?;
            let (exists, specs, counters) = if sp.success() {
                let specs = sp
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect();
                let lv = run_query(runner, f, w, &["-t", table, "-L", name, "-v", "-n", "-x"])?;
                (
                    true,
                    specs,
                    if lv.success() {
                        parse_verbose_counters(&lv.stdout)
                    } else {
                        Vec::new()
                    },
                )
            } else {
                (false, Vec::new(), Vec::new())
            };
            status.chains.push(ChainStatus {
                family: f,
                table,
                chain: name.to_owned(),
                exists,
                jump_count,
                specs,
                counters,
            });
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dedent(s: &str) -> String {
        let mut out = String::new();
        for l in s.lines() {
            let t = l.trim_start();
            if !t.is_empty() {
                out.push_str(t);
                out.push('\n');
            }
        }
        out
    }
    #[test]
    fn ipv4_tcp_default_setup_and_teardown_snapshot() {
        let cfg = Config::default();
        let plan = plan_ipv4_tcp_setup(&cfg, &NetflixCidrClassifier::default());
        assert!(plan.warnings.is_empty());
        let expected = "\
iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP # delete-all
iptables -w 5 -t nat -N TS_PEP # ignore-if-exists
iptables -w 5 -t nat -F TS_PEP
iptables -w 5 -t nat -A TS_PEP ! -s 100.64.0.0/10 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 100.64.0.1/32 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 0.0.0.0/8 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 10.0.0.0/8 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 100.64.0.0/10 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 127.0.0.0/8 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 169.254.0.0/16 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 172.16.0.0/12 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 192.0.0.0/24 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 192.0.2.0/24 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 192.88.99.0/24 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 192.168.0.0/16 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 198.18.0.0/15 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 198.51.100.0/24 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 203.0.113.0/24 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 224.0.0.0/4 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 240.0.0.0/4 -j RETURN
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 80 -j DNAT --to-destination 100.64.0.1:12345
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 443 -j DNAT --to-destination 100.64.0.1:12345
iptables -w 5 -t nat -A TS_PEP -j RETURN
iptables -w 5 -t nat -A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP
";
        assert_eq!(plan.render_dry_run(), dedent(expected));
        for step in &plan.steps {
            assert_eq!(
                (step.family, step.args[0].as_str(), step.args[1].as_str()),
                (IpFamily::V4, "-w", "5")
            );
            assert!(
                step.args
                    .iter()
                    .all(|a| !a.contains(';') && !a.contains('|') && !a.contains('$'))
            );
        }
        let td = plan_ipv4_tcp_teardown(&cfg);
        let td_expected = "\
iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP # delete-all
iptables -w 5 -t nat -F TS_PEP # ignore-if-missing
iptables -w 5 -t nat -X TS_PEP # ignore-if-missing
";
        assert_eq!(td.render_dry_run(), dedent(td_expected));
    }
    #[test]
    fn ipv4_tcp_allowlist_scoping_bypass_log_and_degraded_fail_open() {
        let mut cfg = Config {
            netflix_scoping_enabled: true,
            dest_require_public_global: false,
            source_allowlist: vec![
                "100.64.0.10".parse().unwrap(),
                "100.64.0.11".parse().unwrap(),
                "192.168.1.5".parse().unwrap(),
                "fd7a:115c:a1e0::90".parse().unwrap(),
            ],
            ..Config::default()
        };
        let nflx =
            NetflixCidrClassifier::parse_str("n.txt", "45.57.0.0/17\n2a00:86c0::/32\n").unwrap();
        let plan = plan_ipv4_tcp_setup(&cfg, &nflx);
        let out = plan.render_dry_run();
        let expected = "\
# warning: allowlist IPv4 192.168.1.5 outside SOURCE_IPV4_CGNAT_CIDR; skipped
iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.10/32 -p tcp -j TS_PEP # delete-all
iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.11/32 -p tcp -j TS_PEP # delete-all
iptables -w 5 -t nat -N TS_PEP # ignore-if-exists
iptables -w 5 -t nat -F TS_PEP
iptables -w 5 -t nat -A TS_PEP ! -s 100.64.0.0/10 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 100.64.0.1/32 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 0.0.0.0/8 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 127.0.0.0/8 -j RETURN
iptables -w 5 -t nat -A TS_PEP -d 45.57.0.0/17 -p tcp --dport 80 -j DNAT --to-destination 100.64.0.1:12345
iptables -w 5 -t nat -A TS_PEP -d 45.57.0.0/17 -p tcp --dport 443 -j DNAT --to-destination 100.64.0.1:12345
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 80 -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix 'TS_PEP_BYPASS: ' # optional-log
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 80 -j RETURN
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 443 -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix 'TS_PEP_BYPASS: ' # optional-log
iptables -w 5 -t nat -A TS_PEP -p tcp --dport 443 -j RETURN
iptables -w 5 -t nat -A TS_PEP -j RETURN
iptables -w 5 -t nat -A PREROUTING -i tailscale0 -s 100.64.0.10/32 -p tcp -j TS_PEP
iptables -w 5 -t nat -A PREROUTING -i tailscale0 -s 100.64.0.11/32 -p tcp -j TS_PEP
";
        assert_eq!(out, dedent(expected));
        let log_steps: Vec<_> = plan
            .steps
            .iter()
            .filter(|s| s.policy == StepPolicy::OptionalLog)
            .collect();
        assert_eq!(log_steps.len(), 2);
        assert_eq!(
            log_steps[0].args.last().map(String::as_str),
            Some("TS_PEP_BYPASS: ")
        );
        let degraded = plan_ipv4_tcp_setup(&cfg, &NetflixCidrClassifier::degraded_empty());
        assert!(degraded.warnings.iter().any(|w| w.contains("fail-open")));
        assert!(!degraded.render_dry_run().contains("-j DNAT"));
        cfg.source_allowlist = vec!["fd7a:115c:a1e0::90".parse().unwrap()];
        let v6_only = plan_ipv4_tcp_setup(&cfg, &nflx);
        assert!(
            v6_only
                .warnings
                .iter()
                .any(|w| w.contains("skipping IPv4 PREROUTING jump"))
        );
        assert!(!v6_only.render_dry_run().contains("-A PREROUTING"));
    }
    #[test]
    fn quic_dns_plans_and_resolv_conf_discovery() {
        let mut cfg = Config {
            dest_require_public_global: false,
            ..Config::default()
        };
        let stub = "# stub\nnameserver 127.0.0.53\nnameserver 169.254.1.1\nnameserver 100.100.100.100\nnameserver ::1\nnameserver fe80::1\nnameserver fd7a:115c:a1e0::53\n";
        assert_eq!(
            resolve_dns_v4(&cfg, stub),
            "1.1.1.1".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            resolve_dns_v6(&cfg, stub),
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()
        );
        let good =
            "nameserver 127.0.0.53\nnameserver 8.8.8.8 # google\nnameserver 2001:4860:4860::8888\n";
        assert_eq!(
            resolve_dns_v4(&cfg, good),
            "8.8.8.8".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            resolve_dns_v6(&cfg, good),
            "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()
        );
        cfg.dns_resolver_ipv4 = Some("9.9.9.9".parse().unwrap());
        assert_eq!(
            resolve_dns_v4(&cfg, good),
            "9.9.9.9".parse::<Ipv4Addr>().unwrap()
        );
        cfg.dns_resolver_ipv4 = None;
        let q_exp = dedent("\
            iptables -w 5 -t filter -D FORWARD -i tailscale0 -s 100.64.0.0/10 -p udp --dport 443 -j TS_PEP_QUIC # delete-all
            iptables -w 5 -t filter -N TS_PEP_QUIC # ignore-if-exists
            iptables -w 5 -t filter -F TS_PEP_QUIC
            iptables -w 5 -t filter -A TS_PEP_QUIC ! -s 100.64.0.0/10 -j RETURN
            iptables -w 5 -t filter -A TS_PEP_QUIC -d 0.0.0.0/8 -j RETURN
            iptables -w 5 -t filter -A TS_PEP_QUIC -d 127.0.0.0/8 -j RETURN
            iptables -w 5 -t filter -A TS_PEP_QUIC -p udp --dport 443 -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix 'TS_PEP_QUIC: ' # optional-log
            iptables -w 5 -t filter -A TS_PEP_QUIC -p udp --dport 443 -j DROP
            iptables -w 5 -t filter -A TS_PEP_QUIC -j RETURN
            iptables -w 5 -t filter -A FORWARD -i tailscale0 -s 100.64.0.0/10 -p udp --dport 443 -j TS_PEP_QUIC
        ");
        assert_eq!(plan_quic_setup(IpFamily::V4, &cfg).render_dry_run(), q_exp);
        let d_exp = dedent("\
            iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.0/10 -p udp --dport 53 -j TS_PEP_DNS # delete-all
            iptables -w 5 -t nat -D PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp --dport 53 -j TS_PEP_DNS # delete-all
            iptables -w 5 -t nat -N TS_PEP_DNS # ignore-if-exists
            iptables -w 5 -t nat -F TS_PEP_DNS
            iptables -w 5 -t nat -A TS_PEP_DNS ! -s 100.64.0.0/10 -j RETURN
            iptables -w 5 -t nat -A TS_PEP_DNS -d 100.100.100.100/32 -j RETURN
            iptables -w 5 -t nat -A TS_PEP_DNS -d 1.1.1.1/32 -j RETURN
            iptables -w 5 -t nat -A TS_PEP_DNS -p udp --dport 53 -j DNAT --to-destination 1.1.1.1:53
            iptables -w 5 -t nat -A TS_PEP_DNS -p tcp --dport 53 -j DNAT --to-destination 1.1.1.1:53
            iptables -w 5 -t nat -A TS_PEP_DNS -j RETURN
            iptables -w 5 -t nat -A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p udp --dport 53 -j TS_PEP_DNS
            iptables -w 5 -t nat -A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp --dport 53 -j TS_PEP_DNS
        ");
        assert_eq!(
            plan_dns_setup(IpFamily::V4, &cfg, stub).render_dry_run(),
            d_exp
        );
    }
    #[test]
    fn ipv6_and_combined_setup_teardown_snapshots() {
        let def = Config::default();
        let nflx = NetflixCidrClassifier::default();
        let def_setup = plan_setup(&def, &nflx, &RulesEnv::default());
        assert!(def_setup.steps.iter().all(|s| s.family == IpFamily::V4));
        let def_td = plan_teardown(&def).render_dry_run();
        assert!(
            def_td.contains("-X TS_PEP ")
                && def_td.contains("-X TS_PEP_QUIC ")
                && def_td.contains("-X TS_PEP_DNS ")
                && def_td.contains("ip6tables")
        );
        let cfg = Config {
            ipv6_enabled: true,
            dest_require_public_global: false,
            ..Config::default()
        };
        let no_v6 = plan_setup(&cfg, &nflx, &RulesEnv::default());
        assert!(
            no_v6
                .warnings
                .iter()
                .any(|w| w.contains("skipping IPv6 rules"))
                && no_v6.steps.iter().all(|s| s.family == IpFamily::V4)
        );
        let bind_v6: Ipv6Addr = "fd7a:115c:a1e0::84".parse().unwrap();
        let v6_tcp_exp = dedent("\
            ip6tables -w 5 -t nat -D PREROUTING -i tailscale0 -s fd7a:115c:a1e0::/48 -p tcp -j TS_PEP # delete-all
            ip6tables -w 5 -t nat -N TS_PEP # ignore-if-exists
            ip6tables -w 5 -t nat -F TS_PEP
            ip6tables -w 5 -t nat -A TS_PEP ! -s fd7a:115c:a1e0::/48 -j RETURN
            ip6tables -w 5 -t nat -A TS_PEP -d fd7a:115c:a1e0::84/128 -j RETURN
            ip6tables -w 5 -t nat -A TS_PEP -d ::/128 -j RETURN
            ip6tables -w 5 -t nat -A TS_PEP -d ::1/128 -j RETURN
            ip6tables -w 5 -t nat -A TS_PEP -p tcp --dport 80 -j DNAT --to-destination [fd7a:115c:a1e0::84]:12345
            ip6tables -w 5 -t nat -A TS_PEP -p tcp --dport 443 -j DNAT --to-destination [fd7a:115c:a1e0::84]:12345
            ip6tables -w 5 -t nat -A TS_PEP -j RETURN
            ip6tables -w 5 -t nat -A PREROUTING -i tailscale0 -s fd7a:115c:a1e0::/48 -p tcp -j TS_PEP
        ");
        assert_eq!(
            plan_ipv6_tcp_setup(&cfg, bind_v6, &nflx).render_dry_run(),
            v6_tcp_exp
        );
        let env = RulesEnv {
            detected_bind_v6: Some(bind_v6),
            resolv_conf: String::new(),
        };
        let combined = plan_setup(&cfg, &nflx, &env).render_dry_run();
        assert!(
            combined
                .contains("ip6tables -w 5 -t filter -A TS_PEP_QUIC -p udp --dport 443 -j DROP\n")
        );
        assert!(
            combined.contains(
                "ip6tables -w 5 -t nat -A TS_PEP_DNS -d fd7a:115c:a1e0::53/128 -j RETURN\n"
            )
        );
        assert!(combined.contains("ip6tables -w 5 -t nat -A TS_PEP_DNS -p tcp --dport 53 -j DNAT --to-destination [2606:4700:4700::1111]:53\n"));
        let td_all = plan_teardown(&cfg).render_dry_run();
        assert!(
            td_all.contains("ip6tables -w 5 -t nat -X TS_PEP ")
                && td_all.contains("ip6tables -w 5 -t filter -X TS_PEP_QUIC ")
                && td_all.contains("ip6tables -w 5 -t nat -X TS_PEP_DNS ")
        );
    }
    struct MockRunner<F: Fn(IpFamily, &[String]) -> io::Result<CmdOutput>> {
        log: std::cell::RefCell<Vec<(IpFamily, Vec<String>)>>,
        handler: F,
    }
    impl<F: Fn(IpFamily, &[String]) -> io::Result<CmdOutput>> MockRunner<F> {
        fn new(handler: F) -> Self {
            Self {
                log: std::cell::RefCell::new(Vec::new()),
                handler,
            }
        }
        fn calls(&self) -> Vec<(IpFamily, Vec<String>)> {
            self.log.borrow().clone()
        }
    }
    impl<F: Fn(IpFamily, &[String]) -> io::Result<CmdOutput>> RuleRunner for MockRunner<F> {
        fn run(&self, family: IpFamily, args: &[String]) -> io::Result<CmdOutput> {
            self.log.borrow_mut().push((family, args.to_vec()));
            (self.handler)(family, args)
        }
    }
    fn ok_out(s: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            status: Some(0),
            stdout: s.into(),
            stderr: String::new(),
        })
    }
    fn err_out(e: &str) -> io::Result<CmdOutput> {
        Ok(CmdOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: e.into(),
        })
    }
    #[test]
    fn execute_plan_policies_and_delete_all_bound() {
        let mut plan = RulePlan::default();
        plan.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-D", "PREROUTING", "-j", "TS_PEP"],
            StepPolicy::DeleteAll,
        ));
        plan.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-N", "TS_PEP"],
            StepPolicy::IgnoreIfExists,
        ));
        plan.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-A", "TS_PEP", "-j", "LOG"],
            StepPolicy::OptionalLog,
        ));
        plan.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-F", "TS_PEP"],
            StepPolicy::Required,
        ));
        plan.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-X", "OLD"],
            StepPolicy::IgnoreIfMissing,
        ));
        let del_left = std::cell::Cell::new(2u8);
        let mock = MockRunner::new(|_, a| match a[4].as_str() {
            "-D" => {
                if del_left.get() > 0 {
                    del_left.set(del_left.get() - 1);
                    ok_out("")
                } else {
                    err_out("Bad rule")
                }
            }
            "-N" => err_out("iptables: Chain already exists."),
            "-A" | "-X" => err_out("iptables: No chain/target/match by that name."),
            _ => ok_out(""),
        });
        let rep = execute_plan(&mock, &plan).unwrap();
        assert_eq!(
            (
                rep.executed,
                rep.log_fallbacks,
                rep.warnings.len(),
                mock.calls().len()
            ),
            (7, 1, 1, 7)
        );
        let mut lp = RulePlan::default();
        lp.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-D", "PREROUTING", "-j", "TS_PEP"],
            StepPolicy::DeleteAll,
        ));
        assert!(
            execute_plan(&MockRunner::new(|_, _| ok_out("")), &lp)
                .unwrap_err()
                .to_string()
                .contains("exceeded 64")
        );
        let mut np = RulePlan::default();
        np.push(RuleCmd::new(
            IpFamily::V4,
            5,
            &["-t", "nat", "-N", "TS_PEP"],
            StepPolicy::IgnoreIfExists,
        ));
        assert!(
            execute_plan(
                &MockRunner::new(|_, _| err_out("Permission denied (you must be root)")),
                &np
            )
            .is_err()
        );
    }
    #[test]
    fn setup_verify_and_fail_open_rollback() {
        let cfg = Config {
            quic_block_enabled: false,
            dns_redirect_enabled: false,
            dest_require_public_global: false,
            ..Config::default()
        };
        let (nflx, env) = (NetflixCidrClassifier::default(), RulesEnv::default());
        let ok_mock = MockRunner::new(|_, a| match (a[4].as_str(), a[5].as_str()) {
            ("-D", _) => err_out("Bad rule"),
            ("-S", "TS_PEP") => ok_out("-N TS_PEP\n-A TS_PEP -j RETURN\n"),
            ("-S", "PREROUTING") => ok_out(
                "-P PREROUTING ACCEPT\n-A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP\n",
            ),
            _ => ok_out(""),
        });
        assert!(setup_rules(&ok_mock, &cfg, &nflx, &env).unwrap().executed >= 10);
        let fail_setup = MockRunner::new(|_, a| {
            if a[4] == "-D" {
                return err_out("Bad rule");
            }
            if a.iter().any(|s| s == "DNAT") {
                return err_out("DNAT target missing");
            }
            ok_out("")
        });
        let e1 = setup_rules(&fail_setup, &cfg, &nflx, &env)
            .unwrap_err()
            .to_string();
        assert!(e1.contains("DNAT target missing") && e1.contains("fail-open rollback=ok"));
        assert!(
            fail_setup
                .calls()
                .iter()
                .any(|(_, a)| a[4] == "-X" && a[5] == "TS_PEP")
        );
        let fail_verify = MockRunner::new(|_, a| match (a[4].as_str(), a[5].as_str()) {
            ("-D", _) => err_out("Bad rule"),
            ("-S", "TS_PEP") => ok_out("-N TS_PEP\n"),
            ("-S", "PREROUTING") => ok_out("-P PREROUTING ACCEPT\n"),
            _ => ok_out(""),
        });
        let e2 = setup_rules(&fail_verify, &cfg, &nflx, &env)
            .unwrap_err()
            .to_string();
        assert!(e2.contains("verify failed") && e2.contains("fail-open rollback=ok"));
        assert!(
            fail_verify
                .calls()
                .iter()
                .any(|(_, a)| a[4] == "-X" && a[5] == "TS_PEP")
        );
    }
    #[test]
    fn status_parses_spec_jumps_and_verbose_counters() {
        let pre = "-P PREROUTING ACCEPT\n-A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp -j TS_PEP\n\
                   -A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p udp --dport 53 -j TS_PEP_DNS\n\
                   -A PREROUTING -i tailscale0 -s 100.64.0.0/10 -p tcp --dport 53 -j TS_PEP_DNS\n";
        assert_eq!(
            (
                count_chain_jumps(pre, "TS_PEP"),
                count_chain_jumps(pre, "TS_PEP_DNS"),
                count_chain_jumps(pre, "TS_PEP_QUIC")
            ),
            (1, 2, 0)
        );
        let lv4 = "Chain TS_PEP (1 references)\n pkts bytes target prot opt in out source destination\n\
                   12 720 RETURN all -- * * !100.64.0.0/10 0.0.0.0/0\n\
                   99 5940 DNAT tcp -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 to:100.64.0.1:12345\n";
        let lv6 = "Chain TS_PEP (1 references)\n pkts bytes target prot in out source destination\n\
                   7 420 DNAT tcp * * ::/0 ::/0 tcp dpt:443 to:[fd7a:115c:a1e0::84]:12345\n";
        assert_eq!(
            (
                parse_verbose_counters(lv4).len(),
                parse_verbose_counters(lv6)[0].bytes
            ),
            (2, 420)
        );
        let mock = MockRunner::new(|_, a| match (a[4].as_str(), a[5].as_str()) {
            ("-S", "PREROUTING") => ok_out(pre),
            ("-S", "FORWARD") => ok_out("-P FORWARD ACCEPT\n"),
            ("-S", "TS_PEP") => ok_out("-N TS_PEP\n-A TS_PEP -p tcp --dport 443 -j DNAT\n"),
            ("-L", "TS_PEP") => ok_out(lv4),
            _ => err_out("No chain/target/match by that name."),
        });
        let st = query_status(&mock, &Config::default()).unwrap();
        assert!(st.has_any_active() && st.chains.len() == 3);
        assert_eq!(
            (
                st.chains[0].exists,
                st.chains[0].jump_count,
                st.chains[0].counters.len()
            ),
            (true, 1, 2)
        );
        assert_eq!(
            (
                st.chains[1].exists,
                st.chains[1].jump_count,
                st.chains[2].exists,
                st.chains[2].jump_count
            ),
            (false, 0, false, 2)
        );
        let txt = st.render();
        assert!(
            txt.contains("[iptables nat TS_PEP] exists=true jumps=1 rules=2")
                && txt.contains("pkts=99 bytes=5940 target=DNAT")
        );
    }
}
