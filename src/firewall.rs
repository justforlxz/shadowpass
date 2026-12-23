use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{builtin_exclude_cidrs, Config, PriorityConfig, MANAGED_COMMENT};
use crate::platform::linux::SELF_MARK;

pub const MIN_ALLOWED_PRIORITY_EXCLUSIVE: i32 = -150;
pub const MAX_ALLOWED_PRIORITY_EXCLUSIVE: i32 = 0;
pub const PREFERRED_PRIORITY: i32 = -100;

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error("failed to run nft: {0}")]
    NftExec(String),
    #[error("nft command failed (exit {code}): {stderr}")]
    NftFailed { code: i32, stderr: String },
    #[error("nft ruleset JSON invalid: {0}")]
    BadRulesetJson(String),
    #[error("table `{table}` already exists and is not owned by shadowpass (comment={comment:?})")]
    TableNotOwned {
        table: String,
        comment: Option<String>,
    },
    #[error("unsafe output chain priority {requested}: occupied={occupied:?}, mihomo={mihomo:?}")]
    UnsafePriority {
        requested: i32,
        occupied: Vec<i32>,
        mihomo: Option<i32>,
    },
    #[error("no safe output chain priority available: occupied={occupied:?}, mihomo={mihomo:?}")]
    NoSafePriority {
        occupied: Vec<i32>,
        mihomo: Option<i32>,
    },
    #[error("read-back verification failed: {0}")]
    ReadBack(String),
}

#[derive(Debug, Clone)]
pub struct FirewallSpec {
    pub table: String,
    pub chain: String,
    pub listen_v4: SocketAddr,
    pub listen_v6: SocketAddr,
    pub listen_port: u16,
    pub upstream: SocketAddr,
    pub capture_ports: Vec<u16>,
    pub capture_cidrs: Vec<IpNet>,
    pub exclude_uids: Vec<u32>,
    pub exclude_cidrs: Vec<IpNet>,
    pub exclude_ports: Vec<u16>,
}

impl FirewallSpec {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            table: cfg.firewall.table.clone(),
            chain: cfg.firewall.chain.clone(),
            listen_v4: cfg.listener.address,
            listen_v6: cfg.effective_v6_listener(),
            listen_port: cfg.listener.address.port(),
            upstream: cfg.upstream.address,
            capture_ports: cfg.firewall.capture_ports.clone(),
            capture_cidrs: cfg.firewall.capture_cidrs.clone(),
            exclude_uids: cfg.firewall.exclude_uids.clone(),
            exclude_cidrs: cfg.firewall.exclude_cidrs.clone(),
            exclude_ports: cfg.firewall.exclude_ports.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TableRef {
    pub family: String,
    pub name: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaseChainInfo {
    pub family: String,
    pub table: String,
    pub name: String,
    pub hook: String,
    pub prio: i32,
    pub is_mihomo: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RulesetSnapshot {
    pub tables: Vec<TableRef>,
    pub output_chains: Vec<BaseChainInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyInfo {
    pub nat_output_has_rules: bool,
    pub mihomo_in_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum TableOwnership {
    Missing,
    Owned,
    Foreign,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallCheck {
    pub table: String,
    pub ownership: TableOwnership,
    pub comment: Option<String>,
    pub planned_priority: Option<i32>,
    pub priority_error: Option<String>,
    pub occupied_output_priorities: Vec<i32>,
    pub mihomo_output_priority: Option<i32>,
    pub output_chains: Vec<BaseChainInfo>,
    pub legacy_nat_output_has_rules: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub table: String,
    pub priority: i32,
    pub replaced_existing: bool,
    pub script: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoveReport {
    pub table: String,
    pub removed: bool,
}

fn run_capture(
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<(i32, String, String), FirewallError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| FirewallError::NftExec(format!("{program}: {e}")))?;
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(input.as_bytes())
                .map_err(|e| FirewallError::NftExec(format!("stdin: {e}")))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| FirewallError::NftExec(format!("{program}: {e}")))?;
    let code = out.status.code().unwrap_or(-1);
    Ok((
        code,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub fn list_ruleset_json() -> Result<String, FirewallError> {
    let (code, stdout, stderr) = run_capture("nft", &["-j", "list", "ruleset"], None)?;
    if code != 0 {
        return Err(FirewallError::NftFailed { code, stderr });
    }
    Ok(stdout)
}

fn is_mihomo_name(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("mihomo") || l.contains("clash")
}

pub fn parse_ruleset_json(text: &str) -> Result<RulesetSnapshot, FirewallError> {
    let root: serde_json::Value =
        serde_json::from_str(text).map_err(|e| FirewallError::BadRulesetJson(e.to_string()))?;
    let items = root
        .get("nftables")
        .and_then(|v| v.as_array())
        .ok_or_else(|| FirewallError::BadRulesetJson("missing nftables array".to_string()))?;

    let mut snap = RulesetSnapshot::default();
    for item in items {
        if let Some(t) = item.get("table") {
            let family = t
                .get("family")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = t
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if family.is_empty() || name.is_empty() {
                continue;
            }
            let comment = t
                .get("comment")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            snap.tables.push(TableRef {
                family,
                name,
                comment,
            });
        } else if let Some(c) = item.get("chain") {
            let hook = c.get("hook").and_then(|v| v.as_str());
            let prio = c.get("prio").and_then(|v| v.as_i64());
            let (Some(hook), Some(prio)) = (hook, prio) else {
                continue;
            };
            let family = c
                .get("family")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let table = c
                .get("table")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = c
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let table_comment = snap
                .tables
                .iter()
                .find(|t| t.family == family && t.name == table)
                .and_then(|t| t.comment.as_deref())
                .unwrap_or("");
            let is_mihomo =
                is_mihomo_name(&table) || is_mihomo_name(&name) || is_mihomo_name(table_comment);
            let prio = i32::try_from(prio).map_err(|_| {
                FirewallError::BadRulesetJson("priority out of i32 range".to_string())
            })?;
            snap.output_chains.push(BaseChainInfo {
                family,
                table,
                name,
                hook: hook.to_string(),
                prio,
                is_mihomo,
            });
        }
    }
    Ok(snap)
}

pub fn parse_legacy_save_output(text: &str) -> LegacyInfo {
    let mut info = LegacyInfo::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-A OUTPUT") {
            info.nat_output_has_rules = true;
            if is_mihomo_name(line) {
                info.mihomo_in_output = true;
            }
        }
    }
    info
}

fn probe_legacy_family(binary: &str) -> LegacyInfo {
    match run_capture(binary, &["-t", "nat", "-S"], None) {
        Ok((0, stdout, _)) => parse_legacy_save_output(&stdout),
        _ => LegacyInfo::default(),
    }
}

pub fn probe_legacy() -> LegacyInfo {
    let v4 = probe_legacy_family("iptables-legacy");
    let v6 = probe_legacy_family("ip6tables-legacy");
    LegacyInfo {
        nat_output_has_rules: v4.nat_output_has_rules || v6.nat_output_has_rules,
        mihomo_in_output: v4.mihomo_in_output || v6.mihomo_in_output,
    }
}

pub fn output_priorities(snap: &RulesetSnapshot, legacy: &LegacyInfo) -> (Vec<i32>, Option<i32>) {
    output_priorities_ignoring(snap, legacy, None)
}

pub fn output_priorities_ignoring(
    snap: &RulesetSnapshot,
    legacy: &LegacyInfo,
    ignore_owned_table: Option<&str>,
) -> (Vec<i32>, Option<i32>) {
    let is_ignored = |c: &BaseChainInfo| {
        ignore_owned_table
            .map(|t| c.family == "inet" && c.table == t)
            .unwrap_or(false)
    };
    let mut occupied: HashSet<i32> = snap
        .output_chains
        .iter()
        .filter(|c| c.hook == "output" && !is_ignored(c))
        .map(|c| c.prio)
        .collect();
    if legacy.nat_output_has_rules {
        occupied.insert(-100);
    }
    let mut mihomo: Option<i32> = None;
    for c in snap
        .output_chains
        .iter()
        .filter(|c| c.hook == "output" && !is_ignored(c))
    {
        if c.is_mihomo {
            mihomo = Some(match mihomo {
                Some(cur) => cur.min(c.prio),
                None => c.prio,
            });
        }
    }
    if legacy.mihomo_in_output {
        mihomo = Some(match mihomo {
            Some(cur) => cur.min(-100),
            None => -100,
        });
    }
    let mut occupied_vec: Vec<i32> = occupied.into_iter().collect();
    occupied_vec.sort_unstable();
    (occupied_vec, mihomo)
}

pub fn priority_is_safe(candidate: i32, occupied: &[i32], mihomo: Option<i32>) -> bool {
    candidate > MIN_ALLOWED_PRIORITY_EXCLUSIVE
        && candidate < MAX_ALLOWED_PRIORITY_EXCLUSIVE
        && !occupied.contains(&candidate)
        && mihomo.map(|m| candidate < m).unwrap_or(true)
}

pub fn resolve_priority(
    requested: &PriorityConfig,
    occupied: &[i32],
    mihomo: Option<i32>,
) -> Result<i32, FirewallError> {
    match requested {
        PriorityConfig::Fixed(p) => {
            if priority_is_safe(*p, occupied, mihomo) {
                Ok(*p)
            } else {
                Err(FirewallError::UnsafePriority {
                    requested: *p,
                    occupied: occupied.to_vec(),
                    mihomo,
                })
            }
        }
        PriorityConfig::Named(_) => {
            let mut candidates = vec![PREFERRED_PRIORITY];
            for d in 1..=149 {
                candidates.push(PREFERRED_PRIORITY - d);
                candidates.push(PREFERRED_PRIORITY + d);
            }
            for c in candidates {
                if priority_is_safe(c, occupied, mihomo) {
                    return Ok(c);
                }
            }
            Err(FirewallError::NoSafePriority {
                occupied: occupied.to_vec(),
                mihomo,
            })
        }
    }
}

pub fn table_ownership(snap: &RulesetSnapshot, table: &str) -> (TableOwnership, Option<String>) {
    let found = snap
        .tables
        .iter()
        .find(|t| t.family == "inet" && t.name == table);
    match found {
        None => (TableOwnership::Missing, None),
        Some(t) => {
            if t.comment.as_deref() == Some(MANAGED_COMMENT) {
                (TableOwnership::Owned, t.comment.clone())
            } else {
                (TableOwnership::Foreign, t.comment.clone())
            }
        }
    }
}

fn ip_rule_prefix(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ip daddr",
        IpAddr::V6(_) => "ip6 daddr",
    }
}

pub fn gen_ruleset(spec: &FirewallSpec, priority: i32, replace_existing: bool) -> String {
    let mut s = String::new();
    if replace_existing {
        s.push_str(&format!("delete table inet {}\n", spec.table));
    }
    s.push_str(&format!(
        "add table inet {} {{ comment \"{}\"; }}\n",
        spec.table, MANAGED_COMMENT
    ));
    s.push_str(&format!(
        "add chain inet {} {} {{ type nat hook output priority {}; policy accept; }}\n",
        spec.table, spec.chain, priority
    ));

    let mut line = |body: String| {
        s.push_str(&format!(
            "add rule inet {} {} {}\n",
            spec.table, spec.chain, body
        ));
    };

    line(format!("meta mark 0x{:x} counter return", SELF_MARK));
    let mut uids = spec.exclude_uids.clone();
    uids.sort_unstable();
    uids.dedup();
    for uid in uids {
        line(format!("meta skuid {uid} counter return"));
    }

    let mut excludes: Vec<IpNet> = builtin_exclude_cidrs();
    excludes.extend(spec.exclude_cidrs.iter().copied());
    let mut seen = HashSet::new();
    for cidr in excludes {
        if !seen.insert(cidr) {
            continue;
        }
        line(format!(
            "{} {} counter return",
            ip_rule_prefix(cidr.addr()),
            cidr
        ));
    }

    let mut port_excludes: Vec<u16> = Vec::new();
    port_excludes.push(spec.listen_port);
    port_excludes.push(spec.upstream.port());
    port_excludes.extend(spec.exclude_ports.iter().copied());
    port_excludes.sort_unstable();
    port_excludes.dedup();
    for port in port_excludes {
        line(format!("tcp dport {port} counter return"));
    }

    line(format!(
        "{} {} tcp dport {} counter return",
        ip_rule_prefix(spec.listen_v4.ip()),
        spec.listen_v4.ip(),
        spec.listen_v4.port()
    ));
    line(format!(
        "{} {} tcp dport {} counter return",
        ip_rule_prefix(spec.listen_v6.ip()),
        spec.listen_v6.ip(),
        spec.listen_v6.port()
    ));
    line(format!(
        "{} {} tcp dport {} counter return",
        ip_rule_prefix(spec.upstream.ip()),
        spec.upstream.ip(),
        spec.upstream.port()
    ));

    let mut capture_ports = spec.capture_ports.clone();
    capture_ports.sort_unstable();
    capture_ports.dedup();
    if spec.capture_cidrs.is_empty() {
        for port in &capture_ports {
            line(format!(
                "tcp dport {} counter redirect to :{} comment \"capture\"",
                port, spec.listen_port
            ));
        }
    } else {
        let mut cidrs: Vec<IpNet> = spec.capture_cidrs.clone();
        cidrs.sort_by_key(|c| c.to_string());
        cidrs.dedup();
        for cidr in &cidrs {
            for port in &capture_ports {
                line(format!(
                    "{} {} tcp dport {} counter redirect to :{} comment \"capture\"",
                    ip_rule_prefix(cidr.addr()),
                    cidr,
                    port,
                    spec.listen_port
                ));
            }
        }
    }
    s
}

fn apply_script(script: &str, context: &str) -> Result<(), FirewallError> {
    let (code, _stdout, stderr) = run_capture("nft", &["-f", "-"], Some(script))?;
    if code != 0 {
        return Err(FirewallError::NftFailed {
            code,
            stderr: format!("{context}: {}", stderr.trim()),
        });
    }
    Ok(())
}

fn verify_after_install(spec: &FirewallSpec, priority: i32) -> Result<(), FirewallError> {
    let json = list_ruleset_json()?;
    let snap = parse_ruleset_json(&json)?;
    let (ownership, comment) = table_ownership(&snap, &spec.table);
    if ownership != TableOwnership::Owned {
        return Err(FirewallError::ReadBack(format!(
            "table {} ownership is {ownership:?} (comment={comment:?})",
            spec.table
        )));
    }
    let chain = snap.output_chains.iter().find(|c| {
        c.family == "inet" && c.table == spec.table && c.name == spec.chain && c.hook == "output"
    });
    match chain {
        Some(c) if c.prio == priority => Ok(()),
        Some(c) => Err(FirewallError::ReadBack(format!(
            "chain {} has priority {}, expected {priority}",
            spec.chain, c.prio
        ))),
        None => Err(FirewallError::ReadBack(format!(
            "chain {} not found in table {} after install",
            spec.chain, spec.table
        ))),
    }
}

pub fn probe_state() -> Result<(RulesetSnapshot, LegacyInfo), FirewallError> {
    let json = list_ruleset_json()?;
    let snap = parse_ruleset_json(&json)?;
    let legacy = probe_legacy();
    Ok((snap, legacy))
}

pub fn check_firewall(
    spec: &FirewallSpec,
    requested: &PriorityConfig,
) -> Result<FirewallCheck, FirewallError> {
    let (snap, legacy) = probe_state()?;
    let (ownership, comment) = table_ownership(&snap, &spec.table);
    let ignore_owned = if ownership == TableOwnership::Owned {
        Some(spec.table.as_str())
    } else {
        None
    };
    let (occupied, mihomo) = output_priorities_ignoring(&snap, &legacy, ignore_owned);
    let plan = resolve_priority(requested, &occupied, mihomo);
    Ok(FirewallCheck {
        table: spec.table.clone(),
        ownership,
        comment,
        planned_priority: plan.as_ref().ok().copied(),
        priority_error: plan.err().map(|e| e.to_string()),
        occupied_output_priorities: occupied,
        mihomo_output_priority: mihomo,
        output_chains: snap
            .output_chains
            .iter()
            .filter(|c| c.hook == "output")
            .cloned()
            .collect(),
        legacy_nat_output_has_rules: legacy.nat_output_has_rules,
    })
}

pub fn install_firewall(
    spec: &FirewallSpec,
    requested: &PriorityConfig,
) -> Result<InstallReport, FirewallError> {
    let (snap, legacy) = probe_state()?;
    let (ownership, comment) = table_ownership(&snap, &spec.table);
    if ownership == TableOwnership::Foreign {
        return Err(FirewallError::TableNotOwned {
            table: spec.table.clone(),
            comment,
        });
    }
    let ignore_owned = if ownership == TableOwnership::Owned {
        Some(spec.table.as_str())
    } else {
        None
    };
    let (occupied, mihomo) = output_priorities_ignoring(&snap, &legacy, ignore_owned);
    let priority = resolve_priority(requested, &occupied, mihomo)?;
    let replace_existing = ownership == TableOwnership::Owned;
    let script = gen_ruleset(spec, priority, replace_existing);
    apply_script(&script, "install")?;
    verify_after_install(spec, priority)?;
    Ok(InstallReport {
        table: spec.table.clone(),
        priority,
        replaced_existing: replace_existing,
        script,
    })
}

pub fn remove_firewall(table: &str) -> Result<RemoveReport, FirewallError> {
    let json = list_ruleset_json()?;
    let snap = parse_ruleset_json(&json)?;
    let (ownership, comment) = table_ownership(&snap, table);
    match ownership {
        TableOwnership::Missing => Ok(RemoveReport {
            table: table.to_string(),
            removed: false,
        }),
        TableOwnership::Foreign => Err(FirewallError::TableNotOwned {
            table: table.to_string(),
            comment,
        }),
        TableOwnership::Owned => {
            let (code, _stdout, stderr) =
                run_capture("nft", &["delete", "table", "inet", table], None)?;
            if code != 0 {
                return Err(FirewallError::NftFailed { code, stderr });
            }
            let json = list_ruleset_json()?;
            let snap = parse_ruleset_json(&json)?;
            let (after, _) = table_ownership(&snap, table);
            if after != TableOwnership::Missing {
                return Err(FirewallError::ReadBack(format!(
                    "table {table} still present after delete"
                )));
            }
            Ok(RemoveReport {
                table: table.to_string(),
                removed: true,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PRIORITY_AUTO;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn spec() -> FirewallSpec {
        FirewallSpec {
            table: "shadowpass".into(),
            chain: "output".into(),
            listen_v4: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17890),
            listen_v6: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 17890),
            listen_port: 17890,
            upstream: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17891),
            capture_ports: vec![8080, 443],
            capture_cidrs: vec![],
            exclude_uids: vec![1000],
            exclude_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            exclude_ports: vec![5353],
        }
    }

    const SAMPLE_JSON: &str = r#"{
      "nftables": [
        {"metainfo": {"version": "1.1.3"}},
        {"table": {"family": "inet", "name": "shadowpass", "handle": 1, "comment": "managed-by=shadowpass"}},
        {"table": {"family": "ip", "name": "mangle", "handle": 2}},
        {"table": {"family": "inet", "name": "mihomo", "handle": 3, "comment": "mihomo"}},
        {"chain": {"family": "inet", "table": "shadowpass", "name": "output", "handle": 1, "type": "nat", "hook": "output", "prio": -100, "policy": "accept"}},
        {"chain": {"family": "ip", "table": "mangle", "name": "OUTPUT", "handle": 1, "type": "route", "hook": "output", "prio": -150, "policy": "accept"}},
        {"chain": {"family": "inet", "table": "mihomo", "name": "base-output", "handle": 1, "type": "nat", "hook": "output", "prio": -110, "policy": "accept"}},
        {"chain": {"family": "ip", "table": "filter", "name": "OUTPUT", "handle": 1, "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}}
      ]
    }"#;

    #[test]
    fn parses_table_comment_and_output_chains() {
        let snap = parse_ruleset_json(SAMPLE_JSON).unwrap();
        assert_eq!(snap.tables.len(), 3);
        assert_eq!(
            table_ownership(&snap, "shadowpass").0,
            TableOwnership::Owned
        );
        assert_eq!(table_ownership(&snap, "missing").0, TableOwnership::Missing);
        assert_eq!(snap.output_chains.len(), 4);
    }

    #[test]
    fn detects_foreign_table_without_comment() {
        let json = r#"{"nftables":[{"table":{"family":"inet","name":"shadowpass","handle":1}}]}"#;
        let snap = parse_ruleset_json(json).unwrap();
        let (state, comment) = table_ownership(&snap, "shadowpass");
        assert_eq!(state, TableOwnership::Foreign);
        assert_eq!(comment, None);
    }

    #[test]
    fn rejects_bad_json() {
        assert!(matches!(
            parse_ruleset_json("not json"),
            Err(FirewallError::BadRulesetJson(_))
        ));
        assert!(matches!(
            parse_ruleset_json("{}"),
            Err(FirewallError::BadRulesetJson(_))
        ));
    }

    #[test]
    fn occupied_priorities_and_mihomo() {
        let snap = parse_ruleset_json(SAMPLE_JSON).unwrap();
        let legacy = LegacyInfo::default();
        let (occupied, mihomo) = output_priorities(&snap, &legacy);
        assert_eq!(occupied, vec![-150, -110, -100, 0]);
        assert_eq!(mihomo, Some(-110));
    }

    #[test]
    fn legacy_output_rules_mark_100_and_mihomo() {
        let info = parse_legacy_save_output("-P OUTPUT ACCEPT\n-A OUTPUT -j mihomo-chain\n");
        assert!(info.nat_output_has_rules);
        assert!(info.mihomo_in_output);
        let snap = RulesetSnapshot::default();
        let (occupied, mihomo) = output_priorities(&snap, &info);
        assert_eq!(occupied, vec![-100]);
        assert_eq!(mihomo, Some(-100));
    }

    #[test]
    fn owned_table_priority_does_not_block_reinstall() {
        let snap = parse_ruleset_json(SAMPLE_JSON).unwrap();
        let legacy = LegacyInfo::default();
        let (occupied, mihomo) = output_priorities_ignoring(&snap, &legacy, Some("shadowpass"));
        assert_eq!(occupied, vec![-150, -110, 0]);
        assert_eq!(mihomo, Some(-110));
        let p = resolve_priority(
            &PriorityConfig::Named(PRIORITY_AUTO.into()),
            &occupied,
            mihomo,
        )
        .unwrap();
        assert!(p < -110 && p > -150);
    }

    #[test]
    fn auto_priority_prefers_minus_100() {
        let p = resolve_priority(
            &PriorityConfig::Named(PRIORITY_AUTO.into()),
            &[-150, 0],
            None,
        )
        .unwrap();
        assert_eq!(p, PREFERRED_PRIORITY);
    }

    #[test]
    fn auto_priority_skips_occupied_and_stays_after_minus_150() {
        let occupied = vec![-150, -100, -101, -102];
        let p = resolve_priority(
            &PriorityConfig::Named(PRIORITY_AUTO.into()),
            &occupied,
            None,
        )
        .unwrap();
        assert_eq!(p, -99);
        assert!(!occupied.contains(&p));
        assert!(p > -150 && p < 0);
    }

    #[test]
    fn auto_priority_must_be_earlier_than_mihomo() {
        let occupied = vec![-100, -150];
        let p = resolve_priority(
            &PriorityConfig::Named(PRIORITY_AUTO.into()),
            &occupied,
            Some(-110),
        )
        .unwrap();
        assert!(p < -110 && p > -150);
    }

    #[test]
    fn auto_priority_fails_when_no_safe_value() {
        let occupied: Vec<i32> = (-149..0).collect();
        let err = resolve_priority(
            &PriorityConfig::Named(PRIORITY_AUTO.into()),
            &occupied,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::NoSafePriority { .. }));
    }

    #[test]
    fn fixed_priority_validation() {
        assert_eq!(
            resolve_priority(&PriorityConfig::Fixed(-120), &[-100], None).unwrap(),
            -120
        );
        for bad in [-150, 0, -200, 5, -100] {
            let err = resolve_priority(&PriorityConfig::Fixed(bad), &[-100], None).unwrap_err();
            assert!(
                matches!(err, FirewallError::UnsafePriority { .. }),
                "bad={bad}"
            );
        }
        assert_eq!(
            resolve_priority(&PriorityConfig::Fixed(-115), &[], Some(-110)).unwrap(),
            -115
        );
        let err = resolve_priority(&PriorityConfig::Fixed(-105), &[], Some(-110)).unwrap_err();
        assert!(matches!(err, FirewallError::UnsafePriority { .. }));
    }

    #[test]
    fn generated_ruleset_contains_anti_loop_exclusions_and_capture() {
        let script = gen_ruleset(&spec(), -100, false);
        assert!(script.contains("add table inet shadowpass { comment \"managed-by=shadowpass\"; }"));
        assert!(script.contains("add chain inet shadowpass output { type nat hook output priority -100; policy accept; }"));
        assert!(script.contains("meta mark 0x5350 counter return"));
        assert!(script.contains("meta skuid 1000 counter return"));
        assert!(script.contains("ip daddr 127.0.0.0/8 counter return"));
        assert!(script.contains("ip6 daddr ::1/128 counter return"));
        assert!(script.contains("ip daddr 192.0.2.0/24 counter return"));
        assert!(script.contains("ip daddr 198.18.0.0/15 counter return"));
        assert!(script.contains("ip daddr 100.64.0.0/10 counter return"));
        assert!(script.contains("tcp dport 17890 counter return"));
        assert!(script.contains("tcp dport 17891 counter return"));
        assert!(script.contains("tcp dport 5353 counter return"));
        assert!(script.contains("ip daddr 127.0.0.1 tcp dport 17890 counter return"));
        assert!(script.contains("ip6 daddr ::1 tcp dport 17890 counter return"));
        assert!(script.contains("ip daddr 127.0.0.1 tcp dport 17891 counter return"));
        assert!(script.contains("tcp dport 443 counter redirect to :17890 comment \"capture\""));
        assert!(script.contains("tcp dport 8080 counter redirect to :17890 comment \"capture\""));
        // Capture rules must be last, after all bypass rules.
        let mark_pos = script.find("meta mark 0x5350").unwrap();
        let capture_pos = script.find("redirect to :17890").unwrap();
        assert!(mark_pos < capture_pos);
        assert!(!script.contains("dividend"));
    }

    #[test]
    fn generated_ruleset_replace_starts_with_delete_and_scopes_cidrs() {
        let mut s = spec();
        s.capture_cidrs = vec![
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let script = gen_ruleset(&s, -120, true);
        assert!(script.starts_with("delete table inet shadowpass\n"));
        assert!(script.contains("ip daddr 192.0.2.0/24 tcp dport 8080 counter redirect to :17890"));
        assert!(script.contains("ip6 daddr 2001:db8::/32 tcp dport 443 counter redirect to :17890"));
        assert!(!script.contains("flush ruleset"));
    }

    #[test]
    fn spec_from_config_matches_config() {
        let cfg = Config::from_toml(
            r#"
[listener]
address = "127.0.0.1:17890"
[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 3000
[firewall]
enabled = true
capture_ports = [8080]
[probe]
connect_timeout_ms = 3000
client_hello_timeout_ms = 1500
max_client_hello_bytes = 65536
server_first_byte_timeout_ms = 2000
[cache]
enabled = true
max_entries = 100
reset_ttl_seconds = 300
timeout_ttl_seconds = 30
[logging]
level = "info"
"#,
        )
        .unwrap();
        let s = FirewallSpec::from_config(&cfg);
        assert_eq!(s.table, "shadowpass");
        assert_eq!(s.capture_ports, vec![8080]);
        assert_eq!(s.listen_v4.port(), 17890);
    }
}
