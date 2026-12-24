use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{
    builtin_exclude_cidrs, Config, GatewayConfig, PriorityConfig, MANAGED_COMMENT,
};
use crate::platform::linux::SELF_MARK;

pub const KERNEL_NAT_PRIORITY_FLOOR_EXCLUSIVE: i32 = -200;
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
    #[error("unsafe output chain priority {requested} (must be > lower bound {lower_bound}, < 0, unoccupied, and earlier than mihomo): occupied={occupied:?}, mihomo={mihomo:?}")]
    UnsafePriority {
        requested: i32,
        lower_bound: i32,
        occupied: Vec<i32>,
        mihomo: Option<i32>,
    },
    #[error("no safe output chain priority available (must be > lower bound {lower_bound}, < 0, unoccupied, and earlier than mihomo): occupied={occupied:?}, mihomo={mihomo:?}")]
    NoSafePriority {
        lower_bound: i32,
        occupied: Vec<i32>,
        mihomo: Option<i32>,
    },
    #[error("read-back verification failed: {0}")]
    ReadBack(String),
    #[error("table {table} structure does not match shadowpass ownership: {detail}")]
    StructureMismatch { table: String, detail: String },
}

#[derive(Debug, Clone)]
pub struct FirewallSpec {
    pub gateway: Option<GatewayConfig>,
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
            gateway: cfg.gateway.clone(),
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
    pub chain_type: Option<String>,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainDetail {
    pub family: String,
    pub table: String,
    pub name: String,
    pub chain_type: Option<String>,
    pub hook: Option<String>,
    pub prio: Option<i32>,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum RuleDescriptor {
    OtherInterfaceReturn(String),
    NonIpv4Return,
    OutsideSourceReturn(ipnet::Ipv4Net),
    LocalReturn,
    MarkReturn(u32),
    UidReturn(u32),
    DaddrReturn(String),
    DportReturn(u16),
    AddrPortReturn {
        addr: String,
        port: u16,
    },
    Redirect {
        addr: Option<String>,
        port: u16,
        to_port: u16,
        comment: Option<String>,
    },
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleInfo {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub descriptor: RuleDescriptor,
}

#[derive(Debug, Clone, Default)]
pub struct RulesetSnapshot {
    pub tables: Vec<TableRef>,
    pub all_chains: Vec<ChainDetail>,
    pub output_chains: Vec<BaseChainInfo>,
    pub rules: Vec<RuleInfo>,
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
    pub structure_error: Option<String>,
    pub priority_lower_bound_scope: String,
    pub priority_lower_bound: i32,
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
            if family.is_empty() || table.is_empty() || name.is_empty() {
                continue;
            }
            let chain_type = c
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let hook = c
                .get("hook")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let prio = match c.get("prio").and_then(|v| v.as_i64()) {
                Some(raw) => Some(i32::try_from(raw).map_err(|_| {
                    FirewallError::BadRulesetJson("priority out of i32 range".to_string())
                })?),
                None => None,
            };
            let policy = c
                .get("policy")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            snap.all_chains.push(ChainDetail {
                family: family.clone(),
                table: table.clone(),
                name: name.clone(),
                chain_type: chain_type.clone(),
                hook: hook.clone(),
                prio,
                policy: policy.clone(),
            });
            if let (Some(hook), Some(prio)) = (hook, prio) {
                let table_comment = snap
                    .tables
                    .iter()
                    .find(|t| t.family == family && t.name == table)
                    .and_then(|t| t.comment.as_deref())
                    .unwrap_or("");
                let is_mihomo = is_mihomo_name(&table)
                    || is_mihomo_name(&name)
                    || is_mihomo_name(table_comment);
                snap.output_chains.push(BaseChainInfo {
                    family,
                    table,
                    name,
                    hook,
                    prio,
                    is_mihomo,
                    chain_type,
                    policy,
                });
            }
        } else if let Some(r) = item.get("rule") {
            let family = r
                .get("family")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let table = r
                .get("table")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let chain = r
                .get("chain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if family.is_empty() || table.is_empty() || chain.is_empty() {
                continue;
            }
            let expr = r.get("expr").cloned().unwrap_or(serde_json::Value::Null);
            let comment = r.get("comment").and_then(|v| v.as_str());
            snap.rules.push(RuleInfo {
                family,
                table,
                chain,
                descriptor: descriptor_from_expr(&expr, comment),
            });
        }
    }
    Ok(snap)
}

fn normalize_cidr_text(text: &str) -> String {
    if text.contains('/') {
        return text.to_string();
    }
    match text.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => format!("{addr}/32"),
        Ok(IpAddr::V6(addr)) => format!("{addr}/128"),
        Err(_) => text.to_string(),
    }
}

fn prefix_to_string(value: &serde_json::Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(normalize_cidr_text(text));
    }
    let prefix = value.get("prefix")?;
    let addr = prefix.get("addr")?.as_str()?;
    let len = prefix.get("len")?.as_u64()?;
    Some(normalize_cidr_text(&format!("{addr}/{len}")))
}

fn parse_net_text(text: &str) -> Option<IpNet> {
    match text.parse::<IpNet>() {
        Ok(net) => Some(net),
        Err(_) => text.parse::<IpAddr>().ok().map(IpNet::from),
    }
}

fn addr_text_eq(left: &str, right: &str) -> bool {
    match (parse_net_text(left), parse_net_text(right)) {
        (Some(a), Some(b)) => a == b,
        _ => left == right,
    }
}

fn descriptors_equivalent(expected: &RuleDescriptor, actual: &RuleDescriptor) -> bool {
    match (expected, actual) {
        (RuleDescriptor::DaddrReturn(e), RuleDescriptor::DaddrReturn(a)) => addr_text_eq(e, a),
        (
            RuleDescriptor::AddrPortReturn { addr: e, port: ep },
            RuleDescriptor::AddrPortReturn { addr: a, port: ap },
        ) => ep == ap && addr_text_eq(e, a),
        (
            RuleDescriptor::Redirect {
                addr: e,
                port: ep,
                to_port: et,
                comment: ec,
            },
            RuleDescriptor::Redirect {
                addr: a,
                port: ap,
                to_port: at,
                comment: ac,
            },
        ) => {
            ep == ap
                && et == at
                && ec == ac
                && match (e, a) {
                    (Some(e), Some(a)) => addr_text_eq(e, a),
                    (None, None) => true,
                    _ => false,
                }
        }
        (e, a) => e == a,
    }
}

fn gateway_guard(condition: &serde_json::Value) -> Option<RuleDescriptor> {
    let left = &condition["left"];
    let right = &condition["right"];
    match condition["op"].as_str()? {
        "!=" if left["meta"]["key"] == "iifname" => Some(RuleDescriptor::OtherInterfaceReturn(
            right.as_str()?.to_owned(),
        )),
        "!=" if left["meta"]["key"] == "nfproto" && (right == "ipv4" || right == 2) => {
            Some(RuleDescriptor::NonIpv4Return)
        }
        "!=" if left["payload"]["protocol"] == "ip" && left["payload"]["field"] == "saddr" => Some(
            RuleDescriptor::OutsideSourceReturn(prefix_to_string(right)?.parse().ok()?),
        ),
        "==" if left["fib"]["result"] == "type"
            && left["fib"]["flags"] == serde_json::json!(["daddr"])
            && (right == "local" || right == 2) =>
        {
            Some(RuleDescriptor::LocalReturn)
        }
        _ => None,
    }
}

fn descriptor_from_expr(expr: &serde_json::Value, comment: Option<&str>) -> RuleDescriptor {
    let mut mark: Option<u32> = None;
    let mut skuid: Option<u32> = None;
    let mut daddr: Option<String> = None;
    let mut dport: Option<u16> = None;
    let mut redirect: Option<u16> = None;
    let mut is_return = false;
    let mut other = false;
    let Some(items) = expr.as_array() else {
        return RuleDescriptor::Other(serde_json::to_string(expr).unwrap_or_default());
    };
    if let [condition, counter, verdict] = items.as_slice() {
        if counter.get("counter").is_some() && verdict.get("return").is_some() {
            if let Some(guard) = gateway_guard(&condition["match"]) {
                return guard;
            }
        }
    }
    for item in items {
        if item.get("counter").is_some() {
            continue;
        }
        if item.get("return").is_some() {
            is_return = true;
            continue;
        }
        if let Some(r) = item.get("redirect") {
            redirect = r
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok());
            continue;
        }
        let Some(m) = item.get("match") else {
            other = true;
            continue;
        };
        let op = m.get("op").and_then(|v| v.as_str()).unwrap_or("");
        let left = m.get("left");
        let right = m.get("right");
        if op != "==" || left.is_none() || right.is_none() {
            other = true;
            continue;
        }
        let left = left.unwrap_or(&serde_json::Value::Null);
        let right = right.unwrap_or(&serde_json::Value::Null);
        if let Some(meta) = left.get("meta") {
            let key = meta.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let number = right.as_u64().or_else(|| right.as_i64().map(|n| n as u64));
            match key {
                "mark" => match number.and_then(|n| u32::try_from(n).ok()) {
                    Some(n) => mark = Some(n),
                    None => other = true,
                },
                "skuid" => match number.and_then(|n| u32::try_from(n).ok()) {
                    Some(n) => skuid = Some(n),
                    None => other = true,
                },
                _ => other = true,
            }
            continue;
        }
        if let Some(payload) = left.get("payload") {
            let protocol = payload
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let field = payload.get("field").and_then(|v| v.as_str()).unwrap_or("");
            if field == "daddr" && matches!(protocol, "ip" | "ip6") {
                match prefix_to_string(right) {
                    Some(addr) => daddr = Some(addr),
                    None => other = true,
                }
                continue;
            }
            if field == "dport" && protocol == "tcp" {
                match right.as_u64().and_then(|n| u16::try_from(n).ok()) {
                    Some(port) => dport = Some(port),
                    None => other = true,
                }
                continue;
            }
        }
        other = true;
    }
    let raw = serde_json::to_string(expr).unwrap_or_default();
    if other {
        return RuleDescriptor::Other(raw);
    }
    if is_return && redirect.is_none() {
        return match (mark, skuid, daddr, dport) {
            (Some(m), None, None, None) => RuleDescriptor::MarkReturn(m),
            (None, Some(u), None, None) => RuleDescriptor::UidReturn(u),
            (None, None, Some(a), None) => RuleDescriptor::DaddrReturn(a),
            (None, None, None, Some(p)) => RuleDescriptor::DportReturn(p),
            (None, None, Some(a), Some(p)) => RuleDescriptor::AddrPortReturn { addr: a, port: p },
            _ => RuleDescriptor::Other(raw),
        };
    }
    if let Some(to_port) = redirect {
        if !is_return && mark.is_none() && skuid.is_none() && diport_valid(dport) {
            return RuleDescriptor::Redirect {
                addr: daddr,
                port: dport.unwrap_or(0),
                to_port,
                comment: comment.map(|s| s.to_string()),
            };
        }
    }
    RuleDescriptor::Other(raw)
}

fn diport_valid(port: Option<u16>) -> bool {
    port.is_some()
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

/// Raises the kernel nat floor only for negative-priority non-Mihomo output
/// `route` (mangle) chains, plus `-100` when legacy nat OUTPUT has rules.
/// Negative-priority non-route filter chains are intentionally not included.
pub fn priority_lower_bound_exclusive(
    snap: &RulesetSnapshot,
    legacy: &LegacyInfo,
    ignore_owned_table: Option<&str>,
) -> i32 {
    let is_ignored = |c: &BaseChainInfo| {
        ignore_owned_table
            .map(|t| c.family == "inet" && c.table == t)
            .unwrap_or(false)
    };
    let mut lower_bound = KERNEL_NAT_PRIORITY_FLOOR_EXCLUSIVE;
    for c in snap
        .output_chains
        .iter()
        .filter(|c| c.hook == "output" && !is_ignored(c) && !c.is_mihomo)
    {
        if c.chain_type.as_deref() == Some("route") && c.prio < 0 && c.prio > lower_bound {
            lower_bound = c.prio;
        }
    }
    if legacy.nat_output_has_rules && lower_bound < -100 {
        lower_bound = -100;
    }
    lower_bound
}

fn expected_owned_priority(
    snap: &RulesetSnapshot,
    legacy: &LegacyInfo,
    spec: &FirewallSpec,
    requested: &PriorityConfig,
) -> Result<i32, FirewallError> {
    let ignore_owned = Some(spec.table.as_str());
    let (occupied, mihomo) = output_priorities_ignoring(snap, legacy, ignore_owned);
    let lower_bound = priority_lower_bound_exclusive(snap, legacy, ignore_owned);
    resolve_priority(requested, &occupied, mihomo, lower_bound)
}

fn plan_install(
    snap: &RulesetSnapshot,
    legacy: &LegacyInfo,
    spec: &FirewallSpec,
    requested: &PriorityConfig,
    ownership: &TableOwnership,
) -> Result<(i32, bool), FirewallError> {
    let replace_existing = *ownership == TableOwnership::Owned;
    let priority = expected_owned_priority(snap, legacy, spec, requested)?;
    if replace_existing {
        validate_table_structure(snap, spec, priority)?;
    }
    Ok((priority, replace_existing))
}

pub fn priority_is_safe(
    candidate: i32,
    occupied: &[i32],
    mihomo: Option<i32>,
    lower_bound: i32,
) -> bool {
    candidate > lower_bound
        && candidate < MAX_ALLOWED_PRIORITY_EXCLUSIVE
        && !occupied.contains(&candidate)
        && mihomo.map(|m| candidate < m).unwrap_or(true)
}

pub fn resolve_priority(
    requested: &PriorityConfig,
    occupied: &[i32],
    mihomo: Option<i32>,
    lower_bound: i32,
) -> Result<i32, FirewallError> {
    match requested {
        PriorityConfig::Fixed(p) => {
            if priority_is_safe(*p, occupied, mihomo, lower_bound) {
                Ok(*p)
            } else {
                Err(FirewallError::UnsafePriority {
                    requested: *p,
                    lower_bound,
                    occupied: occupied.to_vec(),
                    mihomo,
                })
            }
        }
        PriorityConfig::Named(_) => {
            let mut candidates = vec![PREFERRED_PRIORITY];
            for d in 1..=199 {
                candidates.push(PREFERRED_PRIORITY - d);
                candidates.push(PREFERRED_PRIORITY + d);
            }
            for c in candidates {
                if priority_is_safe(c, occupied, mihomo, lower_bound) {
                    return Ok(c);
                }
            }
            Err(FirewallError::NoSafePriority {
                lower_bound,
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

pub fn expected_rules(spec: &FirewallSpec) -> Vec<RuleDescriptor> {
    let mut rules = vec![RuleDescriptor::MarkReturn(SELF_MARK)];
    let mut uids = spec.exclude_uids.clone();
    uids.sort_unstable();
    uids.dedup();
    for uid in uids {
        rules.push(RuleDescriptor::UidReturn(uid));
    }
    append_capture_rules(spec, &mut rules, None);
    rules
}

fn append_capture_rules(
    spec: &FirewallSpec,
    rules: &mut Vec<RuleDescriptor>,
    gateway: Option<&GatewayConfig>,
) {
    let ipv4_only = gateway.is_some();
    let to_port = gateway.map_or(spec.listen_port, |gateway| gateway.address.port());
    let mut excludes: Vec<IpNet> = builtin_exclude_cidrs();
    excludes.extend(spec.exclude_cidrs.iter().copied());
    let mut seen = HashSet::new();
    for cidr in excludes {
        if (ipv4_only && matches!(cidr, IpNet::V6(_))) || !seen.insert(cidr) {
            continue;
        }
        rules.push(RuleDescriptor::DaddrReturn(cidr.to_string()));
    }
    let mut port_excludes: Vec<u16> = Vec::new();
    port_excludes.push(spec.listen_port);
    port_excludes.push(to_port);
    port_excludes.push(spec.upstream.port());
    port_excludes.extend(spec.exclude_ports.iter().copied());
    port_excludes.sort_unstable();
    port_excludes.dedup();
    for port in port_excludes {
        rules.push(RuleDescriptor::DportReturn(port));
    }
    for endpoint in [spec.listen_v4, spec.listen_v6, spec.upstream] {
        if !ipv4_only || endpoint.is_ipv4() {
            rules.push(RuleDescriptor::AddrPortReturn {
                addr: endpoint.ip().to_string(),
                port: endpoint.port(),
            });
        }
    }
    let mut capture_ports = spec.capture_ports.clone();
    if let Some(gateway) = gateway {
        capture_ports.extend_from_slice(&gateway.connect_ports);
        capture_ports.extend_from_slice(&gateway.probe_ports);
    }
    capture_ports.sort_unstable();
    capture_ports.dedup();
    if spec.capture_cidrs.is_empty() {
        for port in &capture_ports {
            rules.push(RuleDescriptor::Redirect {
                addr: None,
                port: *port,
                to_port,
                comment: Some("capture".to_string()),
            });
        }
    } else {
        let mut cidrs: Vec<IpNet> = spec.capture_cidrs.clone();
        cidrs.sort_by_key(|c| c.to_string());
        cidrs.dedup();
        for cidr in &cidrs {
            if ipv4_only && matches!(cidr, IpNet::V6(_)) {
                continue;
            }
            for port in &capture_ports {
                rules.push(RuleDescriptor::Redirect {
                    addr: Some(cidr.to_string()),
                    port: *port,
                    to_port,
                    comment: Some("capture".to_string()),
                });
            }
        }
    }
}

struct ChainPlan<'a> {
    name: &'a str,
    hook: &'static str,
    priority: i32,
    rules: Vec<RuleDescriptor>,
}

fn chain_plans(spec: &FirewallSpec, priority: i32) -> Vec<ChainPlan<'_>> {
    let mut plans = vec![ChainPlan {
        name: &spec.chain,
        hook: "output",
        priority,
        rules: expected_rules(spec),
    }];
    if let Some(gateway) = &spec.gateway {
        let mut rules = vec![
            RuleDescriptor::OtherInterfaceReturn(gateway.interface.clone()),
            RuleDescriptor::NonIpv4Return,
            RuleDescriptor::OutsideSourceReturn(gateway.source),
            RuleDescriptor::LocalReturn,
        ];
        append_capture_rules(spec, &mut rules, Some(gateway));
        plans.push(ChainPlan {
            name: "prerouting",
            hook: "prerouting",
            priority: -101,
            rules,
        });
    }
    plans
}

fn ip_prefix_for_text(address: &str) -> &'static str {
    let host = address.split('/').next().unwrap_or(address);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => "ip6 daddr",
        _ => "ip daddr",
    }
}

fn render_rule_script(rule: &RuleDescriptor) -> Option<String> {
    match rule {
        RuleDescriptor::OtherInterfaceReturn(name) => {
            Some(format!("iifname != \"{name}\" counter return"))
        }
        RuleDescriptor::NonIpv4Return => Some("meta nfproto != ipv4 counter return".into()),
        RuleDescriptor::OutsideSourceReturn(net) => {
            Some(format!("ip saddr != {net} counter return"))
        }
        RuleDescriptor::LocalReturn => Some("fib daddr type local counter return".into()),
        RuleDescriptor::MarkReturn(mark) => Some(format!("meta mark 0x{mark:x} counter return")),
        RuleDescriptor::UidReturn(uid) => Some(format!("meta skuid {uid} counter return")),
        RuleDescriptor::DaddrReturn(addr) => Some(format!(
            "{} {} counter return",
            ip_prefix_for_text(addr),
            addr
        )),
        RuleDescriptor::DportReturn(port) => Some(format!("tcp dport {port} counter return")),
        RuleDescriptor::AddrPortReturn { addr, port } => Some(format!(
            "{} {} tcp dport {} counter return",
            ip_prefix_for_text(addr),
            addr,
            port
        )),
        RuleDescriptor::Redirect {
            addr,
            port,
            to_port,
            comment,
        } => {
            let comment = comment.as_deref().unwrap_or("capture");
            match addr {
                Some(addr) => Some(format!(
                    "{} {} tcp dport {} counter redirect to :{} comment \"{}\"",
                    ip_prefix_for_text(addr),
                    addr,
                    port,
                    to_port,
                    comment
                )),
                None => Some(format!(
                    "tcp dport {} counter redirect to :{} comment \"{}\"",
                    port, to_port, comment
                )),
            }
        }
        RuleDescriptor::Other(_) => None,
    }
}

pub fn gen_ruleset(spec: &FirewallSpec, priority: i32, replace_existing: bool) -> String {
    let mut script = String::new();
    if replace_existing {
        script.push_str(&format!("delete table inet {}\n", spec.table));
    }
    script.push_str(&format!(
        "add table inet {} {{ comment \"{}\"; }}\n",
        spec.table, MANAGED_COMMENT
    ));
    for plan in chain_plans(spec, priority) {
        script.push_str(&format!(
            "add chain inet {} {} {{ type nat hook {} priority {}; policy accept; }}\n",
            spec.table, plan.name, plan.hook, plan.priority
        ));
        for rule in plan.rules {
            if let Some(body) = render_rule_script(&rule) {
                script.push_str(&format!(
                    "add rule inet {} {} {}\n",
                    spec.table, plan.name, body
                ));
            }
        }
    }
    script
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

pub fn validate_table_structure(
    snap: &RulesetSnapshot,
    spec: &FirewallSpec,
    expected_priority: i32,
) -> Result<(), FirewallError> {
    let chains: Vec<&ChainDetail> = snap
        .all_chains
        .iter()
        .filter(|c| c.family == "inet" && c.table == spec.table)
        .collect();
    let plans = chain_plans(spec, expected_priority);
    if chains.len() != plans.len() {
        return Err(FirewallError::StructureMismatch {
            table: spec.table.clone(),
            detail: format!(
                "expected exactly {} chains, found {}: {:?}",
                plans.len(),
                chains.len(),
                chains.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()
            ),
        });
    }
    for plan in plans {
        let chain = chains
            .iter()
            .find(|chain| chain.name == plan.name)
            .ok_or_else(|| FirewallError::StructureMismatch {
                table: spec.table.clone(),
                detail: format!("missing chain {}", plan.name),
            })?;
        validate_chain(snap, spec, chain, plan)?;
    }
    Ok(())
}

fn validate_chain(
    snap: &RulesetSnapshot,
    spec: &FirewallSpec,
    chain: &ChainDetail,
    plan: ChainPlan<'_>,
) -> Result<(), FirewallError> {
    let expected_priority = plan.priority;
    if chain.chain_type.as_deref() != Some("nat")
        || chain.hook.as_deref() != Some(plan.hook)
        || chain.policy.as_deref() != Some("accept")
    {
        return Err(FirewallError::StructureMismatch {
            table: spec.table.clone(),
            detail: format!(
                "chain {:?} has unexpected shape name={} type={:?} hook={:?} policy={:?}",
                chain.name, chain.name, chain.chain_type, chain.hook, chain.policy
            ),
        });
    }
    let actual_priority = chain.prio.ok_or_else(|| FirewallError::StructureMismatch {
        table: spec.table.clone(),
        detail: format!("chain {} has no base priority", chain.name),
    })?;
    if actual_priority != expected_priority {
        return Err(FirewallError::StructureMismatch {
            table: spec.table.clone(),
            detail: format!(
                "chain {} priority is {actual_priority}, expected {expected_priority}; table left unchanged",
                chain.name
            ),
        });
    }
    let actual: Vec<_> = snap
        .rules
        .iter()
        .filter(|r| r.family == "inet" && r.table == spec.table && r.chain == plan.name)
        .map(|rule| &rule.descriptor)
        .collect();
    let expected = plan.rules;
    if actual.len() != expected.len()
        || !actual
            .iter()
            .zip(expected.iter())
            .all(|(a, e)| descriptors_equivalent(e, a))
    {
        let index = actual
            .iter()
            .zip(expected.iter())
            .position(|(a, e)| !descriptors_equivalent(e, a))
            .unwrap_or(actual.len().min(expected.len()));
        return Err(FirewallError::StructureMismatch {
            table: spec.table.clone(),
            detail: format!(
                "rule set differs at index {index}: expected {} rules, found {}; expected={:?} actual={:?}",
                expected.len(),
                actual.len(),
                expected.get(index),
                actual.get(index)
            ),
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
    validate_table_structure(&snap, spec, priority)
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
    let lower_bound = priority_lower_bound_exclusive(&snap, &legacy, ignore_owned);
    let plan = resolve_priority(requested, &occupied, mihomo, lower_bound);
    let structure_error = if ownership == TableOwnership::Owned {
        match plan.as_ref() {
            Ok(priority) => validate_table_structure(&snap, spec, *priority)
                .err()
                .map(|error| error.to_string()),
            Err(_) => None,
        }
    } else {
        None
    };
    Ok(FirewallCheck {
        table: spec.table.clone(),
        ownership,
        comment,
        planned_priority: plan.as_ref().ok().copied(),
        priority_error: plan.err().map(|e| e.to_string()),
        structure_error,
        priority_lower_bound_scope: "kernel nat floor -200 raised only by negative-priority non-Mihomo output route (mangle) chains; legacy nat OUTPUT rules raise floor to -100; negative-priority non-route filter chains are not included".into(),
        priority_lower_bound: lower_bound,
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
    let (priority, replace_existing) = plan_install(&snap, &legacy, spec, requested, &ownership)?;
    let script = gen_ruleset(spec, priority, replace_existing);
    apply_script(&script, "install")?;
    if let Err(verify_error) = verify_after_install(spec, priority) {
        let rollback = run_capture("nft", &["delete", "table", "inet", &spec.table], None);
        return match rollback {
            Ok((0, _, _)) => Err(FirewallError::ReadBack(format!(
                "{verify_error}; rollback removed table {}",
                spec.table
            ))),
            Ok((code, _, stderr)) => Err(FirewallError::ReadBack(format!(
                "{verify_error}; rollback delete failed (exit {code}): {}",
                stderr.trim()
            ))),
            Err(error) => Err(FirewallError::ReadBack(format!(
                "{verify_error}; rollback delete exec failed: {error}"
            ))),
        };
    }
    Ok(InstallReport {
        table: spec.table.clone(),
        priority,
        replaced_existing: replace_existing,
        script,
    })
}

fn remove_table_with_expected(
    spec: &FirewallSpec,
    snap: &RulesetSnapshot,
    expected_priority: i32,
) -> Result<RemoveReport, FirewallError> {
    let table = spec.table.as_str();
    let (ownership, comment) = table_ownership(snap, table);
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
            validate_table_structure(snap, spec, expected_priority)?;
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

pub fn remove_firewall(
    spec: &FirewallSpec,
    requested: &PriorityConfig,
) -> Result<RemoveReport, FirewallError> {
    let (snap, legacy) = probe_state()?;
    let (ownership, _) = table_ownership(&snap, &spec.table);
    let expected_priority = if ownership == TableOwnership::Owned {
        expected_owned_priority(&snap, &legacy, spec, requested)?
    } else {
        0
    };
    remove_table_with_expected(spec, &snap, expected_priority)
}

pub fn remove_firewall_at_priority(
    spec: &FirewallSpec,
    expected_priority: i32,
) -> Result<RemoveReport, FirewallError> {
    let json = list_ruleset_json()?;
    let snap = parse_ruleset_json(&json)?;
    remove_table_with_expected(spec, &snap, expected_priority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PRIORITY_AUTO;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn spec() -> FirewallSpec {
        FirewallSpec {
            gateway: None,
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
            -150,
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
            -150,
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
            -150,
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
            -150,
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
            -150,
        )
        .unwrap_err();
        assert!(matches!(err, FirewallError::NoSafePriority { .. }));
    }

    #[test]
    fn fixed_priority_validation() {
        assert_eq!(
            resolve_priority(&PriorityConfig::Fixed(-120), &[-100], None, -150).unwrap(),
            -120
        );
        for bad in [-150, 0, -200, 5, -100] {
            let err =
                resolve_priority(&PriorityConfig::Fixed(bad), &[-100], None, -150).unwrap_err();
            assert!(
                matches!(err, FirewallError::UnsafePriority { .. }),
                "bad={bad}"
            );
        }
        assert_eq!(
            resolve_priority(&PriorityConfig::Fixed(-115), &[], Some(-110), -150).unwrap(),
            -115
        );
        let err =
            resolve_priority(&PriorityConfig::Fixed(-105), &[], Some(-110), -150).unwrap_err();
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

    fn valid_snapshot_for(spec: &FirewallSpec, priority: i32) -> RulesetSnapshot {
        let rules = expected_rules(spec)
            .into_iter()
            .map(|descriptor| RuleInfo {
                family: "inet".into(),
                table: spec.table.clone(),
                chain: spec.chain.clone(),
                descriptor,
            })
            .collect();
        RulesetSnapshot {
            tables: vec![TableRef {
                family: "inet".into(),
                name: spec.table.clone(),
                comment: Some(crate::config::MANAGED_COMMENT.into()),
            }],
            output_chains: vec![BaseChainInfo {
                family: "inet".into(),
                table: spec.table.clone(),
                name: spec.chain.clone(),
                hook: "output".into(),
                prio: priority,
                is_mihomo: false,
                chain_type: Some("nat".into()),
                policy: Some("accept".into()),
            }],
            all_chains: vec![ChainDetail {
                family: "inet".into(),
                table: spec.table.clone(),
                name: spec.chain.clone(),
                chain_type: Some("nat".into()),
                hook: Some("output".into()),
                prio: Some(priority),
                policy: Some("accept".into()),
            }],
            rules,
        }
    }

    #[test]
    fn structure_validation_rejects_external_chain_rule_and_priority_drift() {
        let spec = spec();
        let snap = valid_snapshot_for(&spec, -100);
        assert!(validate_table_structure(&snap, &spec, -100).is_ok());

        let mut extra_chain = snap.clone();
        extra_chain.all_chains.push(ChainDetail {
            family: "inet".into(),
            table: spec.table.clone(),
            name: "external".into(),
            chain_type: Some("filter".into()),
            hook: None,
            prio: None,
            policy: None,
        });
        assert!(matches!(
            validate_table_structure(&extra_chain, &spec, -100),
            Err(FirewallError::StructureMismatch { .. })
        ));

        let mut wrong_priority = snap.clone();
        wrong_priority.all_chains[0].prio = Some(-99);
        assert!(matches!(
            validate_table_structure(&wrong_priority, &spec, -100),
            Err(FirewallError::StructureMismatch { .. })
        ));

        let mut extra_rule = snap.clone();
        extra_rule.rules.push(RuleInfo {
            family: "inet".into(),
            table: spec.table.clone(),
            chain: spec.chain.clone(),
            descriptor: RuleDescriptor::Other("redirect to :9999".into()),
        });
        assert!(matches!(
            validate_table_structure(&extra_rule, &spec, -100),
            Err(FirewallError::StructureMismatch { .. })
        ));
    }

    #[test]
    fn owned_priority_drift_is_rejected_by_plan_install_and_matching_priority_replaces() {
        let spec = spec();
        let legacy = LegacyInfo::default();
        let auto = PriorityConfig::Named(PRIORITY_AUTO.to_string());
        let fixed = PriorityConfig::Fixed(-100);

        let matching = valid_snapshot_for(&spec, -100);
        let (priority, replace) =
            plan_install(&matching, &legacy, &spec, &auto, &TableOwnership::Owned).unwrap();
        assert_eq!(priority, -100);
        assert!(replace);
        let (priority, replace) =
            plan_install(&matching, &legacy, &spec, &fixed, &TableOwnership::Owned).unwrap();
        assert_eq!(priority, -100);
        assert!(replace);

        let drifted = valid_snapshot_for(&spec, -99);
        for requested in [&auto, &fixed] {
            let err = plan_install(&drifted, &legacy, &spec, requested, &TableOwnership::Owned)
                .unwrap_err();
            match err {
                FirewallError::StructureMismatch { detail, .. } => {
                    assert!(
                        detail.contains("priority is -99, expected -100"),
                        "{detail}"
                    );
                }
                other => panic!("expected structure mismatch, got {other:?}"),
            }
        }

        let missing = valid_snapshot_for(&spec, -100);
        let (priority, replace) =
            plan_install(&missing, &legacy, &spec, &fixed, &TableOwnership::Missing).unwrap();
        assert_eq!(priority, -100);
        assert!(!replace);
    }

    #[test]
    fn descriptor_equivalence_accepts_bare_host_addresses_from_nft() {
        let spec = spec();
        let mut snap = valid_snapshot_for(&spec, -100);
        for rule in &mut snap.rules {
            match &mut rule.descriptor {
                RuleDescriptor::DaddrReturn(addr) if addr == "255.255.255.255/32" => {
                    *addr = "255.255.255.255".into();
                }
                RuleDescriptor::AddrPortReturn { addr, .. } if addr == "127.0.0.1" => {
                    *addr = "127.0.0.1/32".into();
                }
                _ => {}
            }
        }
        assert!(validate_table_structure(&snap, &spec, -100).is_ok());
        let json = serde_json::json!({
            "nftables": [
                {"table": {"family": "inet", "name": "shadowpass", "comment": "managed-by=shadowpass"}},
                {"chain": {"family": "inet", "table": "shadowpass", "name": "output", "type": "nat", "hook": "output", "prio": -100, "policy": "accept"}},
                {"rule": {"family": "inet", "table": "shadowpass", "chain": "output", "expr": [
                    {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "255.255.255.255"}},
                    {"counter": {"packets": 0, "bytes": 0}},
                    {"return": null}
                ]}}
            ]
        });
        let parsed = parse_ruleset_json(&json.to_string()).unwrap();
        assert_eq!(
            parsed.rules[0].descriptor,
            RuleDescriptor::DaddrReturn("255.255.255.255/32".into())
        );
    }

    #[test]
    fn lower_bound_tracks_route_chains_and_legacy_nat() {
        let snap = parse_ruleset_json(SAMPLE_JSON).unwrap();
        let legacy = LegacyInfo::default();
        assert_eq!(priority_lower_bound_exclusive(&snap, &legacy, None), -150);
        let legacy = LegacyInfo {
            nat_output_has_rules: true,
            mihomo_in_output: false,
        };
        assert_eq!(priority_lower_bound_exclusive(&snap, &legacy, None), -100);
    }

    #[test]
    fn mihomo_below_dynamic_floor_reports_no_safe_priority() {
        let requested = PriorityConfig::Named(PRIORITY_AUTO.to_string());
        let err = resolve_priority(&requested, &[-150, -140], Some(-160), -150).unwrap_err();
        assert!(matches!(
            err,
            FirewallError::NoSafePriority {
                mihomo: Some(-160),
                lower_bound: -150,
                ..
            }
        ));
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
