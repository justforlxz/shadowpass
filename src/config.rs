//! Configuration parsing and validation.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::platform::linux::SELF_MARK;

pub const MANAGED_COMMENT: &str = "managed-by=shadowpass";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listener: ListenerConfig,
    pub upstream: UpstreamConfig,
    pub firewall: FirewallConfig,
    pub probe: ProbeConfig,
    pub cache: CacheConfig,
    pub logging: LoggingConfig,
    #[serde(default)]
    pub control: ControlConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub http: HttpConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub address: SocketAddr,
    #[serde(default)]
    pub ipv6_address: Option<SocketAddr>,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub kind: String,
    pub address: SocketAddr,
    pub connect_timeout_ms: u64,
    #[serde(default = "default_response_timeout_ms")]
    pub response_timeout_ms: u64,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default)]
    pub auth: Option<toml::Value>,
}

fn default_response_timeout_ms() -> u64 {
    3000
}
fn default_max_response_bytes() -> usize {
    8192
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    pub enabled: bool,
    #[serde(default = "default_table")]
    pub table: String,
    #[serde(default = "default_chain")]
    pub chain: String,
    #[serde(default = "default_priority")]
    pub priority: PriorityConfig,
    #[serde(default = "default_capture_protocols")]
    pub capture_protocols: Vec<String>,
    #[serde(default)]
    pub capture_ports: Vec<u16>,
    #[serde(default)]
    pub capture_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub exclude_uids: Vec<u32>,
    #[serde(default)]
    pub exclude_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub exclude_ports: Vec<u16>,
}

fn default_table() -> String {
    "shadowpass".to_string()
}
fn default_chain() -> String {
    "output".to_string()
}
fn default_priority() -> PriorityConfig {
    PriorityConfig::Named(PRIORITY_AUTO.to_string())
}
fn default_capture_protocols() -> Vec<String> {
    vec!["tcp".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PriorityConfig {
    Fixed(i32),
    Named(String),
}

pub const PRIORITY_AUTO: &str = "auto";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    pub connect_timeout_ms: u64,
    pub client_hello_timeout_ms: u64,
    pub max_client_hello_bytes: usize,
    pub server_first_byte_timeout_ms: u64,
    #[serde(default = "default_max_early_data_bytes")]
    pub max_early_data_bytes: usize,
}

fn default_max_early_data_bytes() -> usize {
    65536
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default = "default_http_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default)]
    pub replay_non_idempotent: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            max_header_bytes: default_http_max_header_bytes(),
            replay_non_idempotent: false,
        }
    }
}

fn default_http_max_header_bytes() -> usize {
    crate::http::DEFAULT_MAX_HEADER_BYTES
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub reset_ttl_seconds: u64,
    pub timeout_ttl_seconds: u64,
    #[serde(default = "default_cache_persist_path")]
    pub persist_path: PathBuf,
    #[serde(default = "default_cache_history_max_entries")]
    pub history_max_entries: usize,
}

fn default_cache_persist_path() -> PathBuf {
    PathBuf::from("/var/lib/shadowpass/failures.jsonl")
}

fn default_cache_history_max_entries() -> usize {
    1024
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    #[serde(default)]
    pub log_targets: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,
}

fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/shadowpass/control.sock")
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_relay_idle_timeout_ms")]
    pub relay_idle_timeout_ms: u64,
}

fn default_relay_idle_timeout_ms() -> u64 {
    0
}
fn default_max_connections() -> usize {
    4096
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Read(String),
    #[error("failed to parse config: {0}")]
    Parse(String),
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Read(format!("{}: {e}", path.display())))?;
        Self::from_toml(&text)
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let inv = |m: &str| Err(ConfigError::Invalid(m.to_string()));

        // listener
        let v4 = self.listener.address;
        if !v4.is_ipv4() || !v4.ip().is_loopback() {
            return inv("listener.address must be an IPv4 loopback address (e.g. 127.0.0.1:17890)");
        }
        let v6 = self.effective_v6_listener();
        if !v6.is_ipv6() || !v6.ip().is_loopback() {
            return inv("listener.ipv6_address must be an IPv6 loopback address");
        }
        if v6.port() != v4.port() {
            return inv("listener IPv4 and IPv6 addresses must use the same port");
        }
        if self.listener.max_connections == 0 {
            return inv("listener.max_connections must be > 0");
        }

        // upstream
        if self.upstream.kind != "http-connect" {
            return inv("upstream.kind must be \"http-connect\"");
        }
        if self.upstream.auth.is_some() {
            return inv(
                "upstream authentication is not supported in this MVP; remove upstream.auth",
            );
        }
        if self.upstream.address.port() == 0 {
            return inv("upstream.address port must be non-zero");
        }
        if self.upstream.connect_timeout_ms == 0 || self.upstream.response_timeout_ms == 0 {
            return inv("upstream timeouts must be > 0");
        }
        if self.upstream.max_response_bytes < 64 || self.upstream.max_response_bytes > 65536 {
            return inv("upstream.max_response_bytes must be within 64..=65536");
        }

        // probe
        if self.probe.connect_timeout_ms == 0
            || self.probe.client_hello_timeout_ms == 0
            || self.probe.server_first_byte_timeout_ms == 0
        {
            return inv("probe timeouts must be > 0");
        }
        if self.probe.max_client_hello_bytes < 64 || self.probe.max_client_hello_bytes > 1_048_576 {
            return inv("probe.max_client_hello_bytes must be within 64..=1048576");
        }
        if self.probe.max_early_data_bytes < 1024 || self.probe.max_early_data_bytes > 16_777_216 {
            return inv("probe.max_early_data_bytes must be within 1024..=16777216");
        }
        if self.http.max_header_bytes < 64 || self.http.max_header_bytes > 65_536 {
            return inv("http.max_header_bytes must be within 64..=65536");
        }

        // cache
        if self.cache.enabled && self.cache.max_entries == 0 {
            return inv("cache.max_entries must be > 0");
        }
        if self.cache.reset_ttl_seconds == 0 || self.cache.timeout_ttl_seconds == 0 {
            return inv("cache TTL values must be > 0");
        }
        if self.cache.enabled && self.cache.history_max_entries == 0 {
            return inv("cache.history_max_entries must be > 0");
        }
        if !self.cache.persist_path.as_os_str().is_empty() && !self.cache.persist_path.is_absolute()
        {
            return inv(
                "cache.persist_path must be absolute or empty (empty disables persistence)",
            );
        }

        // logging
        if !matches!(
            self.logging.level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return inv("logging.level must be one of error/warn/info/debug/trace");
        }

        // firewall
        let fw = &self.firewall;
        if !is_valid_nft_ident(&fw.table) {
            return inv("firewall.table must match [A-Za-z0-9_]{1,32}");
        }
        if !is_valid_nft_ident(&fw.chain) {
            return inv("firewall.chain must match [A-Za-z0-9_]{1,32}");
        }
        match &fw.priority {
            PriorityConfig::Fixed(_) => {}
            PriorityConfig::Named(name) if name == "auto" => {}
            PriorityConfig::Named(other) => {
                return Err(ConfigError::Invalid(format!(
                    "firewall.priority must be \"auto\" or an integer, got {other:?}"
                )));
            }
        }
        if fw.capture_protocols != ["tcp"] {
            return inv("firewall.capture_protocols must be [\"tcp\"]; UDP/QUIC is out of scope");
        }
        for p in &fw.capture_ports {
            if *p == 0 {
                return inv("firewall.capture_ports must not contain 0");
            }
            if *p == 53 {
                return inv(
                    "firewall.capture_ports must not contain 53; DNS capture is out of scope",
                );
            }
            if *p == v4.port() {
                return inv("firewall.capture_ports must not contain the listener port");
            }
            if *p == self.upstream.address.port() {
                return inv("firewall.capture_ports must not contain the upstream proxy port");
            }
        }
        if fw.enabled && fw.capture_ports.is_empty() {
            return inv("firewall.enabled requires explicit firewall.capture_ports");
        }
        if self.upstream.address.port() == 0 {
            return inv("upstream port must be non-zero");
        }
        if self.upstream.address.port() == v4.port() {
            return inv("upstream.address port must differ from the listener port");
        }
        Ok(())
    }

    pub fn effective_v6_listener(&self) -> SocketAddr {
        match self.listener.ipv6_address {
            Some(addr) => addr,
            None => {
                let port = self.listener.address.port();
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port)
            }
        }
    }

    pub fn enabled_extras(&self) -> Vec<IpNet> {
        self.firewall.exclude_cidrs.clone()
    }
}

pub fn is_valid_nft_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn builtin_exclude_cidrs() -> Vec<IpNet> {
    [
        // IPv4
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        // IPv6
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .map(|s| IpNet::from_str(s).expect("builtin CIDR literal must parse"))
    .collect()
}

pub fn parse_priority_text(s: &str) -> Result<PriorityConfig, ConfigError> {
    if s == PRIORITY_AUTO {
        Ok(PriorityConfig::Named(PRIORITY_AUTO.to_string()))
    } else if let Ok(v) = s.parse::<i32>() {
        Ok(PriorityConfig::Fixed(v))
    } else {
        Err(ConfigError::Invalid(format!(
            "invalid priority {s:?}, expected \"auto\" or an integer"
        )))
    }
}

impl PriorityConfig {
    pub fn as_serde_text(&self) -> String {
        match self {
            PriorityConfig::Fixed(n) => n.to_string(),
            PriorityConfig::Named(s) => s.clone(),
        }
    }
}

impl PriorityConfig {
    pub fn is_auto(&self) -> bool {
        matches!(self, PriorityConfig::Named(s) if s == PRIORITY_AUTO)
    }

    pub fn parse_text(s: &str) -> Result<PriorityConfig, ConfigError> {
        parse_priority_text(s)
    }
}

/// Serializable snapshot used by `status`/`check-config`.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigSummary {
    pub listener: SocketAddr,
    pub listener_v6: SocketAddr,
    pub upstream: SocketAddr,
    pub firewall_enabled: bool,
    pub table: String,
    pub chain: String,
    pub priority: String,
    pub mark: u32,
    pub capture_ports: Vec<u16>,
    pub control_socket: String,
    pub cache_persist_path: Option<String>,
    pub cache_history_max_entries: usize,
}

impl Config {
    pub fn summary(&self) -> ConfigSummary {
        let cache_persist_path = if self.cache.persist_path.as_os_str().is_empty() {
            None
        } else {
            Some(self.cache.persist_path.display().to_string())
        };
        ConfigSummary {
            listener: self.listener.address,
            listener_v6: self.effective_v6_listener(),
            upstream: self.upstream.address,
            firewall_enabled: self.firewall.enabled,
            table: self.firewall.table.clone(),
            chain: self.firewall.chain.clone(),
            priority: self.firewall.priority.as_serde_text(),
            mark: SELF_MARK,
            capture_ports: self.firewall.capture_ports.clone(),
            control_socket: self.control.socket_path.display().to_string(),
            cache_persist_path,
            cache_history_max_entries: self.cache.history_max_entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> String {
        r#"
[listener]
address = "127.0.0.1:17890"

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 3000

[firewall]
enabled = true
table = "shadowpass"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = [8080]
exclude_uids = []
exclude_cidrs = ["127.0.0.0/8"]
exclude_ports = []

[probe]
connect_timeout_ms = 3000
client_hello_timeout_ms = 1500
max_client_hello_bytes = 65536
server_first_byte_timeout_ms = 2000

[cache]
enabled = true
max_entries = 10000
reset_ttl_seconds = 300
timeout_ttl_seconds = 30

[logging]
level = "info"
"#
        .to_string()
    }

    #[test]
    fn parses_valid_example() {
        let cfg = Config::from_toml(&valid_toml()).unwrap();
        assert_eq!(cfg.listener.address.port(), 17890);
        assert_eq!(cfg.effective_v6_listener().port(), 17890);
        assert_eq!(cfg.firewall.table, "shadowpass");
        assert_eq!(cfg.firewall.capture_ports, vec![8080]);
        assert_eq!(cfg.summary().priority, "auto");
    }

    #[test]
    fn defaults_fill_missing_optional_sections() {
        let cfg = Config::from_toml(&valid_toml()).unwrap();
        assert_eq!(cfg.upstream.response_timeout_ms, 3000);
        assert_eq!(cfg.upstream.max_response_bytes, 8192);
        assert_eq!(cfg.probe.max_early_data_bytes, 65536);
        assert_eq!(
            cfg.control.socket_path,
            PathBuf::from("/run/shadowpass/control.sock")
        );
        assert_eq!(cfg.limits.relay_idle_timeout_ms, 0);
        assert!(!cfg.logging.log_targets);
        assert_eq!(cfg.http.max_header_bytes, 16384);
        assert!(!cfg.http.replay_non_idempotent);
    }

    #[test]
    fn rejects_missing_required_fields() {
        let err = Config::from_toml("[listener]\naddress = \"127.0.0.1:1\"\n").unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_invalid_listener() {
        let mut t = valid_toml();
        t = t.replace("127.0.0.1:17890", "0.0.0.0:17890");
        assert!(Config::from_toml(&t).is_err());
        let mut t = valid_toml();
        t = t.replace("127.0.0.1:17890", "192.0.2.1:17890");
        assert!(Config::from_toml(&t).is_err());
    }

    #[test]
    fn rejects_port_conflict_between_listener_and_capture() {
        let t = valid_toml().replace("capture_ports = [8080]", "capture_ports = [17890]");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("capture_ports = [8080]", "capture_ports = [17891]");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("capture_ports = [8080]", "capture_ports = [53]");
        assert!(Config::from_toml(&t).is_err());
        assert!(Config::from_toml(&t).is_err());
    }

    #[test]
    fn rejects_bad_upstream_kind_and_auth() {
        let t = valid_toml().replace("kind = \"http-connect\"", "kind = \"socks5\"");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace(
            "connect_timeout_ms = 3000\n\n[firewall]",
            "connect_timeout_ms = 3000\nauth = { username = \"u\", password = \"p\" }\n\n[firewall]",
        );
        assert!(Config::from_toml(&t).is_err());
    }

    #[test]
    fn rejects_bad_table_names_and_capture_rules() {
        let t = valid_toml().replace("table = \"shadowpass\"", "table = \"bad name\"");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("capture_ports = [8080]", "capture_ports = []");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace(
            "capture_protocols = [\"tcp\"]",
            "capture_protocols = [\"udp\"]",
        );
        assert!(Config::from_toml(&t).is_err());
    }

    #[test]
    fn rejects_bad_priority() {
        let t = valid_toml().replace("priority = \"auto\"", "priority = \"fast\"");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("priority = \"auto\"", "priority = -120");
        let cfg = Config::from_toml(&t).unwrap();
        assert_eq!(cfg.firewall.priority, PriorityConfig::Fixed(-120));
    }

    #[test]
    fn rejects_timeouts_zero_and_limits() {
        let t = valid_toml().replace(
            "connect_timeout_ms = 3000\n\n[firewall]",
            "connect_timeout_ms = 0\n\n[firewall]",
        );
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace(
            "max_client_hello_bytes = 65536",
            "max_client_hello_bytes = 8",
        );
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("max_entries = 10000", "max_entries = 0");
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace("level = \"info\"", "level = \"loud\"");
        assert!(Config::from_toml(&t).is_err());
    }

    #[test]
    fn priority_text_roundtrip() {
        assert_eq!(
            PriorityConfig::parse_text("auto").unwrap().as_serde_text(),
            "auto"
        );
        assert_eq!(
            PriorityConfig::parse_text("-100").unwrap(),
            PriorityConfig::Fixed(-100)
        );
        assert!(PriorityConfig::parse_text("nope").is_err());
        let cfg = Config::from_toml(&valid_custom_priority()).unwrap();
        assert_eq!(cfg.firewall.priority, PriorityConfig::Fixed(-120));
    }

    fn valid_custom_priority() -> String {
        valid_toml().replace("priority = \"auto\"", "priority = -120")
    }

    #[test]
    fn cache_history_and_persistence_defaults() {
        let cfg = Config::from_toml(&valid_toml()).unwrap();
        assert_eq!(
            cfg.cache.persist_path,
            PathBuf::from("/var/lib/shadowpass/failures.jsonl")
        );
        assert_eq!(cfg.cache.history_max_entries, 1024);
        assert_eq!(
            cfg.summary().cache_persist_path.as_deref(),
            Some("/var/lib/shadowpass/failures.jsonl")
        );

        let disabled = valid_toml().replace(
            "timeout_ttl_seconds = 30",
            "timeout_ttl_seconds = 30\npersist_path = \"\"\nhistory_max_entries = 32",
        );
        let cfg = Config::from_toml(&disabled).unwrap();
        assert!(cfg.cache.persist_path.as_os_str().is_empty());
        assert_eq!(cfg.cache.history_max_entries, 32);
        assert_eq!(cfg.summary().cache_persist_path, None);
    }

    #[test]
    fn rejects_relative_persist_path_and_zero_history() {
        let t = valid_toml().replace(
            "timeout_ttl_seconds = 30",
            "timeout_ttl_seconds = 30\npersist_path = \"relative/failures.jsonl\"",
        );
        assert!(Config::from_toml(&t).is_err());
        let t = valid_toml().replace(
            "timeout_ttl_seconds = 30",
            "timeout_ttl_seconds = 30\nhistory_max_entries = 0",
        );
        assert!(Config::from_toml(&t).is_err());
    }
}
