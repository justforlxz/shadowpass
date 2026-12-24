use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::signal::unix::{signal, SignalKind};

use crate::cache::FailureExport;
use crate::config::Config;
use crate::control::{
    bind_control_listener, cleanup_control_socket, ensure_control_dir, send_control_request,
    serve_control_listener, ControlRequest,
};
use crate::firewall::{
    check_firewall, install_firewall, remove_firewall, remove_firewall_at_priority, FirewallSpec,
};
use crate::observability::sanitize_token;
use crate::platform::linux::{acquire_instance_lock, probe_self_mark};
use crate::runtime::SharedState;
use crate::transparent::{bind_listeners, run_listeners};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/shadowpass/config.toml";

#[derive(Debug, Parser)]
#[command(
    name = "shadowpass",
    version,
    about = "Transparent TCP smart-fallback proxy"
)]
pub struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Run the transparent proxy daemon.
    Run,
    /// Validate configuration and print its effective summary.
    CheckConfig,
    /// Query daemon status over the control socket.
    Status,
    /// Query daemon counters over the control socket.
    Stats,
    /// Manage the per-target failure cache.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Inspect or modify the shadowpass nftables table.
    Firewall {
        #[command(subcommand)]
        action: FirewallAction,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Json,
    Table,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum CacheAction {
    List,
    Flush,
    /// Export aggregated failure records from the daemon.
    Export {
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        #[arg(long)]
        since: Option<u64>,
        #[arg(long)]
        redact: bool,
    },
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum FirewallAction {
    Check,
    Install,
    Remove,
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("config error: {0}")]
    Config(String),
    #[error("control error: {0}")]
    Control(String),
    #[error("firewall error: {0}")]
    Firewall(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

fn pretty<T: serde::Serialize>(value: &T) -> Result<String, CliError> {
    serde_json::to_string_pretty(value).map_err(|e| CliError::Serialization(e.to_string()))
}

fn load_config(path: &std::path::Path) -> Result<Config, CliError> {
    Config::load(path).map_err(|e| CliError::Config(e.to_string()))
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

pub async fn execute(cli: Cli) -> Result<String, CliError> {
    match cli.command {
        Command::CheckConfig => {
            let cfg = load_config(&cli.config)?;
            pretty(&cfg.summary())
        }
        Command::Status => control_command(&cli.config, ControlRequest::Status).await,
        Command::Stats => control_command(&cli.config, ControlRequest::Stats).await,
        Command::Cache {
            action: CacheAction::List,
        } => control_command(&cli.config, ControlRequest::CacheList).await,
        Command::Cache {
            action: CacheAction::Flush,
        } => control_command(&cli.config, ControlRequest::CacheFlush).await,
        Command::Cache {
            action:
                CacheAction::Export {
                    format,
                    since,
                    redact,
                },
        } => export_command(&cli.config, format, since, redact).await,
        Command::Firewall {
            action: FirewallAction::Check,
        } => {
            let cfg = load_config(&cli.config)?;
            let spec = FirewallSpec::from_config(&cfg);
            let report = check_firewall(&spec, &cfg.firewall.priority)
                .map_err(|e| CliError::Firewall(e.to_string()))?;
            pretty(&report)
        }
        Command::Firewall {
            action: FirewallAction::Install,
        } => {
            let cfg = load_config(&cli.config)?;
            let spec = FirewallSpec::from_config(&cfg);
            let report = install_firewall(&spec, &cfg.firewall.priority)
                .map_err(|e| CliError::Firewall(e.to_string()))?;
            pretty(&report)
        }
        Command::Firewall {
            action: FirewallAction::Remove,
        } => {
            let cfg = load_config(&cli.config)?;
            let spec = FirewallSpec::from_config(&cfg);
            let report = remove_firewall(&spec, &cfg.firewall.priority)
                .map_err(|e| CliError::Firewall(e.to_string()))?;
            pretty(&report)
        }
        Command::Run => {
            run_daemon(&cli.config).await?;
            Ok(String::new())
        }
    }
}

async fn export_command(
    path: &std::path::Path,
    format: ExportFormat,
    since: Option<u64>,
    redact: bool,
) -> Result<String, CliError> {
    let cfg = load_config(path)?;
    let request = ControlRequest::CacheExport {
        since_seconds: since,
    };
    let mut response = send_control_request(&cfg.control.socket_path, &request)
        .await
        .map_err(|e| CliError::Control(format!("{}: {e}", cfg.control.socket_path.display())))?;
    if !response.ok {
        return Err(CliError::Control(
            response
                .error
                .unwrap_or_else(|| "control request rejected".to_string()),
        ));
    }
    let Some(export) = response.export.as_mut() else {
        return Err(CliError::Control(
            "control response missing export payload".to_string(),
        ));
    };
    if redact {
        redact_export(export);
    }
    match format {
        ExportFormat::Json => pretty(&response),
        ExportFormat::Table => Ok(render_export_table(export)),
    }
}

fn redact_export(export: &mut FailureExport) {
    for row in &mut export.failures {
        if row.domain.is_some() {
            row.domain = Some("<redacted>".to_string());
        }
    }
    for row in &mut export.domains {
        row.domain = "<redacted>".to_string();
    }
}

fn render_export_table(export: &FailureExport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "generated_unix_ms={} active_entries={} history_entries={} history_max_entries={} persist_configured={} persist_degraded={}\n",
        export.generated_unix_ms,
        export.active_entries,
        export.history_entries,
        export.history_max_entries,
        export.persist_configured,
        export.persist_degraded
    ));
    out.push_str(&format!("failures={}\n", export.failures.len()));
    out.push_str("DOMAIN\tTARGET\tFAILURE\tLAST_SOURCE\tEVENTS\tCACHE_HITS\tCACHED\tREMAINING_MS\tLAST_SEEN_UNIX_MS\tLAST_FALLBACK_OK\n");
    for row in &export.failures {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            row.domain.as_deref().unwrap_or("<none>"),
            row.target,
            row.failure.as_str(),
            row.last_source
                .map(|source| match source {
                    crate::cache::FailureSource::DirectProbeFailed => "direct_probe_failed",
                    crate::cache::FailureSource::CacheHit => "cache_hit",
                })
                .unwrap_or("<none>"),
            row.events,
            row.cache_hits,
            row.cached,
            row.remaining_ms,
            row.last_seen_unix_ms,
            row.last_fallback_ok
                .map(|ok| ok.to_string())
                .unwrap_or_else(|| "<none>".to_string()),
        ));
    }
    out.push_str(&format!("domains={}\n", export.domains.len()));
    out.push_str(
        "DOMAIN\tTARGETS\tEVENTS\tFAILURES\tCACHE_HITS\tLAST_SEEN_UNIX_MS\tLAST_FALLBACK_OK\n",
    );
    for row in &export.domains {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            row.domain,
            row.targets,
            row.events,
            row.failures,
            row.cache_hits,
            row.last_seen_unix_ms,
            row.last_fallback_ok
                .map(|ok| ok.to_string())
                .unwrap_or_else(|| "<none>".to_string()),
        ));
    }
    out
}

async fn control_command(
    path: &std::path::Path,
    request: ControlRequest,
) -> Result<String, CliError> {
    let cfg = load_config(path)?;
    let response = send_control_request(&cfg.control.socket_path, &request)
        .await
        .map_err(|e| CliError::Control(format!("{}: {e}", cfg.control.socket_path.display())))?;
    if !response.ok {
        return Err(CliError::Control(
            response
                .error
                .unwrap_or_else(|| "control request rejected".to_string()),
        ));
    }
    pretty(&response)
}

pub async fn run_daemon(config_path: &std::path::Path) -> Result<(), CliError> {
    let cfg = load_config(config_path)?;
    init_logging(&cfg.logging.level);
    let state = SharedState::new(cfg.clone());

    let control_path = cfg.control.socket_path.clone();
    if let Err(error) = ensure_control_dir(&control_path) {
        let message = sanitize_token(&error.to_string());
        tracing::error!(
            error = %message,
            path = %control_path.display(),
            "control socket directory setup failed"
        );
        return Err(CliError::Runtime(format!(
            "control socket directory setup failed: {message}"
        )));
    }
    let mut lock_path = control_path.clone().into_os_string();
    lock_path.push(".lock");
    let _instance_lock = match acquire_instance_lock(std::path::Path::new(&lock_path)) {
        Ok(file) => file,
        Err(error) => {
            let message = sanitize_token(&error.to_string());
            tracing::error!(
                error = %message,
                path = %std::path::Path::new(&lock_path).display(),
                "instance lock failed"
            );
            return Err(CliError::Runtime(format!(
                "another shadowpass instance is already running or its lock cannot be acquired: {message}"
            )));
        }
    };
    let control_listener = match bind_control_listener(&control_path) {
        Ok(listener) => listener,
        Err(error) => {
            let message = sanitize_token(&error.to_string());
            tracing::error!(
                error = %message,
                path = %control_path.display(),
                "control socket bind failed"
            );
            return Err(CliError::Runtime(format!(
                "control socket bind failed: {message}"
            )));
        }
    };
    let bound = match bind_listeners(&cfg) {
        Ok(bound) => bound,
        Err(error) => {
            cleanup_control_socket(&control_path);
            let message = sanitize_token(&error.to_string());
            tracing::error!(error = %message, "failed to bind transparent listeners");
            return Err(CliError::Runtime(format!(
                "failed to bind listeners: {message}"
            )));
        }
    };
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(signal) => signal,
        Err(error) => {
            cleanup_control_socket(&control_path);
            return Err(CliError::Runtime(error.to_string()));
        }
    };
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(signal) => signal,
        Err(error) => {
            cleanup_control_socket(&control_path);
            return Err(CliError::Runtime(error.to_string()));
        }
    };

    let mut firewall_spec: Option<(FirewallSpec, i32)> = None;
    if cfg.firewall.enabled {
        if let Err(error) = probe_self_mark() {
            cleanup_control_socket(&control_path);
            return Err(CliError::Runtime(format!(
                "firewall.enabled requires SO_MARK capability (CAP_NET_ADMIN or rootless netns): {error}"
            )));
        }
        let spec = FirewallSpec::from_config(&cfg);
        match install_firewall(&spec, &cfg.firewall.priority) {
            Ok(installed) => {
                tracing::info!(
                    table = %installed.table,
                    priority = installed.priority,
                    replaced_existing = installed.replaced_existing,
                    "firewall installed"
                );
                if let Ok(mut guard) = state.firewall_installed_priority.lock() {
                    *guard = Some(installed.priority);
                }
                firewall_spec = Some((spec, installed.priority));
            }
            Err(error) => {
                cleanup_control_socket(&control_path);
                return Err(CliError::Firewall(error.to_string()));
            }
        }
    }
    tracing::info!(
        listener = %bound.v4_addr,
        listener_v6 = %bound.v6_addr,
        upstream = %cfg.upstream.address,
        "shadowpass daemon starting"
    );
    let control_task = tokio::spawn(serve_control_listener(
        state.clone(),
        control_listener,
        control_path.clone(),
    ));
    let listener_state = state.clone();
    let mut listener_task = tokio::spawn(async move {
        run_listeners(listener_state, bound).await;
    });
    tokio::select! {
        _ = &mut listener_task => {
            state.request_shutdown();
        }
        _ = sigterm.recv() => {
            tracing::info!("termination signal received, shutting down");
            state.request_shutdown();
            let _ = listener_task.await;
        }
        _ = sigint.recv() => {
            tracing::info!("interrupt signal received, shutting down");
            state.request_shutdown();
            let _ = listener_task.await;
        }
    }
    match control_task.await {
        Ok(Ok(())) => tracing::info!("control socket task exited"),
        Ok(Err(error)) => tracing::error!(
            error = %sanitize_token(&error.to_string()),
            "control socket task failed"
        ),
        Err(error) => tracing::error!(
            error = %sanitize_token(&error.to_string()),
            "control socket task join failed"
        ),
    }
    if let Some((spec, priority)) = firewall_spec {
        match remove_firewall_at_priority(&spec, priority) {
            Ok(report) => {
                tracing::info!(
                    table = %report.table,
                    removed = report.removed,
                    "firewall cleanup finished"
                );
            }
            Err(error) => {
                tracing::warn!(
                    error = %sanitize_token(&error.to_string()),
                    "firewall cleanup failed"
                );
            }
        }
    }
    let _ = state.counters.snapshot();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::parse_from(args)
    }

    #[test]
    fn parses_required_cli_commands() {
        let cli = parse(&[
            "shadowpass",
            "check-config",
            "--config",
            "/etc/shadowpass/a.toml",
        ]);
        assert_eq!(cli.config, PathBuf::from("/etc/shadowpass/a.toml"));
        assert_eq!(cli.command, Command::CheckConfig);

        assert_eq!(parse(&["shadowpass", "status"]).command, Command::Status);
        assert_eq!(parse(&["shadowpass", "stats"]).command, Command::Stats);
        assert_eq!(
            parse(&["shadowpass", "cache", "list"]).command,
            Command::Cache {
                action: CacheAction::List
            }
        );
        assert_eq!(
            parse(&["shadowpass", "cache", "flush"]).command,
            Command::Cache {
                action: CacheAction::Flush
            }
        );
        assert_eq!(
            parse(&["shadowpass", "cache", "export"]).command,
            Command::Cache {
                action: CacheAction::Export {
                    format: ExportFormat::Json,
                    since: None,
                    redact: false,
                }
            }
        );
        assert_eq!(
            parse(&[
                "shadowpass",
                "cache",
                "export",
                "--format",
                "table",
                "--since",
                "120",
                "--redact"
            ])
            .command,
            Command::Cache {
                action: CacheAction::Export {
                    format: ExportFormat::Table,
                    since: Some(120),
                    redact: true,
                }
            }
        );
        assert_eq!(
            parse(&["shadowpass", "firewall", "check"]).command,
            Command::Firewall {
                action: FirewallAction::Check
            }
        );
        assert_eq!(
            parse(&["shadowpass", "firewall", "install"]).command,
            Command::Firewall {
                action: FirewallAction::Install
            }
        );
        assert_eq!(
            parse(&["shadowpass", "firewall", "remove"]).command,
            Command::Firewall {
                action: FirewallAction::Remove
            }
        );
        assert_eq!(parse(&["shadowpass", "run"]).command, Command::Run);
    }

    #[test]
    fn rejects_unknown_commands_and_bad_paths() {
        assert!(Cli::try_parse_from(["shadowpass", "unknown"]).is_err());
        assert!(Cli::try_parse_from(["shadowpass", "cache"]).is_err());
        assert!(Cli::try_parse_from(["shadowpass", "firewall"]).is_err());
        assert!(load_config(&PathBuf::from("/nonexistent/shadowpass/config.toml")).is_err());
    }

    #[test]
    fn config_summary_is_printable_json() {
        let toml = r#"
[listener]
address = "127.0.0.1:17890"
[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 1000
[firewall]
enabled = false
capture_ports = [18080]
[probe]
connect_timeout_ms = 500
client_hello_timeout_ms = 500
max_client_hello_bytes = 4096
server_first_byte_timeout_ms = 500
[cache]
enabled = false
max_entries = 4
reset_ttl_seconds = 10
timeout_ttl_seconds = 20
persist_path = ""
[logging]
level = "info"
"#;
        let cfg = Config::from_toml(toml).expect("config");
        let rendered = pretty(&cfg.summary()).expect("json");
        assert!(rendered.contains("\"mark\": 21328"));
        assert!(rendered.contains("127.0.0.1:17890"));
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["firewall_enabled"], serde_json::Value::Bool(false));
    }
    #[test]
    fn export_table_renders_domains_and_redacts_on_request() {
        use crate::cache::{
            DomainSummary, FailureExport, FailureReason, FailureSource, FailureSummary,
        };
        let mut export = FailureExport {
            generated_unix_ms: 1_700_000_000_000,
            active_entries: 1,
            history_entries: 1,
            history_max_entries: 1024,
            persist_configured: true,
            persist_degraded: false,
            cache_hits: 1,
            cache_inserts: 1,
            cache_evictions: 0,
            cache_expirations: 0,
            failures: vec![FailureSummary {
                domain: Some("example.test".to_string()),
                target: "198.51.100.10:443".to_string(),
                failure: FailureReason::Reset,
                proto: Some(crate::cache::FailureProto::Tls),
                last_source: Some(FailureSource::DirectProbeFailed),
                first_seen_unix_ms: 1,
                last_seen_unix_ms: 2,
                events: 1,
                cache_hits: 0,
                cached: true,
                remaining_ms: 250_000,
                last_fallback_ok: Some(true),
            }],
            domains: vec![DomainSummary {
                domain: "example.test".to_string(),
                targets: 1,
                events: 1,
                failures: 1,
                cache_hits: 0,
                last_seen_unix_ms: 2,
                last_fallback_ok: Some(true),
            }],
        };
        let table = render_export_table(&export);
        assert!(table.contains("example.test"));
        assert!(table.contains("198.51.100.10:443"));
        assert!(table.contains("domains=1"));

        redact_export(&mut export);
        assert_eq!(export.failures[0].domain.as_deref(), Some("<redacted>"));
        assert_eq!(export.domains[0].domain, "<redacted>");
        let redacted_table = render_export_table(&export);
        assert!(!redacted_table.contains("example.test"));
        assert!(redacted_table.contains("<redacted>"));
    }
}
