use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tokio::signal::unix::{signal, SignalKind};

use crate::config::Config;
use crate::control::{send_control_request, serve_control, ControlRequest};
use crate::firewall::{check_firewall, install_firewall, remove_firewall, FirewallSpec};
use crate::platform::linux::probe_self_mark;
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

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum CacheAction {
    List,
    Flush,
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
            let report = remove_firewall(&cfg.firewall.table)
                .map_err(|e| CliError::Firewall(e.to_string()))?;
            pretty(&report)
        }
        Command::Run => {
            run_daemon(&cli.config).await?;
            Ok(String::new())
        }
    }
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
    let mut firewall_installed = false;
    if cfg.firewall.enabled {
        probe_self_mark().map_err(|e| {
            CliError::Runtime(format!(
                "firewall.enabled requires SO_MARK capability (CAP_NET_ADMIN or rootless netns): {e}"
            ))
        })?;
        let spec = FirewallSpec::from_config(&cfg);
        let installed = install_firewall(&spec, &cfg.firewall.priority)
            .map_err(|e| CliError::Firewall(e.to_string()))?;
        firewall_installed = true;
        if let Ok(mut guard) = state.firewall_installed_priority.lock() {
            *guard = Some(installed.priority);
        }
        tracing::info!(
            table = %installed.table,
            priority = installed.priority,
            replaced_existing = installed.replaced_existing,
            "firewall installed"
        );
    }
    let bound = match bind_listeners(&cfg) {
        Ok(bound) => bound,
        Err(error) => {
            if firewall_installed {
                let _ = remove_firewall(&cfg.firewall.table);
            }
            return Err(CliError::Runtime(format!(
                "failed to bind listeners: {error}"
            )));
        }
    };
    tracing::info!(
        listener = %bound.v4_addr,
        listener_v6 = %bound.v6_addr,
        upstream = %cfg.upstream.address,
        "shadowpass daemon starting"
    );
    let control_task = tokio::spawn(serve_control(
        state.clone(),
        cfg.control.socket_path.clone(),
    ));
    let listener_state = state.clone();
    let mut listener_task = tokio::spawn(async move {
        run_listeners(listener_state, bound).await;
    });
    let mut sigterm =
        signal(SignalKind::terminate()).map_err(|e| CliError::Runtime(e.to_string()))?;
    let mut sigint =
        signal(SignalKind::interrupt()).map_err(|e| CliError::Runtime(e.to_string()))?;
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
    let _ = control_task.await;
    if firewall_installed {
        match remove_firewall(&cfg.firewall.table) {
            Ok(report) => {
                tracing::info!(table = %report.table, removed = report.removed, "firewall cleanup finished");
            }
            Err(error) => {
                tracing::warn!(error = %crate::observability::sanitize_token(&error.to_string()), "firewall cleanup failed");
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
}
