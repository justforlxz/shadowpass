use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde::Serialize;
use shadowpass::mock::{MockOrigin, MockProxy, MockProxyConfig, MockProxyMode, OriginBehavior};

#[derive(Debug, Parser)]
#[command(
    name = "sp-mock",
    about = "Mock origin and HTTP CONNECT proxy for shadowpass tests"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a mock HTTP CONNECT proxy.
    Proxy {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        /// ok | status | delay | disconnect
        #[arg(long, default_value = "ok")]
        mode: String,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long, default_value_t = 200)]
        status: u16,
        /// Map CONNECT targets: TARGET=ACTUAL.
        #[arg(long = "map")]
        maps: Vec<String>,
        #[arg(long)]
        stats_file: Option<PathBuf>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Run a mock origin listener.
    Origin {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: Option<SocketAddr>,
        /// echo | echo-delay | rst-before | rst-before-first-byte | rst-after-ch | rst-after-first | tls-http | refuse
        #[arg(long, default_value = "echo")]
        mode: String,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long, default_value_t = 20)]
        rst_delay_ms: u64,
        #[arg(long, default_value_t = b'H')]
        first_byte: u8,
        #[arg(long)]
        stats_file: Option<PathBuf>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
}

fn parse_map(text: &str) -> Result<(SocketAddr, SocketAddr), String> {
    let (left, right) = text
        .split_once('=')
        .ok_or_else(|| format!("invalid map '{text}', expected TARGET=ACTUAL"))?;
    let target = left.parse::<SocketAddr>().map_err(|e| e.to_string())?;
    let actual = right.parse::<SocketAddr>().map_err(|e| e.to_string())?;
    Ok((target, actual))
}

fn behavior_from_args(
    mode: &str,
    delay_ms: u64,
    rst_delay_ms: u64,
    first_byte: u8,
) -> Result<OriginBehavior, String> {
    match mode {
        "echo" => Ok(OriginBehavior::Echo),
        "echo-delay" => Ok(OriginBehavior::EchoDelayFirstByte { delay_ms }),
        "rst-before" => Ok(OriginBehavior::RstBeforeClientHello),
        "rst-before-first-byte" => Ok(OriginBehavior::RstBeforeFirstByte),
        "rst-after-ch" => Ok(OriginBehavior::RstAfterClientHello),
        "rst-after-first" => Ok(OriginBehavior::RstAfterFirstByte {
            first_byte,
            rst_delay_ms,
        }),
        "tls-http" => Ok(OriginBehavior::TlsHttp {
            delay_first_response_ms: delay_ms,
        }),
        "refuse" => Ok(OriginBehavior::Refuse),
        other => Err(format!("unknown origin mode '{other}'")),
    }
}

#[derive(Serialize)]
struct Ready {
    addr: SocketAddr,
    cert_file: Option<String>,
}

fn write_ready(path: &Option<PathBuf>, ready: &Ready) -> Result<(), String> {
    if let Some(path) = path {
        let encoded = serde_json::to_vec(ready).map_err(|e| e.to_string())?;
        std::fs::write(path, encoded).map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn wait_forever() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    match args.command {
        Command::Proxy {
            listen,
            mode,
            delay_ms,
            status,
            maps,
            stats_file,
            ready_file,
        } => {
            let mode = match mode.as_str() {
                "ok" => MockProxyMode::Ok,
                "status" => MockProxyMode::Status(status),
                "delay" => MockProxyMode::DelayResponse { delay_ms, status },
                "disconnect" => MockProxyMode::DisconnectBeforeResponse,
                other => {
                    eprintln!("unknown proxy mode '{other}'");
                    std::process::exit(2);
                }
            };
            let mut config = MockProxyConfig::with_mode(mode);
            for raw in maps {
                match parse_map(&raw) {
                    Ok((target, actual)) => {
                        config.target_map.insert(target, actual);
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        std::process::exit(2);
                    }
                }
            }
            let proxy = match MockProxy::start_at(listen, config).await {
                Ok(proxy) => proxy,
                Err(error) => {
                    eprintln!("proxy bind failed: {error}");
                    std::process::exit(1);
                }
            };
            if let Err(error) = write_ready(
                &ready_file,
                &Ready {
                    addr: proxy.addr,
                    cert_file: None,
                },
            ) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            if let Some(path) = stats_file {
                tokio::spawn(async move {
                    loop {
                        let snapshot = proxy.stats();
                        if let Ok(encoded) = serde_json::to_vec(&snapshot) {
                            let tmp = path.with_extension("json.tmp");
                            if std::fs::write(&tmp, &encoded).is_ok() {
                                let _ = std::fs::rename(&tmp, &path);
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                });
            }
            wait_forever().await;
        }
        Command::Origin {
            listen,
            mode,
            delay_ms,
            rst_delay_ms,
            first_byte,
            stats_file,
            ready_file,
            cert_file,
        } => {
            let behavior = match behavior_from_args(&mode, delay_ms, rst_delay_ms, first_byte) {
                Ok(behavior) => behavior,
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(2);
                }
            };
            let origin = match MockOrigin::start_at(listen, behavior).await {
                Ok(origin) => origin,
                Err(error) => {
                    eprintln!("origin bind failed: {error}");
                    std::process::exit(1);
                }
            };
            if let (Some(path), Some(pem)) = (&cert_file, origin.cert_pem()) {
                if let Err(error) = std::fs::write(path, pem) {
                    eprintln!("cert write failed: {error}");
                    std::process::exit(1);
                }
            }
            if let Err(error) = write_ready(
                &ready_file,
                &Ready {
                    addr: origin.addr,
                    cert_file: cert_file.as_ref().map(|p| p.display().to_string()),
                },
            ) {
                eprintln!("{error}");
                std::process::exit(1);
            }
            if let Some(path) = stats_file {
                tokio::spawn(async move {
                    loop {
                        let snapshot = origin.stats();
                        if let Ok(encoded) = serde_json::to_vec(&snapshot) {
                            let tmp = path.with_extension("json.tmp");
                            if std::fs::write(&tmp, &encoded).is_ok() {
                                let _ = std::fs::rename(&tmp, &path);
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                });
            }
            wait_forever().await;
        }
    }
}
