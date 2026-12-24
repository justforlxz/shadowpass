use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn test_dir(name: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let short_name = if name.len() > 4 { &name[..4] } else { name };
    let dir = std::env::temp_dir().join(format!("sp-{}-{}-{}", short_name, std::process::id(), n));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write script");
    let mut perms = fs::metadata(path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod script");
}

fn config_toml(listener_port: u16, control_socket: &Path) -> String {
    format!(
        r#"
[listener]
address = "127.0.0.1:{listener_port}"

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"
connect_timeout_ms = 500
response_timeout_ms = 500

[firewall]
enabled = false
table = "shadowpass"
chain = "output"
priority = "auto"
capture_protocols = ["tcp"]
capture_ports = []
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 300
client_hello_timeout_ms = 500
max_client_hello_bytes = 65536
server_first_byte_timeout_ms = 300

[cache]
enabled = true
max_entries = 16
reset_ttl_seconds = 1
timeout_ttl_seconds = 1
persist_path = ""

[logging]
level = "info"

[control]
socket_path = "{}"
"#,
        control_socket.display()
    )
}

fn write_config(dir: &Path, listener_port: u16) -> (PathBuf, PathBuf) {
    let socket = dir.join("control.sock");
    let cfg = dir.join("config.toml");
    fs::write(&cfg, config_toml(listener_port, &socket)).expect("write config");
    (cfg, socket)
}

fn shadowpass(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shadowpass"));
    cmd.args(args).stdin(Stdio::null());
    cmd
}

fn status_ok(cfg: &Path) -> bool {
    match shadowpass(&["--config", cfg.to_str().unwrap(), "status"]).output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.contains("\"ok\": true")
        }
        _ => false,
    }
}

fn wait_status(cfg: &Path, expected: bool, timeout_ms: u64, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if status_ok(cfg) == expected {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited early with {status}");
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for status ok == {expected}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_exit(child: &mut Child, timeout_ms: u64) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("timed out waiting for daemon exit");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn bad_control_socket_path_fails_fast_with_error_log() {
    let dir = test_dir("bad-socket");
    let cfg = dir.join("config.toml");
    let bad_socket = PathBuf::from("/proc/nonexistent-shadowpass-dir/control.sock");
    fs::write(&cfg, config_toml(27990, &bad_socket)).expect("write config");

    let mut child = shadowpass(&["--config", cfg.to_str().unwrap(), "run"])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn daemon");
    let status = wait_exit(&mut child, 5000);
    let out = child.wait_with_output().expect("collect daemon output");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!status.success(), "daemon must fail on bad control path");
    assert!(
        stderr.contains("ERROR") && stderr.contains("control"),
        "expected explicit control socket error log, got: {stderr}"
    );
    assert!(!bad_socket.exists());
}

#[test]
fn second_daemon_with_same_config_is_rejected_while_first_keeps_running() {
    let dir = test_dir("duplicate");
    let (cfg, socket) = write_config(&dir, 27991);

    let mut first = shadowpass(&["--config", cfg.to_str().unwrap(), "run"])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn first daemon");
    wait_status(&cfg, true, 5000, &mut first);
    let socket_mode = fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(socket_mode, 0o600, "control socket must be 0600");
    let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o750, "control directory must be 0750");

    let second = shadowpass(&["--config", cfg.to_str().unwrap(), "run"])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .expect("run second daemon");
    assert!(!second.status.success(), "second daemon must be rejected");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("ERROR") && (stderr.contains("lock") || stderr.contains("another")),
        "expected lock rejection diagnostic, got: {stderr}"
    );
    assert!(status_ok(&cfg), "first daemon must remain healthy");

    unsafe {
        libc::kill(first.id() as i32, libc::SIGTERM);
    }
    let status = wait_exit(&mut first, 5000);
    assert!(status.success(), "first daemon must stop cleanly");
    let deadline = Instant::now() + Duration::from_millis(2000);
    while socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!socket.exists(), "control socket must be cleaned up");
}

fn fake_nft_env(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("create fake bin");
    let log = dir.join("nft.log");
    let state = dir.join("nft-state.json");
    write_executable(
        &bin.join("nft"),
        r#"#!/bin/sh
echo "$*" >> "$FAKE_NFT_LOG"
case "$*" in
  *"-j list ruleset"*)
    if [ -f "$FAKE_NFT_STATE" ]; then cat "$FAKE_NFT_STATE"; else printf '{"nftables":[]}\n'; fi
    ;;
  *"-f -"*)
    cat > "$FAKE_NFT_APPLIED"
    printf '{"nftables":[]}\n' > "$FAKE_NFT_STATE"
    echo applied
    ;;
  *"delete table"*)
    echo "delete:$*" >> "$FAKE_NFT_LOG"
    ;;
esac
exit 0
"#,
    );
    for legacy in ["iptables-legacy", "ip6tables-legacy"] {
        write_executable(
            &bin.join(legacy),
            "#!/bin/sh\nprintf '%s\\n' '-P OUTPUT ACCEPT'\n",
        );
    }
    (bin, log, state)
}

fn firewall_config(dir: &Path) -> PathBuf {
    let cfg = dir.join("config.toml");
    let socket = dir.join("control.sock");
    let mut text = config_toml(27992, &socket);
    text = text.replace("enabled = false", "enabled = true");
    text = text.replace("capture_ports = []", "capture_ports = [18080]");
    fs::write(&cfg, text).expect("write firewall config");
    cfg
}

fn path_with_fake_bin(dir: &Path) -> String {
    let bin = dir.join("bin");
    let base = std::env::var("PATH").unwrap_or_default();
    format!("{}:{base}", bin.display())
}

#[test]
fn install_verify_failure_rolls_back_table_and_reports_compound_error() {
    let dir = test_dir("rollback");
    let cfg = firewall_config(&dir);
    let (bin, log, state) = fake_nft_env(&dir);
    let applied = dir.join("nft-applied.txt");
    let output = shadowpass(&["--config", cfg.to_str().unwrap(), "firewall", "install"])
        .env("PATH", path_with_fake_bin(&dir))
        .env("FAKE_NFT_LOG", &log)
        .env("FAKE_NFT_STATE", &state)
        .env("FAKE_NFT_APPLIED", &applied)
        .output()
        .expect("run firewall install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "install must fail on verify mismatch"
    );
    assert!(
        stderr.contains("rollback removed table shadowpass"),
        "expected compound rollback message, got: {stderr}"
    );
    let log_text = fs::read_to_string(&log).expect("read nft log");
    assert!(
        log_text
            .lines()
            .any(|l| l.starts_with("delete:") && l.contains("shadowpass")),
        "rollback delete must be invoked, log: {log_text}"
    );
    let applied_text = fs::read_to_string(&applied).expect("read applied script");
    assert!(applied_text.contains("add table inet shadowpass"));
    assert!(bin.join("nft").exists());
}

#[test]
fn firewall_remove_refuses_owned_table_with_external_structure_drift() {
    let dir = test_dir("drift");
    let cfg = firewall_config(&dir);
    let (bin, log, state) = fake_nft_env(&dir);
    fs::write(
        &state,
        r#"{"nftables":[{"table":{"family":"inet","name":"shadowpass","comment":"managed-by=shadowpass"}},{"chain":{"family":"inet","table":"shadowpass","name":"output","type":"nat","hook":"output","prio":-100,"policy":"accept"}}]}"#,
    )
    .expect("write drifted state");
    let output = shadowpass(&["--config", cfg.to_str().unwrap(), "firewall", "remove"])
        .env("PATH", path_with_fake_bin(&dir))
        .env("FAKE_NFT_LOG", &log)
        .env("FAKE_NFT_STATE", &state)
        .env("FAKE_NFT_APPLIED", dir.join("unused"))
        .output()
        .expect("run firewall remove");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "drift removal must be refused");
    assert!(
        stderr.contains("structure") || stderr.contains("expected"),
        "expected structure mismatch diagnosis, got: {stderr}"
    );
    let log_text = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !log_text.lines().any(|l| l.starts_with("delete:")),
        "must not delete drifted table, log: {log_text}"
    );
    assert!(bin.join("nft").exists());
}
