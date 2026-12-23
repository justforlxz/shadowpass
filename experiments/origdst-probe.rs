// One-off phase-0 probe: verify SO_ORIGINAL_DST (IPv4) and
// IP6T_SO_ORIGINAL_DST (IPv6) on accepted sockets after OUTPUT nat REDIRECT.
//
// Build (uses sccache):
//   ~/.local/bin/sccache rustc -O --edition 2021 -o ~/.cache/shadowpass/origdst-probe \
//       experiments/origdst-probe.rs
//
// Modes:
//   v4-roundtrip <listen_ip:port> <dst_ip:port> <count> [--rst]
//   v6-roundtrip <listen_ip:port> <dst_ip:port> <count> [--rst]
//   v4-single <listen_ip:port> <dst_ip:port> [--sleep-before-orig S]
//   v6-single <listen_ip:port> <dst_ip:port> [--sleep-before-orig S]
//
// No external crates: libc entry points are declared directly so the probe
// builds offline with plain rustc.

use std::env;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

const SOL_IP: i32 = 0;
const SOL_SOCKET: i32 = 1;
const IPPROTO_IPV6: i32 = 41;
const SO_ORIGINAL_DST: i32 = 80;
const IP6T_SO_ORIGINAL_DST: i32 = 80;
const SO_LINGER: i32 = 13;

#[repr(C)]
struct Linger {
    l_onoff: i32,
    l_linger: i32,
}

extern "C" {
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut std::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;
    fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const std::ffi::c_void,
        optlen: u32,
    ) -> i32;
}

fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

fn set_rst_close(fd: i32) -> io::Result<()> {
    let l = Linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_LINGER,
            (&l as *const Linger).cast(),
            std::mem::size_of::<Linger>() as u32,
        )
    };
    if rc != 0 {
        return Err(last_os_error());
    }
    Ok(())
}

/// Returns (ip_string, port) from a socket's original destination.
fn get_orig_dst_v4(fd: i32) -> io::Result<(String, u16)> {
    let mut buf = [0u8; 16];
    let mut len: u32 = buf.len() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_IP,
            SO_ORIGINAL_DST,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(last_os_error());
    }
    if len < 16 || u16::from_ne_bytes([buf[0], buf[1]]) != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected sockaddr_in len={len} family_bytes={:?}", &buf[..2]),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    Ok((ip.to_string(), port))
}

fn get_orig_dst_v6(fd: i32) -> io::Result<(String, u16)> {
    let mut buf = [0u8; 28];
    let mut len: u32 = buf.len() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            IPPROTO_IPV6,
            IP6T_SO_ORIGINAL_DST,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(last_os_error());
    }
    if len < 28 || u16::from_ne_bytes([buf[0], buf[1]]) != 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected sockaddr_in6 len={len} family_bytes={:?}", &buf[0..2]),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&buf[8..24]);
    let ip = Ipv6Addr::from(octets);
    Ok((ip.to_string(), port))
}

fn get_orig_dst(fd: i32, v6: bool) -> io::Result<(String, u16)> {
    if v6 {
        get_orig_dst_v6(fd)
    } else {
        get_orig_dst_v4(fd)
    }
}

fn connect_to(dst: SocketAddr, count: usize, rst: bool, hold: Duration) -> usize {
    let mut errors = 0usize;
    for _ in 0..count {
        match TcpStream::connect(dst) {
            Ok(stream) => {
                let fd = stream.as_raw_fd();
                if rst {
                    if let Err(e) = set_rst_close(fd) {
                        eprintln!("set_rst_close failed: {e}");
                        errors += 1;
                    }
                    drop(stream);
                } else {
                    // Hold the connection so the server can accept and query the
                    // original destination before we close.
                    thread::sleep(hold);
                    drop(stream);
                }
            }
            Err(e) => {
                eprintln!("connect {dst} failed: {e}");
                errors += 1;
            }
        }
    }
    errors
}

fn parse_common(args: &[String]) -> (Vec<String>, bool, Option<u64>) {
    let mut pos = Vec::new();
    let mut rst = false;
    let mut sleep_s = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rst" => {
                rst = true;
                i += 1;
            }
            "--sleep-before-orig" => {
                let Some(raw) = args.get(i + 1) else {
                    eprintln!("--sleep-before-orig requires a value");
                    std::process::exit(2);
                };
                match raw.parse::<u64>() {
                    Ok(v) => sleep_s = Some(v),
                    Err(_) => {
                        eprintln!("invalid --sleep-before-orig value: {raw}");
                        std::process::exit(2);
                    }
                }
                i += 2;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    (pos, rst, sleep_s)
}

fn positional_addr(raw: &str, label: &str) -> SocketAddr {
    match raw.parse() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("invalid {label} address {raw}: {e}");
            std::process::exit(2);
        }
    }
}

fn positional_count(raw: &str) -> usize {
    match raw.parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid count {raw}: {e}");
            std::process::exit(2);
        }
    }
}

fn roundtrip(v6: bool, args: &[String]) -> ExitCode {
    let (pos, rst, _) = parse_common(args);
    if pos.len() < 3 {
        eprintln!("usage: v4-roundtrip|v6-roundtrip <listen> <dst> <count> [--rst]");
        return ExitCode::from(2);
    }
    let listen = positional_addr(&pos[0], "listen");
    let dst = positional_addr(&pos[1], "dst");
    let count = positional_count(&pos[2]);

    let listener = TcpListener::bind(listen).expect("bind listener");
    let local = listener.local_addr().unwrap();
    let expected = dst;

    let client = thread::spawn(move || connect_to(dst, count, rst, Duration::from_millis(5)));

    let mut accepted = 0usize;
    let mut ok = 0usize;
    let mut wrong = 0usize;
    let mut errors = 0usize;
    let mut sample: Option<String> = None;
    listener
        .set_nonblocking(false)
        .expect("blocking listener");
    for _ in 0..count {
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("accept failed: {e}");
                errors += 1;
                continue;
            }
        };
        accepted += 1;
        let local_seen = stream.local_addr().unwrap();
        match get_orig_dst(stream.as_raw_fd(), v6) {
            Ok((ip, port)) => {
                if sample.is_none() {
                    sample = Some(format!("local={local_seen} orig={ip}:{port}"));
                }
                let parsed: SocketAddr = format!("{}:{}", if v6 { format!("[{ip}]") } else { ip.clone() }, port)
                    .parse()
                    .unwrap();
                if parsed == expected {
                    ok += 1;
                } else {
                    wrong += 1;
                    eprintln!("WRONG orig {ip}:{port} expected {expected}");
                }
            }
            Err(e) => {
                errors += 1;
                eprintln!("getsockopt failed on local={local_seen}: {e}");
            }
        }
        drop(stream);
    }
    let client_errors = client.join().unwrap_or(1);
    println!(
        "RESULT mode={} listen={local} dst={expected} count={count} accepted={accepted} ok={ok} wrong={wrong} errors={errors} client_errors={client_errors} sample={}",
        if v6 { "v6-roundtrip" } else { "v4-roundtrip" },
        sample.unwrap_or_else(|| "none".to_string())
    );
    if accepted == count && ok == count && wrong == 0 && errors == 0 && client_errors == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn single(v6: bool, args: &[String]) -> ExitCode {
    let (pos, _, sleep_s) = parse_common(args);
    if pos.len() < 2 {
        eprintln!("usage: v4-single|v6-single <listen> <dst> [--sleep-before-orig S]");
        return ExitCode::from(2);
    }
    let listen = positional_addr(&pos[0], "listen");
    let dst = positional_addr(&pos[1], "dst");
    let listener = TcpListener::bind(listen).expect("bind listener");
    let sleep_s = sleep_s.unwrap_or(0);
    let hold = if sleep_s > 0 {
        Duration::from_secs(sleep_s + 2)
    } else {
        Duration::from_millis(5)
    };
    let client = thread::spawn(move || connect_to(dst, 1, false, hold));
    let (stream, _) = listener.accept().expect("accept");
    let local = stream.local_addr().unwrap();
    if sleep_s > 0 {
        thread::sleep(Duration::from_secs(sleep_s));
    }
    let res = get_orig_dst(stream.as_raw_fd(), v6);
    let _ = client.join();
    match res {
        Ok((ip, port)) => {
            println!(
                "RESULT mode={} local={local} orig={ip}:{port} sleep_before_orig={sleep_s}",
                if v6 { "v6-single" } else { "v4-single" }
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!(
                "RESULT mode={} local={local} orig=ERROR sleep_before_orig={sleep_s} err={e}",
                if v6 { "v6-single" } else { "v4-single" }
            );
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: origdst-probe <v4-roundtrip|v6-roundtrip|v4-single|v6-single> ...");
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "v4-roundtrip" => roundtrip(false, &args[2..]),
        "v6-roundtrip" => roundtrip(true, &args[2..]),
        "v4-single" => single(false, &args[2..]),
        "v6-single" => single(true, &args[2..]),
        other => {
            eprintln!("unknown mode: {other}");
            ExitCode::from(2)
        }
    }
}