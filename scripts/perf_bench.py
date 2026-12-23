#!/usr/bin/env python3
"""Loopback/veth benchmark harness for shadowpass.

Runs inside the root network namespace created by scripts/perf-netns.sh.
Measures baseline (no daemon), transparent direct, fallback (cache disabled),
and cached fallback (cache enabled, prewarmed). All traffic stays on the
documentation veth range 198.51.100.0/24; no public network is used.
"""

import argparse
import json
import os
import platform
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

GET_REQ = b"GET / HTTP/1.0\r\nHost: perf.test\r\n\r\n"


def target_tuple(target):
    host, port = target.rsplit(":", 1)
    return host, int(port)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return {}


def wait_ready(path, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = read_json(path)
        if data.get("addr"):
            return data
        time.sleep(0.05)
    raise RuntimeError(f"ready file not found: {path}")


def proc_cpu_ticks(pid):
    total = 0
    task_dir = Path(f"/proc/{pid}/task")
    for task in task_dir.iterdir():
        try:
            fields = (task / "stat").read_text().split()
            total += int(fields[13]) + int(fields[14])
        except Exception:
            pass
    return total


def proc_mem_kb(pid, key="VmRSS"):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(key + ":"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def percentile(values, pct):
    if not values:
        return 0.0
    vals = sorted(values)
    idx = (len(vals) - 1) * pct / 100.0
    lo = int(idx)
    hi = min(lo + 1, len(vals) - 1)
    return vals[lo] + (vals[hi] - vals[lo]) * (idx - lo)


def median(values):
    return percentile(values, 50)


def start_daemon(binary, config, work):
    out = open(Path(work) / "daemon-perf.log", "ab")
    proc = subprocess.Popen(
        [binary, "--config", config, "run"], stdout=out, stderr=out
    )
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"daemon exited early rc={proc.returncode}")
        res = subprocess.run(
            [binary, "--config", config, "status"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and '"ok": true' in res.stdout:
            return proc
        time.sleep(0.05)
    proc.terminate()
    raise RuntimeError("daemon did not become ready")


def stop_daemon(proc):
    if proc is None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def connect_only(target, timeout=5.0):
    t0 = time.perf_counter_ns()
    s = socket.create_connection(target_tuple(target), timeout=timeout)
    t1 = time.perf_counter_ns()
    s.close()
    return (t1 - t0) / 1e6


def http_sample(target, timeout=5.0):
    t0 = time.perf_counter_ns()
    s = socket.create_connection(target_tuple(target), timeout=timeout)
    t_conn = time.perf_counter_ns()
    s.settimeout(timeout)
    s.sendall(GET_REQ)
    t_send = time.perf_counter_ns()
    first = s.recv(1)
    t_first = time.perf_counter_ns()
    if not first:
        raise RuntimeError("empty http response")
    rest = bytearray(first)
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        rest.extend(chunk)
    s.close()
    if b"200" not in rest.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"bad http status: {bytes(rest[:80])!r}")
    return (t_conn - t0) / 1e6, (t_first - t_send) / 1e6


def tls_sample(target, timeout=5.0):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter_ns()
    raw = socket.create_connection(target_tuple(target), timeout=timeout)
    t_conn = time.perf_counter_ns()
    raw.settimeout(timeout)
    ss = ctx.wrap_socket(raw, server_hostname="localhost")
    t_hs = time.perf_counter_ns()
    ss.sendall(GET_REQ)
    t_send = time.perf_counter_ns()
    first = ss.recv(1)
    t_first = time.perf_counter_ns()
    if not first:
        raise RuntimeError("empty tls response")
    rest = bytearray(first)
    while True:
        chunk = ss.recv(4096)
        if not chunk:
            break
        rest.extend(chunk)
    ss.close()
    if b"200" not in rest.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"bad tls status: {bytes(rest[:80])!r}")
    return (
        (t_conn - t0) / 1e6,
        (t_hs - t0) / 1e6,
        (t_first - t_send) / 1e6,
    )


class BulkState:
    def __init__(self):
        self.lock = threading.Lock()
        self.bytes = 0
        self.conns = 0
        self.errors = 0
        self.error_samples = []
        self.sockets = set()

    def add(self, nbytes, conns=1, error=None):
        with self.lock:
            self.bytes += nbytes
            self.conns += conns
            if error is not None:
                self.errors += 1
                if len(self.error_samples) < 5:
                    self.error_samples.append(str(error))

    def add_socket(self, sock):
        with self.lock:
            self.sockets.add(sock)

    def remove_socket(self, sock):
        with self.lock:
            self.sockets.discard(sock)

    def close_all(self):
        with self.lock:
            socks = list(self.sockets)
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


def bulk_worker(target, payload, stop, state, barrier):
    barrier.wait()
    while not stop.is_set():
        s = None
        stage = "connect"
        try:
            s = socket.create_connection(target_tuple(target), timeout=5.0)
            state.add_socket(s)
            s.settimeout(15.0)
            stage = "send"
            s.sendall(payload)
            stage = "recv"
            received = bytearray()
            need = len(payload)
            while len(received) < need:
                chunk = s.recv(min(65536, need - len(received)))
                if not chunk:
                    raise RuntimeError("eof before echo complete")
                received.extend(chunk)
            if bytes(received) != payload:
                raise RuntimeError("echo payload mismatch")
            # Avoid TIME_WAIT exhaustion in the benchmark namespace.
            stage = "close"
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            state.remove_socket(s)
            s.close()
            s = None
            state.add(len(payload), 1)
        except Exception as exc:
            if not stop.is_set():
                state.add(0, 0, f"{stage}: {exc!r}")
        finally:
            if s is not None:
                state.remove_socket(s)
                try:
                    s.close()
                except OSError:
                    pass


def run_bulk(target, payload_size, concurrency, seconds, pid):
    payload = bytes((65 + (i % 23)) for i in range(payload_size))
    state = BulkState()
    stop = threading.Event()
    barrier = threading.Barrier(concurrency + 1)
    threads = [
        threading.Thread(
            target=bulk_worker,
            args=(target, payload, stop, state, barrier),
            daemon=True,
        )
        for _ in range(concurrency)
    ]
    cpu0 = proc_cpu_ticks(pid) if pid else 0
    rss0 = proc_mem_kb(pid) if pid else 0
    hwm0 = proc_mem_kb(pid, "VmHWM") if pid else 0
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    barrier.wait()
    time.sleep(seconds)
    stop.set()
    deadline = time.time() + 20.0
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.time()))
    forced_aborts = sum(1 for t in threads if t.is_alive())
    if forced_aborts:
        state.close_all()
        for t in threads:
            t.join(timeout=0.5)
    elapsed = time.perf_counter() - t0
    cpu1 = proc_cpu_ticks(pid) if pid else 0
    rss1 = proc_mem_kb(pid) if pid else 0
    hwm1 = proc_mem_kb(pid, "VmHWM") if pid else 0
    hz = os.sysconf("SC_CLK_TCK")
    cpu_pct = ((cpu1 - cpu0) / hz / elapsed * 100.0) if pid else None
    return {
        "concurrency": concurrency,
        "payload_bytes": payload_size,
        "seconds": elapsed,
        "connections": state.conns,
        "bytes": state.bytes,
        "errors": state.errors,
        "forced_aborts": forced_aborts,
        "error_samples": state.error_samples,
        "throughput_mbps": state.bytes / elapsed / 1e6,
        "conns_per_sec": state.conns / elapsed,
        "cpu_percent": cpu_pct,
        "rss_kb_before": rss0,
        "rss_kb_after": rss1,
        "rss_hwm_kb": max(hwm0, hwm1),
        "rss_delta_kb_per_conn": ((rss1 - rss0) / concurrency) if pid else None,
    }


def run_conn_rate(target, concurrency, seconds, pid):
    payload = b"ping-pong-16byte"
    state = BulkState()
    stop = threading.Event()
    barrier = threading.Barrier(concurrency + 1)
    threads = [
        threading.Thread(
            target=bulk_worker,
            args=(target, payload, stop, state, barrier),
            daemon=True,
        )
        for _ in range(concurrency)
    ]
    cpu0 = proc_cpu_ticks(pid) if pid else 0
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    barrier.wait()
    time.sleep(seconds)
    stop.set()
    deadline = time.time() + 8.0
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.time()))
    forced_aborts = sum(1 for t in threads if t.is_alive())
    if forced_aborts:
        state.close_all()
        for t in threads:
            t.join(timeout=0.5)
    elapsed = time.perf_counter() - t0
    cpu1 = proc_cpu_ticks(pid) if pid else 0
    hz = os.sysconf("SC_CLK_TCK")
    return {
        "concurrency": concurrency,
        "seconds": elapsed,
        "connections": state.conns,
        "errors": state.errors,
        "forced_aborts": forced_aborts,
        "conns_per_sec": state.conns / elapsed,
        "cpu_percent": ((cpu1 - cpu0) / hz / elapsed * 100.0) if pid else None,
    }


def latency_block(target, kind, samples):
    values = []
    for _ in range(samples):
        if kind == "connect":
            values.append(connect_only(target))
        elif kind == "http":
            c, ttfb = http_sample(target)
            values.append({"connect_ms": c, "ttfb_ms": ttfb})
        elif kind == "tls":
            c, hs, ttfb = tls_sample(target)
            values.append({"connect_ms": c, "handshake_ms": hs, "ttfb_ms": ttfb})
    return values


def summarize_latency(kind, repeats):
    flat = [v for r in repeats for v in r]
    if kind == "connect":
        vals = flat
        return {
            "samples": len(vals),
            "median_ms": median(vals),
            "p95_ms": percentile(vals, 95),
            "p99_ms": percentile(vals, 99),
        }
    out = {"samples": len(flat)}
    for key in flat[0].keys():
        vals = [x[key] for x in flat]
        out[key.replace("_ms", "")] = {
            "median_ms": median(vals),
            "p95_ms": percentile(vals, 95),
            "p99_ms": percentile(vals, 99),
        }
    return out


def stats_delta(before, after, keys):
    out = {}
    for key in keys:
        out[key] = int(after.get(key, 0)) - int(before.get(key, 0))
    return out


def environment_info():
    cpu = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    mem = ""
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass

    def cmd(args):
        try:
            return subprocess.check_output(args, text=True).strip().splitlines()[0]
        except Exception:
            return "unavailable"

    return {
        "cpu_model": cpu,
        "mem_total": mem,
        "kernel": platform.release(),
        "machine": platform.machine(),
        "rustc": cmd(["rustc", "--version"]),
        "cargo": cmd(["cargo", "--version"]),
        "python": platform.python_version(),
        "nft": cmd(["nft", "--version"]),
        "curl": cmd(["curl", "--version"]),
        "topology": "root netns (client + daemon + mock proxy) <-> veth 198.51.100.0/24 <-> peer netns (mock origins); listener 127.0.0.1:17890",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--config-cache", required=True)
    ap.add_argument("--config-nocache", required=True)
    ap.add_argument("--proxy-stats", required=True)
    ap.add_argument("--origin-direct", required=True)
    ap.add_argument("--origin-fallback", required=True)
    ap.add_argument("--http-direct", required=True)
    ap.add_argument("--http-fallback", required=True)
    ap.add_argument("--tls-direct", required=True)
    ap.add_argument("--tls-fallback", required=True)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--latency-samples", type=int, default=30)
    ap.add_argument("--bulk-seconds", type=float, default=1.2)
    ap.add_argument("--conn-seconds", type=float, default=1.0)
    ap.add_argument("--payload", type=int, default=1048576)
    ap.add_argument("--payload-500", type=int, default=1048576)
    ap.add_argument("--concurrency", default="1,10,100,500")
    args = ap.parse_args()

    work = Path(args.work)
    targets = {
        "baseline": {
            "echo": "198.51.100.10:18080",
            "http": "198.51.100.10:18081",
            "tls": "198.51.100.10:18444",
        },
        "direct": {
            "echo": "198.51.100.10:18080",
            "http": "198.51.100.10:18081",
            "tls": "198.51.100.10:18444",
        },
        "fallback": {
            "echo": "198.51.100.30:18080",
            "http": "198.51.100.30:18081",
            "tls": "198.51.100.30:18444",
        },
        "cached": {
            "echo": "198.51.100.30:18080",
            "http": "198.51.100.30:18081",
            "tls": "198.51.100.30:18444",
        },
    }
    concs = [int(x) for x in args.concurrency.split(",") if x]
    results = {"environment": environment_info(), "groups": {}}
    results["environment"].update(
        {
            "repeats": args.repeats,
            "latency_samples_per_repeat": args.latency_samples,
            "bulk_seconds": args.bulk_seconds,
            "conn_seconds": args.conn_seconds,
            "bulk_payload_bytes": args.payload,
            "bulk_payload_bytes_500": args.payload_500,
            "warmup": "one warmup request per target before latency/bulk; cached group prewarms all three targets",
            "loopback_note": "client and daemon share root netns and listener is loopback REDIRECT; data path crosses veth to peer netns origins. This is not internet performance.",
        }
    )

    for group in ["baseline", "direct", "fallback", "cached"]:
        print(f"[perf] group {group} start", file=sys.stderr, flush=True)
        daemon = None
        pid = None
        cfg = None
        if group != "baseline":
            cfg = args.config_nocache if group == "fallback" else args.config_cache
            daemon = start_daemon(args.bin, cfg, work)
            pid = daemon.pid
        try:
            if group == "cached":
                # prewarm failure cache for all three target ports
                for tgt in targets[group].values():
                    if tgt.endswith(":18444"):
                        tls_sample(tgt)
                    elif tgt.endswith(":18081"):
                        http_sample(tgt)
                    else:
                        s = socket.create_connection(target_tuple(tgt), timeout=5)
                        s.sendall(b"warmup")
                        s.recv(64)
                        s.close()
                time.sleep(0.2)

            lat = {}
            for kind, key in [("connect", "echo"), ("http", "http"), ("tls", "tls")]:
                # warmup one sample
                latency_block(targets[group][key], kind, 1)
                print(f"[perf] {group} latency {kind}", file=sys.stderr, flush=True)
                repeats = [
                    latency_block(targets[group][key], kind, args.latency_samples)
                    for _ in range(args.repeats)
                ]
                lat[kind] = summarize_latency(kind, repeats)
            lat["connect"]["note"] = (
                "connect latency is client-to-listener for transparent groups; upstream probe/fallback time is in TTFB"
            )
            results["groups"][group] = {"latency": lat, "bulk": {}, "conn_rate": {}, "verification": {}}

            # let the mock stats writers flush samples taken before bulk
            time.sleep(0.15)
            # bulk measurements with byte verification around the bulk phase
            stats_before = {
                "proxy": read_json(args.proxy_stats),
                "origin_direct": read_json(args.origin_direct),
                "origin_fallback": read_json(args.origin_fallback),
            }
            expected_bytes = 0
            expected_conns = 0
            for conc in concs:
                print(f"[perf] {group} bulk conc={conc}", file=sys.stderr, flush=True)
                payload = args.payload_500 if conc >= 500 else args.payload
                runs = [
                    run_bulk(targets[group]["echo"], payload, conc, args.bulk_seconds, pid)
                    for _ in range(args.repeats)
                ]
                expected_bytes += sum(r["bytes"] for r in runs)
                expected_conns += sum(r["connections"] for r in runs)
                tputs = [r["throughput_mbps"] for r in runs]
                cps = [r["conns_per_sec"] for r in runs]
                cpus = [r["cpu_percent"] for r in runs if r["cpu_percent"] is not None]
                rss = [r["rss_kb_after"] for r in runs if r["rss_kb_after"]]
                per_conn = [r["rss_delta_kb_per_conn"] for r in runs if r["rss_delta_kb_per_conn"] is not None]
                results["groups"][group]["bulk"][str(conc)] = {
                    "payload_bytes": payload,
                    "repeats": runs,
                    "median_throughput_mbps": median(tputs),
                    "p95_throughput_mbps": percentile(tputs, 95),
                    "p99_throughput_mbps": percentile(tputs, 99),
                    "median_conns_per_sec": median(cps),
                    "median_cpu_percent": median(cpus) if cpus else None,
                    "median_rss_kb": median(rss) if rss else None,
                    "median_rss_delta_kb_per_conn": median(per_conn) if per_conn else None,
                    "errors": sum(r["errors"] for r in runs),
                }
            time.sleep(0.15)
            stats_after = {
                "proxy": read_json(args.proxy_stats),
                "origin_direct": read_json(args.origin_direct),
                "origin_fallback": read_json(args.origin_fallback),
            }
            proxy_delta = stats_delta(
                stats_before["proxy"],
                stats_after["proxy"],
                ["connect_requests", "bytes_client_to_origin", "bytes_origin_to_client"],
            )
            od = stats_delta(stats_before["origin_direct"], stats_after["origin_direct"], ["application_data_bytes"])
            of = stats_delta(stats_before["origin_fallback"], stats_after["origin_fallback"], ["application_data_bytes"])
            expected_origin = "origin_fallback" if group in ("fallback", "cached") else "origin_direct"
            actual_origin = of if expected_origin == "origin_fallback" else od
            forced = sum(
                r.get("forced_aborts", 0)
                for c in concs
                for r in results["groups"][group]["bulk"][str(c)]["repeats"]
            )
            ok = (
                forced == 0
                and actual_origin["application_data_bytes"] == expected_bytes
                and (proxy_delta["bytes_client_to_origin"] == (expected_bytes if group in ("fallback", "cached") else 0))
                and (proxy_delta["connect_requests"] == (expected_conns if group in ("fallback", "cached") else 0))
            )
            results["groups"][group]["verification"] = {
                "expected_bulk_bytes": expected_bytes,
                "expected_bulk_conns": expected_conns,
                "origin_direct_app_bytes": od["application_data_bytes"],
                "origin_fallback_app_bytes": of["application_data_bytes"],
                "proxy": proxy_delta,
                "ok": ok,
                "forced_aborts": forced,
                "errors": sum(
                    results["groups"][group]["bulk"][str(c)]["errors"] for c in concs
                ),
            }

            # connection rate (new connection per second)
            print(f"[perf] {group} conn-rate", file=sys.stderr, flush=True)
            conn_runs = [
                run_conn_rate(targets[group]["echo"], 10, args.conn_seconds, pid)
                for _ in range(args.repeats)
            ]
            results["groups"][group]["conn_rate"] = {
                "concurrency": 10,
                "repeats": conn_runs,
                "median_conns_per_sec": median([r["conns_per_sec"] for r in conn_runs]),
                "p95_conns_per_sec": percentile([r["conns_per_sec"] for r in conn_runs], 95),
                "p99_conns_per_sec": percentile([r["conns_per_sec"] for r in conn_runs], 99),
                "median_cpu_percent": median([r["cpu_percent"] for r in conn_runs if r["cpu_percent"] is not None])
                if any(r["cpu_percent"] is not None for r in conn_runs)
                else None,
                "errors": sum(r["errors"] for r in conn_runs),
            }
            time.sleep(0.5)
            post = {
                "settle_seconds": 0.5,
                "rss_kb": proc_mem_kb(pid) if pid else None,
                "daemon_stats": None,
            }
            if group != "baseline":
                try:
                    out = subprocess.check_output(
                        [args.bin, "--config", cfg, "stats"], text=True, timeout=5
                    )
                    post["daemon_stats"] = json.loads(out).get("stats")
                except Exception as exc:
                    post["daemon_stats_error"] = repr(exc)
            results["groups"][group]["post_stress"] = post
        finally:
            print(f"[perf] group {group} stopping daemon", file=sys.stderr, flush=True)
            stop_daemon(daemon)
            if group != "baseline":
                time.sleep(0.2)

    Path(args.out).write_text(json.dumps(results, indent=2))
    print(f"wrote {args.out}")
    for group, data in results["groups"].items():
        b100 = data["bulk"].get("100", {})
        b1 = data["bulk"].get("1", {})
        lat = data["latency"]
        print(
            group,
            "bulk1=%.1fMB/s bulk100=%.1fMB/s" % (b1.get("median_throughput_mbps", 0), b100.get("median_throughput_mbps", 0)),
            "http_p95=%.2fms tls_p95=%.2fms" % (lat["http"]["ttfb"]["p95_ms"], lat["tls"]["ttfb"]["p95_ms"]),
            "verify=%s" % data["verification"].get("ok"),
        )


if __name__ == "__main__":
    main()
