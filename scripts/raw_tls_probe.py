#!/usr/bin/env python3
import argparse
import socket
import struct
import time


def client_hello(sni: str) -> bytes:
    body = bytearray()
    body += b"\x03\x03"
    body += b"\x00" * 32
    body += b"\x00"
    body += b"\x00\x02\x13\x01"
    body += b"\x01\x00"
    exts = bytearray()
    name = sni.encode()
    entry_len = 1 + 2 + len(name)
    sni_data = struct.pack(">H", entry_len) + b"\x00" + struct.pack(">H", len(name)) + name
    exts += struct.pack(">HH", 0, len(sni_data)) + sni_data
    body += struct.pack(">H", len(exts)) + exts
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    return bytes(record)


def record(content_type: int, payload: bytes) -> bytes:
    return struct.pack(">BBBH", content_type, 0x03, 0x01, len(payload)) + payload


def parse_target(text: str):
    if text.startswith("["):
        host, rest = text[1:].split("]", 1)
        port = int(rest.lstrip(":"))
        return host, port, socket.AF_INET6
    host, port = text.rsplit(":", 1)
    return host, int(port), socket.AF_INET


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--mode", choices=["ch", "ch-early", "plaintext"], required=True)
    parser.add_argument("--chunk-sizes", default="0")
    parser.add_argument("--sni", default="example.test")
    parser.add_argument("--payload", default="GET / HTTP/1.0\r\n\r\n")
    parser.add_argument("--settle-ms", type=int, default=250)
    parser.add_argument("--read-first-byte", action="store_true")
    args = parser.parse_args()

    host, port, family = parse_target(args.target)
    if args.mode == "ch":
        data = client_hello(args.sni)
    elif args.mode == "ch-early":
        data = client_hello(args.sni) + record(0x17, b"early-data")
    else:
        data = args.payload.encode()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    sock.connect((host, port))
    sizes = [int(x) for x in args.chunk_sizes.split(",") if x.strip()]
    if not sizes or sizes == [0]:
        sock.sendall(data)
    else:
        idx = 0
        offset = 0
        while offset < len(data):
            limit = sizes[idx % len(sizes)]
            idx += 1
            end = min(len(data), offset + limit)
            sock.sendall(data[offset:end])
            offset = end
            time.sleep(0.002)
    if args.read_first_byte:
        try:
            first = sock.recv(1)
            if first:
                print(f"first_byte={first.hex()}")
        except Exception:
            pass
    try:
        sock.settimeout(0.15)
        while sock.recv(4096):
            pass
    except Exception:
        pass
    time.sleep(max(0, args.settle_ms) / 1000.0)
    sock.close()


if __name__ == "__main__":
    main()
