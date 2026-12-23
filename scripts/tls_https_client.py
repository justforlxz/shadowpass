#!/usr/bin/env python3
import argparse
import socket
import ssl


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
    parser.add_argument("--sni", default="example.test")
    parser.add_argument("--path", default="/")
    parser.add_argument("--expect", default="OK")
    args = parser.parse_args()
    host, port, family = parse_target(args.target)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(4.0)
    sock.connect((host, port))
    tls = context.wrap_socket(sock, server_hostname=args.sni)
    tls.sendall(
        f"GET {args.path} HTTP/1.0\r\nHost: {args.sni}\r\nConnection: close\r\n\r\n".encode()
    )
    data = bytearray()
    tls.settimeout(4.0)
    try:
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    except Exception:
        pass
    text = data.decode("utf-8", "replace")
    print(text)
    if args.expect and args.expect not in text:
        raise SystemExit(f"expected response body to contain {args.expect!r}")


if __name__ == "__main__":
    main()
