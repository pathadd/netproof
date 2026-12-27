#!/usr/bin/env python3
"""Loopback TCP sink/proxy helpers for NetProof integration checks."""
import argparse
import os
import select
import signal
import socket
import sys
import threading
import time


def write_text(path: str, text: str) -> None:
    with open(path, "w") as handle:
        handle.write(text)


def run_server(port_file: str, ready_file: str) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    write_text(port_file, str(server.getsockname()[1]))
    if ready_file:
        write_text(ready_file, "ready")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    server.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        def handle(c: socket.socket) -> None:
            try:
                while c.recv(65536):
                    pass
            except OSError:
                pass
            finally:
                c.close()

        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    server.close()


def run_proxy(port_file: str, upstream_port: int, ready_file: str) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    write_text(port_file, str(listener.getsockname()[1]))
    if ready_file:
        write_text(ready_file, "ready")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    listener.settimeout(0.2)
    while not stop.is_set():
        try:
            client, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            upstream = socket.create_connection(("127.0.0.1", upstream_port), timeout=2)
        except OSError:
            client.close()
            continue
        sockets = [client, upstream]
        while not stop.is_set():
            try:
                readable, _, _ = select.select(sockets, [], [], 0.2)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            for source in readable:
                try:
                    data = source.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    sockets = []
                    break
                target = upstream if source is client else client
                try:
                    target.sendall(data)
                except OSError:
                    sockets = []
                    break
            if not sockets:
                break
        client.close()
        upstream.close()
    listener.close()


def run_echo_server(port: int, ready_file: str) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(16)
    if ready_file:
        write_text(ready_file, "ready")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    server.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break

        def handle(c: socket.socket) -> None:
            try:
                while True:
                    data = c.recv(4096)
                    if not data:
                        break
                    c.sendall(b"ok")
            except OSError:
                pass
            finally:
                c.close()

        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    server.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sink")
    s.add_argument("--port-file", required=True)
    s.add_argument("--ready-file", default="")
    s = sub.add_parser("proxy")
    s.add_argument("--port-file", required=True)
    s.add_argument("--upstream-port", type=int, required=True)
    s.add_argument("--ready-file", default="")
    s = sub.add_parser("echo")
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--ready-file", default="")
    args = parser.parse_args()
    if args.command == "sink":
        run_server(args.port_file, args.ready_file)
    elif args.command == "proxy":
        run_proxy(args.port_file, args.upstream_port, args.ready_file)
    else:
        run_echo_server(args.port, args.ready_file)


if __name__ == "__main__":
    main()
