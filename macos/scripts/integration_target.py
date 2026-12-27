#!/usr/bin/env python3
"""Ordinary-user traffic generator for NetProof integration checks.

This script intentionally performs only local/loopback traffic. It is not part of
the NetProof runtime and is used by the integration test harness.
"""
import argparse
import os
import socket
import subprocess
import sys
import threading
import time


def dns_query(domain: str) -> bytes:
    header = bytes([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
    body = b""
    for label in domain.split("."):
        body += bytes([len(label)]) + label.encode()
    return header + body + b"\x00\x00\x01\x00\x01"


def wait_for_file(path: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["idle", "loopback", "dns", "existing", "proxy", "spawn", "flood", "mixed"])
    parser.add_argument("--duration", type=float, default=4.0)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--ready-file", default="")
    parser.add_argument("--go-file", default="")
    args = parser.parse_args()

    if args.mode == "idle":
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        time.sleep(args.duration)
        return

    if args.mode == "loopback":
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def accept_once() -> None:
            conn, _ = server.accept()
            conn.recv(4096)
            time.sleep(0.5)
            conn.sendall(b"ok")
            conn.close()
            server.close()

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        time.sleep(0.2)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(("127.0.0.1", port))
        client.sendall(b"x" * 512)
        client.recv(64)
        client.close()
        thread.join(timeout=2)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(b"udp-loopback-payload", ("127.0.0.1", 54321))
        time.sleep(0.25)
        udp.close()
        time.sleep(0.3)
        return

    if args.mode == "dns":
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(dns_query("privacy.example"), ("127.0.0.1", 53))
        time.sleep(0.25)
        udp.close()
        time.sleep(0.3)
        return

    if args.mode == "existing":
        port = args.port
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(("127.0.0.1", port))
        client.sendall(b"established-before-monitor")
        # Keep this long-lived connection idle while NetProof takes its baseline.
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        time.sleep(args.duration)
        client.close()
        return

    if args.mode == "proxy":
        port = args.port
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(("127.0.0.1", port))
        time.sleep(0.2)
        for _ in range(3):
            client.sendall(b"x" * 256)
            time.sleep(0.25)
        client.close()
        time.sleep(0.3)
        return

    if args.mode == "spawn":
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        code = (
            "import socket,time;"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
            "s.sendto(b'child-udp',('127.0.0.1',54322));"
            "time.sleep(0.3);s.close()"
        )
        child = subprocess.Popen([sys.executable, "-c", code])
        child.wait()
        time.sleep(0.3)
        return

    if args.mode == "flood":
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        stop = threading.Event()

        def worker() -> None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            payload = b"z" * 1200
            while not stop.is_set():
                for _ in range(2000):
                    s.sendto(payload, ("127.0.0.1", 54323))
            s.close()

        workers = [threading.Thread(target=worker) for _ in range(6)]
        for worker in workers:
            worker.start()
        time.sleep(args.duration)
        stop.set()
        for worker in workers:
            worker.join()
        return

    if args.mode == "mixed":
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.recv(4096)
                    time.sleep(0.3)
                    conn.sendall(b"ok")
                finally:
                    conn.close()

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()
        print(f"READY {os.getpid()}", flush=True)
        if args.ready_file:
            open(args.ready_file, "w").close()
        if args.go_file:
            wait_for_file(args.go_file)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(("127.0.0.1", port))
        client.sendall(b"mixed" * 100)
        client.recv(64)
        client.close()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(dns_query("mixed.example"), ("127.0.0.1", 53))
        udp.sendto(b"plain-udp", ("127.0.0.1", 54324))
        time.sleep(0.25)
        udp.close()
        child = subprocess.Popen([sys.executable, "-c", (
            "import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
            "s.sendto(b'child',('127.0.0.1',54325));time.sleep(0.2);s.close()"
        )])
        child.wait()
        time.sleep(0.4)
        stop.set()
        server_thread.join(timeout=2)


if __name__ == "__main__":
    main()
