#!/usr/bin/env python3
"""Lightweight TCP latency and bandwidth shaping proxy for Docker E2E tests.

Used automatically by conftest.py when kernel sch_netem is unavailable on the host.
Listens on LISTEN_HOST:LISTEN_PORT and forwards TCP streams to TARGET_HOST:TARGET_PORT,
applying configurable per-RTT socket delay (DELAY_MS) and token-bucket bandwidth cap
(RATE_MBPS).
"""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading
import time


class TokenBucket:
    """Thread-safe byte-rate limiter."""

    def __init__(self, rate_mbps: float) -> None:
        self.bytes_per_sec = (rate_mbps * 1_000_000.0) / 8.0 if rate_mbps > 0 else 0.0
        self.capacity = max(self.bytes_per_sec * 0.1, 65536.0) if self.bytes_per_sec > 0 else 0.0
        self.tokens = self.capacity
        self.last = time.monotonic()
        self.lock = threading.Lock()

    def consume(self, nbytes: int) -> None:
        if self.bytes_per_sec <= 0 or nbytes <= 0:
            return
        while True:
            with self.lock:
                now = time.monotonic()
                elapsed = now - self.last
                self.last = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.bytes_per_sec)
                if self.tokens >= nbytes:
                    self.tokens -= nbytes
                    return
                needed = (nbytes - self.tokens) / self.bytes_per_sec
            time.sleep(min(needed, 0.05))


def pipe_direction(
    src: socket.socket,
    dst: socket.socket,
    half_delay_s: float,
    bucket: TokenBucket,
    stop_event: threading.Event,
) -> None:
    last_recv = 0.0
    try:
        while not stop_event.is_set():
            data = src.recv(65536)
            if not data:
                break
            now = time.monotonic()
            # Apply one-way propagation delay when a new request/response burst starts
            if half_delay_s > 0 and (now - last_recv) > 0.003:
                time.sleep(half_delay_s)
            bucket.consume(len(data))
            dst.sendall(data)
            last_recv = time.monotonic()
    except OSError:
        pass
    finally:
        stop_event.set()
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_conn(
    client: socket.socket,
    target_host: str,
    target_port: int,
    delay_ms: float,
    rate_mbps: float,
) -> None:
    upstream: socket.socket | None = None
    try:
        if delay_ms > 0:
            time.sleep((delay_ms / 2.0) / 1000.0)
        upstream = socket.create_connection((target_host, target_port), timeout=10.0)
        upstream.settimeout(None)
        client.settimeout(None)
        half_delay_s = max(0.0, delay_ms / 2.0 / 1000.0)
        up_bucket = TokenBucket(rate_mbps)
        down_bucket = TokenBucket(rate_mbps)
        stop_event = threading.Event()
        t1 = threading.Thread(
            target=pipe_direction,
            args=(client, upstream, half_delay_s, up_bucket, stop_event),
            daemon=True,
        )
        t2 = threading.Thread(
            target=pipe_direction,
            args=(upstream, client, half_delay_s, down_bucket, stop_event),
            daemon=True,
        )
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass


def main() -> None:
    listen_host = os.environ.get("SHAPER_LISTEN_HOST", "0.0.0.0")
    listen_port = int(os.environ["SHAPER_LISTEN_PORT"])
    target_host = os.environ.get("SHAPER_TARGET_HOST", "127.0.0.1")
    target_port = int(os.environ["SHAPER_TARGET_PORT"])
    delay_ms = float(os.environ.get("SHAPER_DELAY_MS", "0"))
    rate_mbps = float(os.environ.get("SHAPER_RATE_MBPS", "0"))
    pid_file = os.environ.get("SHAPER_PID_FILE", "")

    if pid_file:
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(128)
    srv.settimeout(0.5)

    stop = threading.Event()

    def _sig(_s, _f):
        stop.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    print(
        f"[tcp_shaper] {listen_host}:{listen_port} -> {target_host}:{target_port} "
        f"(delay={delay_ms}ms, rate={rate_mbps}Mbps)",
        flush=True,
    )

    while not stop.is_set():
        try:
            client, _ = srv.accept()
        except TimeoutError:
            continue
        threading.Thread(
            target=handle_conn,
            args=(client, target_host, target_port, delay_ms, rate_mbps),
            daemon=True,
        ).start()

    srv.close()
    os._exit(0)


if __name__ == "__main__":
    main()
