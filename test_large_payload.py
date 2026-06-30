#!/usr/bin/env python3
"""Exercise the tracer's large payload chunking path.

This is an integration-style test/demo. It starts a local HTTP server and a
local client, runs tcp_http_trace.py against that port, and verifies that the
trace output contains multiple 4096-byte chunks for one large send/recv.

Run from this directory:

    sudo python3 test_large_payload.py
"""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


HOST = "127.0.0.1"
REQUEST_SIZE = 50_000
RESPONSE_SIZE = 50_000
TRACE_STARTUP_SECONDS = 6
TRACE_DRAIN_SECONDS = 2


def recv_exact(conn, size):
    """Read exactly size bytes from a socket."""

    chunks = []
    remaining = size
    while remaining > 0:
        chunk = conn.recv(min(65536, remaining))
        if not chunk:
            raise RuntimeError("socket closed before expected data arrived")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def run_large_http_server(listener, ready):
    """Serve one large POST request and return one large JSON response."""

    ready.set()
    conn, _ = listener.accept()
    with conn:
        request = b""
        while b"\r\n\r\n" not in request:
            request += conn.recv(4096)

        headers, body = request.split(b"\r\n\r\n", 1)
        content_length = 0
        for line in headers.decode("iso-8859-1").splitlines():
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":", 1)[1].strip())
                break

        if len(body) < content_length:
            body += recv_exact(conn, content_length - len(body))

        response_body = json.dumps({"data": "y" * RESPONSE_SIZE}).encode()
        response_headers = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + b"Content-Length: "
            + str(len(response_body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
        )
        conn.sendall(response_headers + response_body)


def run_large_http_client(port):
    """Send a large POST body and read the full JSON response."""

    request_body = b"x" * REQUEST_SIZE
    request_headers = (
        b"POST /large HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Type: application/octet-stream\r\n"
        + b"Content-Length: "
        + str(len(request_body)).encode()
        + b"\r\nConnection: close\r\n\r\n"
    )

    with socket.create_connection((HOST, port)) as sock:
        sock.sendall(request_headers + request_body)
        response = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            response += chunk

    return response


def start_tracer(port, output_path):
    """Start the tracer subprocess for the local test port."""

    python = sys.executable
    command = [python, "-u", "tcp_http_trace.py", "--port", str(port)]
    if os.geteuid() != 0:
        command.insert(0, "sudo")

    output = open(output_path, "w")
    process = subprocess.Popen(
        command,
        cwd=Path(__file__).resolve().parent,
        stdout=output,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return process, output


def stop_tracer(process, output):
    """Terminate the tracer and close its output file."""

    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    output.close()


def assert_trace(trace):
    """Validate that the trace proves large payload chunking worked."""

    out_chunks = re.findall(r" OUT\s+python3\s+\S+\s+\S+\s+4096-8192/(\d+)", trace)
    in_chunks = re.findall(r" IN\s+python3\s+\S+\s+\S+\s+4096-8192/(\d+)", trace)
    tail_chunks = re.findall(r" (?:IN|OUT)\s+python3\s+\S+\s+\S+\s+49152-(\d+)/\1", trace)

    failures = []
    if not out_chunks:
        failures.append("expected at least one large outgoing chunk series")
    if not in_chunks:
        failures.append("expected at least one large incoming chunk series")
    if not tail_chunks:
        failures.append("expected a final non-4096-byte tail chunk")
    if "HTTP JSON response from" not in trace:
        failures.append("expected parsed JSON response output")
    if "Lost " in trace:
        failures.append("perf buffer reported lost events")

    if failures:
        interesting_lines = [
            line for line in trace.splitlines()
            if re.search(r"\b(IN|OUT)\b|HTTP JSON response|Lost ", line)
        ]
        print("\n".join(interesting_lines[-80:]))
        raise AssertionError("; ".join(failures))


def main():
    """Run the large-payload tracer test."""

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    ready = threading.Event()
    server = threading.Thread(target=run_large_http_server, args=(listener, ready))
    server.start()
    ready.wait(timeout=2)

    with tempfile.NamedTemporaryFile(prefix="tcp_http_trace_large_", suffix=".log", delete=False) as trace_file:
        trace_path = trace_file.name

    tracer, tracer_output = start_tracer(port, trace_path)
    try:
        time.sleep(TRACE_STARTUP_SECONDS)
        response = run_large_http_client(port)
        server.join(timeout=5)
        time.sleep(TRACE_DRAIN_SECONDS)
    finally:
        stop_tracer(tracer, tracer_output)
        listener.close()

    if b"\r\n\r\n" not in response:
        raise AssertionError("client did not receive complete HTTP response headers")

    response_body = response.split(b"\r\n\r\n", 1)[1]
    parsed = json.loads(response_body.decode())
    if len(parsed.get("data", "")) != RESPONSE_SIZE:
        raise AssertionError("client did not receive expected large JSON body")

    trace = Path(trace_path).read_text()
    assert_trace(trace)

    print("large payload tracer test passed")
    print("trace log:", trace_path)


if __name__ == "__main__":
    main()
