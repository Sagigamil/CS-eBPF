#!/usr/bin/env python3
#
# Trace IPv4 TCP send/receive activity and print HTTP JSON responses.
# Uses BCC kprobes; does not use attach_raw_socket.
#
# Big picture:
# 1. This Python file runs in user space.
# 2. It reads tcp_http_trace.bpf.c, which is the small eBPF program.
# 3. BCC compiles that C code into eBPF bytecode and loads it into the kernel.
# 4. The kernel runs the eBPF functions whenever tcp_sendmsg/tcp_recvmsg run.
# 5. The eBPF code sends compact events back here through a perf buffer.
# 6. Python formats those events and parses HTTP JSON from the captured bytes.

from __future__ import print_function

import argparse
import ctypes as ct
import json
import re
import socket
from collections import defaultdict
from pathlib import Path
from struct import pack
from time import strftime

from bcc import BPF


MAX_DATA = 4096
MAX_CHUNKS = 16
BPF_SOURCE_PATH = Path(__file__).with_name("tcp_http_trace.bpf.c")


class Event(ct.Structure):
    """ctypes mirror of struct event_t emitted by the eBPF program.

    The eBPF program sends raw bytes to user space. ctypes needs to know the
    exact field order and field sizes so Python can decode those bytes as the
    same struct that was created in tcp_http_trace.bpf.c.
    """

    _fields_ = [
        ("ts_ns", ct.c_ulonglong),
        ("pid", ct.c_uint),
        ("saddr", ct.c_uint),
        ("daddr", ct.c_uint),
        ("lport", ct.c_ushort),
        ("dport", ct.c_ushort),
        ("direction", ct.c_ubyte),
        ("offset", ct.c_uint),
        ("data_len", ct.c_uint),
        ("copied", ct.c_uint),
        ("task", ct.c_char * 16),
        ("data", ct.c_char * MAX_DATA),
    ]


def ip(addr):
    """Convert a little-endian IPv4 integer from the kernel socket tuple to text.

    Kernel socket fields store IPv4 addresses as 32-bit integers. inet_ntop()
    expects packed bytes, so pack("I", addr) turns the integer into the byte
    layout used by the current machine.
    """

    return socket.inet_ntop(socket.AF_INET, pack("I", addr))


def printable_payload(raw):
    """Return payload bytes as readable text while replacing binary noise.

    Some TCP payloads are not HTTP text. This helper keeps normal printable
    characters and whitespace, and replaces other bytes with dots so optional
    debug output does not break the terminal.
    """

    text = raw.decode("utf-8", "replace")
    return "".join(ch if ch == "\n" or ch == "\r" or ch == "\t" or 32 <= ord(ch) < 127 else "." for ch in text)


def extract_json_from_http(buffer):
    """Extract and pretty-print a complete JSON body from an HTTP response buffer.

    TCP is a stream, so one recv event may contain only part of an HTTP response.
    The caller appends chunks into a per-connection buffer and calls this until
    the headers and the body are both present. It supports normal Content-Length
    responses and Transfer-Encoding: chunked responses.
    """

    marker = b"\r\n\r\n"
    header_end = buffer.find(marker)
    if header_end == -1:
        # Headers are incomplete. Keep the current buffer and wait for more TCP.
        return None, buffer

    headers = buffer[:header_end].decode("iso-8859-1", "replace")
    header_map = parse_http_headers(headers)
    body = buffer[header_end + len(marker):]

    if "chunked" in header_map.get("transfer-encoding", "").lower():
        decoded, complete = decode_chunked_body(body)
        if not complete:
            return None, buffer
        body = decoded
    else:
        content_length = header_map.get("content-length")
        if content_length is not None:
            try:
                expected = int(content_length)
            except ValueError:
                return None, buffer
            if len(body) < expected:
                # Body is incomplete. Keep buffering until Content-Length is met.
                return None, buffer
            body = body[:expected]

    stripped = body.strip()
    if not stripped:
        return None, buffer

    try:
        parsed = json.loads(stripped.decode("utf-8"))
    except Exception:
        # This was HTTP, but not a JSON body we can parse.
        return None, buffer

    # JSON was fully parsed. Clear this connection buffer by returning b"".
    return json.dumps(parsed, indent=2, sort_keys=True), b""


def parse_http_headers(headers):
    """Return lower-case HTTP header names mapped to their latest value."""

    parsed = {}
    for line in headers.splitlines()[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        parsed[name.strip().lower()] = value.strip()
    return parsed


def decode_chunked_body(body):
    """Decode an HTTP chunked body if the terminating zero chunk has arrived."""

    decoded = bytearray()
    pos = 0

    while True:
        line_end = body.find(b"\r\n", pos)
        if line_end == -1:
            return None, False

        size_line = body[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return None, False

        chunk_start = line_end + 2
        chunk_end = chunk_start + chunk_size
        if len(body) < chunk_end + 2:
            return None, False

        if chunk_size == 0:
            return bytes(decoded), True

        decoded.extend(body[chunk_start:chunk_end])
        pos = chunk_end + 2


def build_bpf_text(port, pid):
    """Load the eBPF C source and patch kernel/version-specific placeholders.

    BCC compiles C at runtime. Before compilation, Python replaces a few tokens:
    MAX_DATA/MAX_CHUNKS, the right iov_iter field name for this kernel, optional
    ITER_UBUF support, and the selected TCP port/PID filters.
    """

    text = BPF_SOURCE_PATH.read_text()
    text = text.replace("__MAX_DATA__", str(MAX_DATA))
    text = text.replace("__MAX_CHUNKS__", str(MAX_CHUNKS))

    # msg_iter is a kernel iov_iter. It has a field that tells us which backing
    # storage type is used, for example ITER_IOVEC for a userspace struct iovec.
    # Linux renamed that field across kernel versions. BCC can inspect the
    # running kernel's struct layout, so the same script works on both names.
    if BPF.kernel_struct_has_field(b"iov_iter", b"iter_type") == 1:
        text = text.replace("__ITER_TYPE_FIELD__", "iter_type")
    else:
        text = text.replace("__ITER_TYPE_FIELD__", "type")

    # Newer kernels can store a single userspace buffer directly in
    # iov_iter.ubuf, represented by ITER_UBUF. Older kernels do not have that
    # field, so we remove this branch before compiling the eBPF program.
    if BPF.kernel_struct_has_field(b"iov_iter", b"ubuf") == 1:
        text = text.replace(
            "__ITER_UBUF_CASE__",
            """
    if (iter_type == ITER_UBUF) {
        bpf_probe_read_kernel(&base, sizeof(base), &msg->msg_iter.ubuf);
        return base;
    }
""",
        )
    else:
        text = text.replace("__ITER_UBUF_CASE__", "")

    # Keep the default output focused on plain HTTP. --port 0 removes the filter.
    if port:
        text = text.replace(
            "__PORT_FILTER__",
            "if (event->lport != %d && event->dport != %d) { return 0; }" % (port, port),
        )
    else:
        text = text.replace("__PORT_FILTER__", "")

    if pid:
        text = text.replace("__PID_FILTER__", "if (pid != %d) { return 0; }" % pid)
    else:
        text = text.replace("__PID_FILTER__", "")
    return text


def main():
    """Parse CLI flags, attach TCP kprobes, and print captured HTTP events.

    The important line is BPF(text=bpf_text): that is where BCC compiles the C
    file and loads it into the kernel. The attach_kprobe calls decide which
    kernel functions will trigger our eBPF functions.
    """

    parser = argparse.ArgumentParser(description="Trace TCP HTTP traffic using eBPF kprobes")
    parser.add_argument("-p", "--port", type=int, default=80, help="TCP port to trace; use 0 for all ports")
    parser.add_argument("--pid", type=int, help="trace only this process ID")
    parser.add_argument("--show-payload", action="store_true", help="print captured payload chunks")
    parser.add_argument("--ebpf", action="store_true", help="print generated eBPF C and exit")
    args = parser.parse_args()

    bpf_text = build_bpf_text(args.port, args.pid)
    if args.ebpf:
        print(bpf_text)
        return

    # Compile and load the generated eBPF C program. This requires root because
    # the kernel is receiving a new verified eBPF program and kprobe hooks.
    bpf = BPF(text=bpf_text)

    # tcp_sendmsg runs when a process sends TCP data. It gives us the socket,
    # the message buffer, and the requested send size in one probe.
    bpf.attach_kprobe(event="tcp_sendmsg", fn_name="trace_tcp_sendmsg")

    # tcp_recvmsg needs two probes: at entry we remember the socket/message
    # pointers, and at return we know how many bytes the kernel copied.
    bpf.attach_kprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_entry")
    bpf.attach_kretprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_return")

    # Keyed by process and 4-tuple so partial TCP chunks from the same response
    # can be assembled before trying to parse the HTTP JSON body.
    response_buffers = defaultdict(bytes)
    filters = []
    if args.port:
        filters.append("port %d" % args.port)
    if args.pid:
        filters.append("pid %d" % args.pid)
    print("Tracing IPv4 TCP%s. Run: curl http://jsonplaceholder.typicode.com/todos/1" %
          ((" " + ", ".join(filters)) if filters else ""), flush=True)
    print("%-8s %-6s %-16s %-22s %-22s %s" %
          ("TIME", "DIR", "COMM", "CLIENT", "SERVER", "BYTES"), flush=True)

    def handle_event(cpu, data, size):
        """Decode one perf-buffer event and print flow metadata and JSON bodies.

        This callback runs in user space. BCC calls it whenever the kernel eBPF
        program submits an event to the perf buffer named "events".
        """

        # Interpret the raw perf-buffer bytes as the Event struct defined above.
        event = ct.cast(data, ct.POINTER(Event)).contents
        payload = bytes(event.data[:event.data_len])
        direction = "OUT" if event.direction == 1 else "IN"
        client = "%s:%d" % (ip(event.saddr), event.lport)
        server = "%s:%d" % (ip(event.daddr), event.dport)
        comm = event.task.decode("utf-8", "replace").rstrip("\x00")

        print("%-8s %-6s %-16s %-22s %-22s %d-%d/%d" %
              (strftime("%H:%M:%S"), direction, comm, client, server,
               event.offset, event.offset + event.data_len, event.copied),
              flush=True)

        if args.show_payload and payload:
            print(printable_payload(payload), flush=True)

        if event.direction == 2 and payload:
            # Only incoming payloads can contain the HTTP response JSON body.
            key = (event.pid, event.saddr, event.lport, event.daddr, event.dport)
            response_buffers[key] += payload
            extracted, remaining = extract_json_from_http(response_buffers[key])
            response_buffers[key] = remaining
            if extracted:
                print("HTTP JSON response from %s to %s:" % (server, client), flush=True)
                print(extracted, flush=True)

    def handle_lost_events(cpu, count):
        """Report perf-buffer drops when user space cannot keep up."""

        print("Lost %d events on CPU %d" % (count, cpu), flush=True)

    # Open the channel from kernel eBPF to Python. The map name "events" matches
    # BPF_PERF_OUTPUT(events) in the C file.
    bpf["events"].open_perf_buffer(handle_event, lost_cb=handle_lost_events, page_cnt=256)
    try:
        # Block forever, waking up whenever the kernel sends events.
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print(flush=True)


if __name__ == "__main__":
    main()
