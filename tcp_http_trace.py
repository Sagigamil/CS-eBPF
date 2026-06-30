#!/usr/bin/env python3
#
# Trace IPv4 TCP send/receive activity and print HTTP JSON responses.
# Uses BCC kprobes; does not use attach_raw_socket.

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
BPF_SOURCE_PATH = Path(__file__).with_name("tcp_http_trace.bpf.c")


class Event(ct.Structure):
    """ctypes mirror of struct event_t emitted by the eBPF program."""

    _fields_ = [
        ("ts_ns", ct.c_ulonglong),
        ("pid", ct.c_uint),
        ("saddr", ct.c_uint),
        ("daddr", ct.c_uint),
        ("lport", ct.c_ushort),
        ("dport", ct.c_ushort),
        ("direction", ct.c_ubyte),
        ("data_len", ct.c_uint),
        ("copied", ct.c_uint),
        ("task", ct.c_char * 16),
        ("data", ct.c_char * MAX_DATA),
    ]


def ip(addr):
    """Convert a little-endian IPv4 integer from the kernel socket tuple to text."""

    return socket.inet_ntop(socket.AF_INET, pack("I", addr))


def printable_payload(raw):
    """Return payload bytes as readable text while replacing binary noise."""

    text = raw.decode("utf-8", "replace")
    return "".join(ch if ch == "\n" or ch == "\r" or ch == "\t" or 32 <= ord(ch) < 127 else "." for ch in text)


def extract_json_from_http(buffer):
    """Extract and pretty-print a complete JSON body from an HTTP response buffer."""

    marker = b"\r\n\r\n"
    header_end = buffer.find(marker)
    if header_end == -1:
        return None, buffer

    headers = buffer[:header_end].decode("iso-8859-1", "replace")
    body = buffer[header_end + len(marker):]

    match = re.search(r"(?im)^content-length:\s*(\d+)\s*$", headers)
    if match:
        expected = int(match.group(1))
        if len(body) < expected:
            return None, buffer
        body = body[:expected]

    stripped = body.strip()
    if not stripped:
        return None, buffer

    try:
        parsed = json.loads(stripped.decode("utf-8"))
    except Exception:
        return None, buffer

    return json.dumps(parsed, indent=2, sort_keys=True), b""


def build_bpf_text(port):
    """Load the eBPF C source and patch kernel/version-specific placeholders."""

    text = BPF_SOURCE_PATH.read_text()
    text = text.replace("__MAX_DATA__", str(MAX_DATA))
    if BPF.kernel_struct_has_field(b"iov_iter", b"iter_type") == 1:
        text = text.replace("__ITER_TYPE_FIELD__", "iter_type")
    else:
        text = text.replace("__ITER_TYPE_FIELD__", "type")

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

    if port:
        text = text.replace(
            "__PORT_FILTER__",
            "if (event->lport != %d && event->dport != %d) { return 0; }" % (port, port),
        )
    else:
        text = text.replace("__PORT_FILTER__", "")
    return text


def main():
    """Parse CLI flags, attach TCP kprobes, and print captured HTTP events."""

    parser = argparse.ArgumentParser(description="Trace TCP HTTP traffic using eBPF kprobes")
    parser.add_argument("-p", "--port", type=int, default=80, help="TCP port to trace; use 0 for all ports")
    parser.add_argument("--show-payload", action="store_true", help="print captured payload chunks")
    parser.add_argument("--ebpf", action="store_true", help="print generated eBPF C and exit")
    args = parser.parse_args()

    bpf_text = build_bpf_text(args.port)
    if args.ebpf:
        print(bpf_text)
        return

    bpf = BPF(text=bpf_text)
    bpf.attach_kprobe(event="tcp_sendmsg", fn_name="trace_tcp_sendmsg")
    bpf.attach_kprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_entry")
    bpf.attach_kretprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_return")

    response_buffers = defaultdict(bytes)
    print("Tracing IPv4 TCP%s. Run: curl http://jsonplaceholder.typicode.com/todos/1" %
          ((" port %d" % args.port) if args.port else ""), flush=True)
    print("%-8s %-6s %-16s %-22s %-22s %s" %
          ("TIME", "DIR", "COMM", "CLIENT", "SERVER", "BYTES"), flush=True)

    def handle_event(cpu, data, size):
        """Decode one perf-buffer event and print flow metadata and JSON bodies."""

        event = ct.cast(data, ct.POINTER(Event)).contents
        payload = bytes(event.data[:event.data_len])
        direction = "OUT" if event.direction == 1 else "IN"
        client = "%s:%d" % (ip(event.saddr), event.lport)
        server = "%s:%d" % (ip(event.daddr), event.dport)
        comm = event.task.decode("utf-8", "replace").rstrip("\x00")

        print("%-8s %-6s %-16s %-22s %-22s %d/%d" %
              (strftime("%H:%M:%S"), direction, comm, client, server, event.data_len, event.copied),
              flush=True)

        if args.show_payload and payload:
            print(printable_payload(payload), flush=True)

        if event.direction == 2 and payload:
            key = (event.pid, event.saddr, event.lport, event.daddr, event.dport)
            response_buffers[key] += payload
            extracted, remaining = extract_json_from_http(response_buffers[key])
            response_buffers[key] = remaining
            if extracted:
                print("HTTP JSON response from %s to %s:" % (server, client), flush=True)
                print(extracted, flush=True)

    bpf["events"].open_perf_buffer(handle_event)
    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print(flush=True)


if __name__ == "__main__":
    main()
