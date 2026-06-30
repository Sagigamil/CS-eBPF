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
from struct import pack
from time import strftime

from bcc import BPF


MAX_DATA = 4096

BPF_TEXT = r"""
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <linux/socket.h>
#include <linux/uio.h>
#include <bcc/proto.h>

#define MAX_DATA __MAX_DATA__
#define DIR_OUT 1
#define DIR_IN 2

struct active_t {
    struct sock *sk;
    struct msghdr *msg;
};

struct event_t {
    u64 ts_ns;
    u32 pid;
    u32 saddr;
    u32 daddr;
    u16 lport;
    u16 dport;
    u8 direction;
    u32 data_len;
    u32 copied;
    char task[TASK_COMM_LEN];
    char data[MAX_DATA];
};

BPF_HASH(active_recv, u64, struct active_t);
BPF_PERCPU_ARRAY(event_heap, struct event_t, 1);
BPF_PERF_OUTPUT(events);

static int read_sock_tuple(struct sock *sk, struct event_t *event)
{
    u16 family = 0;
    u16 dport_net = 0;

    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    if (family != AF_INET) {
        return 0;
    }

    bpf_probe_read_kernel(&event->saddr, sizeof(event->saddr),
        &sk->__sk_common.skc_rcv_saddr);
    bpf_probe_read_kernel(&event->daddr, sizeof(event->daddr),
        &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&event->lport, sizeof(event->lport),
        &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport_net, sizeof(dport_net),
        &sk->__sk_common.skc_dport);
    event->dport = ntohs(dport_net);

    __PORT_FILTER__
    return 1;
}

static void *iov_base_from_msg(struct msghdr *msg, size_t copied)
{
    void *base = 0;
    u8 iter_type = 0;
    struct iovec *iov = 0;
    size_t iov_len = 0;

    bpf_probe_read_kernel(&iter_type, sizeof(iter_type),
        &msg->msg_iter.__ITER_TYPE_FIELD__);

    if (iter_type == ITER_IOVEC) {
        bpf_probe_read_kernel(&iov, sizeof(iov), &msg->msg_iter.iov);
        if (iov == 0) {
            return 0;
        }
        bpf_probe_read_kernel(&base, sizeof(base), &iov->iov_base);
        bpf_probe_read_kernel(&iov_len, sizeof(iov_len), &iov->iov_len);
        if (copied > iov_len) {
            copied = iov_len;
        }
        return base;
    }

__ITER_UBUF_CASE__

    return 0;
}

static int submit_event(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg,
    int copied, u8 direction)
{
    if (copied <= 0) {
        return 0;
    }

    u32 zero = 0;
    struct event_t *event = event_heap.lookup(&zero);
    if (event == 0) {
        return 0;
    }

    if (!read_sock_tuple(sk, event)) {
        return 0;
    }

    size_t read_len = copied;
    if (read_len > MAX_DATA) {
        read_len = MAX_DATA;
    }

    void *base = iov_base_from_msg(msg, read_len);
    if (base == 0) {
        return 0;
    }

    event->ts_ns = bpf_ktime_get_ns();
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->direction = direction;
    event->copied = copied;
    event->data_len = read_len;
    bpf_get_current_comm(&event->task, sizeof(event->task));
    bpf_probe_read_user(event->data, read_len, base);
    events.perf_submit(ctx, event, sizeof(*event));
    return 0;
}

int trace_tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size)
{
    return submit_event(ctx, sk, msg, (int)size, DIR_OUT);
}

int trace_tcp_recvmsg_entry(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct active_t active = {};
    active.sk = sk;
    active.msg = msg;
    active_recv.update(&pid_tgid, &active);
    return 0;
}

int trace_tcp_recvmsg_return(struct pt_regs *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct active_t *active = active_recv.lookup(&pid_tgid);
    if (active == 0) {
        return 0;
    }

    int copied = PT_REGS_RC(ctx);
    submit_event(ctx, active->sk, active->msg, copied, DIR_IN);
    active_recv.delete(&pid_tgid);
    return 0;
}
"""


class Event(ct.Structure):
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
    return socket.inet_ntop(socket.AF_INET, pack("I", addr))


def printable_payload(raw):
    text = raw.decode("utf-8", "replace")
    return "".join(ch if ch == "\n" or ch == "\r" or ch == "\t" or 32 <= ord(ch) < 127 else "." for ch in text)


def extract_json_from_http(buffer):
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
    text = BPF_TEXT.replace("__MAX_DATA__", str(MAX_DATA))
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
