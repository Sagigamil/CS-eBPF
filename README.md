# eBPF TCP HTTP Trace

Small BCC/eBPF exercise implementation that uses kprobes, not `attach_raw_socket`,
to observe IPv4 TCP traffic and print HTTP JSON responses.

## Files

- `tcp_http_trace.py` loads the eBPF program, attaches kprobes, and prints events.
- `tcp_http_trace.bpf.c` contains the eBPF C program compiled by BCC at runtime.

## Milestones

1. Trace outgoing TCP payloads with `tcp_sendmsg`.
2. Trace incoming TCP payloads with `tcp_recvmsg` / kretprobe.
3. Print client/server IPs and ports.
4. Reassemble captured HTTP response chunks in user space and print JSON bodies.

## Run

```bash
sudo python3 tcp_http_trace.py
```

In another shell:

```bash
curl http://jsonplaceholder.typicode.com/todos/1
```

Useful flags:

```bash
sudo python3 tcp_http_trace.py --show-payload
sudo python3 tcp_http_trace.py --port 0
sudo python3 tcp_http_trace.py --pid <pid>
```

## Current Scope

- IPv4 only.
- Plain HTTP only; HTTPS payload is encrypted before TCP, so kprobes at this
  layer cannot parse JSON from TLS traffic.
- Parses JSON bodies from HTTP responses that use `Content-Length` or
  `Transfer-Encoding: chunked`.
- Captures up to 4096 bytes per event and up to 16 chunks per TCP send/receive
  call, so one large call can capture up to 64KB. Larger HTTP responses are also
  assembled from multiple receive calls in user space.
