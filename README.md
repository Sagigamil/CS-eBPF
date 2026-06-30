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

## How It Works

This project has two parts:

- A Python userspace loader: `tcp_http_trace.py`
- A C eBPF program: `tcp_http_trace.bpf.c`

The Python process starts first. It reads the C file, replaces a few placeholders
such as `MAX_DATA`, `MAX_CHUNKS`, the selected TCP port, and the optional PID
filter, then passes the final C source to BCC:

```python
bpf = BPF(text=bpf_text)
```

BCC uses Clang/LLVM to compile that C source into eBPF bytecode. The bytecode is
then loaded into the kernel through the `bpf()` syscall. This is not a normal
kernel module: the kernel verifier checks the eBPF program before it is allowed
to run.

After the program is loaded, Python attaches eBPF functions to TCP kernel
functions:

```python
bpf.attach_kprobe(event="tcp_sendmsg", fn_name="trace_tcp_sendmsg")
bpf.attach_kprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_entry")
bpf.attach_kretprobe(event="tcp_recvmsg", fn_name="trace_tcp_recvmsg_return")
```

### Outgoing Traffic

When a process sends TCP data, the kernel calls `tcp_sendmsg`. The kprobe causes
`trace_tcp_sendmsg` in the eBPF program to run. The eBPF code receives:

- the kernel socket pointer
- the message buffer
- the requested send size

It reads the socket tuple from `struct sock`, including source IP, destination
IP, source port, and destination port. It then copies a bounded amount of user
payload from the message buffer and submits an event to userspace.

The payload pointer is found through `struct msghdr.msg_iter`. `msg_iter` is a
kernel `iov_iter`, which is an abstraction over different buffer layouts.
`ITER_IOVEC` means the iterator points to a userspace `struct iovec`; that
`iovec` contains the actual payload pointer (`iov_base`) and buffer length
(`iov_len`). On newer kernels, `ITER_UBUF` can represent a single userspace
buffer directly.

### Incoming Traffic

Receiving is split into two probes:

1. `trace_tcp_recvmsg_entry` runs when `tcp_recvmsg` starts.
2. `trace_tcp_recvmsg_return` runs when `tcp_recvmsg` returns.

At function entry, the eBPF code can see the socket and destination buffer, but
it does not yet know how many bytes were copied. The entry probe stores those
pointers in a BPF hash map keyed by the current thread ID.

At function return, `PT_REGS_RC(ctx)` contains the number of bytes actually
copied to userspace. The return probe looks up the saved socket and buffer,
copies the received payload, emits the event, and deletes the saved state.

### Sending Events to Python

The eBPF program cannot print complex output directly. Instead, it writes compact
records to a perf buffer:

```c
BPF_PERF_OUTPUT(events);
```

Each record contains:

- process ID and command name
- source/destination IPv4 addresses
- source/destination ports
- direction: incoming or outgoing
- payload offset and size
- copied payload bytes

Python opens the same perf buffer:

```python
bpf["events"].open_perf_buffer(handle_event, lost_cb=handle_lost_events, page_cnt=256)
```

Whenever the kernel submits an event, BCC calls `handle_event` in Python. Python
decodes the raw bytes into the matching `Event` ctypes structure and prints the
flow metadata.

### Large Payloads

One TCP send or receive can be larger than the eBPF event buffer. To handle that,
the eBPF program splits one large operation into chunks:

- `MAX_DATA = 4096` bytes per event
- `MAX_CHUNKS = 16` events per TCP call
- maximum captured data per single TCP call: `4096 * 16 = 65536` bytes

The event includes an `offset` field, so output can show ranges such as:

```text
0-4096/50159
4096-8192/50159
49152-50159/50159
```

This means the original TCP call copied `50159` bytes and the tracer emitted
several bounded chunks for that one call.

### HTTP JSON Parsing

The eBPF side does not parse HTTP. It only captures bytes and metadata. HTTP
parsing is done in Python because it is easier and avoids verifier limitations.

For incoming payloads, Python buffers bytes per connection using:

- process ID
- source IP and port
- destination IP and port

The parser waits until it has complete HTTP headers and then supports two common
body formats:

- `Content-Length`
- `Transfer-Encoding: chunked`

Once a full body is available, Python tries to parse it as JSON and pretty-prints
it.

### Why Not `attach_raw_socket`

The exercise explicitly says not to use `attach_raw_socket`. This implementation
uses kprobes instead, so it observes traffic at TCP kernel functions rather than
attaching a BPF socket filter to a raw socket.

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

## Large Payload Test

The repository includes a local integration test that creates a large HTTP
request and a large HTTP response to verify the chunking logic:

```bash
sudo python3 test_large_payload.py
```

The test starts a local server, runs the tracer on that server port, sends a
50KB request body, receives a 50KB JSON response body, and checks the trace for
multiple chunk ranges such as `4096-8192/...` and `49152-.../...`.

## Current Scope

- IPv4 only.
- Plain HTTP only; HTTPS payload is encrypted before TCP, so kprobes at this
  layer cannot parse JSON from TLS traffic.
- Parses JSON bodies from HTTP responses that use `Content-Length` or
  `Transfer-Encoding: chunked`.
- Captures up to 4096 bytes per event and up to 16 chunks per TCP send/receive
  call, so one large call can capture up to 64KB. Larger HTTP responses are also
  assembled from multiple receive calls in user space.
