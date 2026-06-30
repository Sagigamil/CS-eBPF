#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <linux/socket.h>
#include <linux/uio.h>
#include <bcc/proto.h>

#define MAX_DATA __MAX_DATA__
#define MAX_CHUNKS __MAX_CHUNKS__
#define DIR_OUT 1
#define DIR_IN 2

/* Temporary state saved at tcp_recvmsg entry and used at tcp_recvmsg return. */
struct active_t {
    struct sock *sk;
    struct msghdr *msg;
};

/* One event sent from kernel eBPF to Python for each captured TCP operation. */
struct event_t {
    u64 ts_ns;                 /* Kernel timestamp in nanoseconds. */
    u32 pid;                   /* Userspace process ID that triggered the TCP call. */
    u32 saddr;                 /* Local/source IPv4 address from the socket tuple. */
    u32 daddr;                 /* Remote/destination IPv4 address from the socket tuple. */
    u16 lport;                 /* Local/source TCP port in host byte order. */
    u16 dport;                 /* Remote/destination TCP port in host byte order. */
    u8 direction;              /* DIR_OUT for send, DIR_IN for receive. */
    u32 offset;                /* Offset of this chunk inside the original TCP call. */
    u32 data_len;              /* Number of valid payload bytes in data[]. */
    u32 copied;                /* Total bytes handled by the original TCP call. */
    char task[TASK_COMM_LEN];  /* Process command name. */
    char data[MAX_DATA];       /* Captured payload chunk. */
};

BPF_HASH(active_recv, u64, struct active_t);

/* The event struct is too large for the eBPF stack, so keep one per CPU here. */
BPF_PERCPU_ARRAY(event_heap, struct event_t, 1);

/* Perf buffer used to send event_t records from the kernel to user space. */
BPF_PERF_OUTPUT(events);

/* Read IPv4 socket addresses/ports into the event and apply the port filter.
 *
 * struct sock is owned by the kernel. eBPF cannot dereference it freely, so the
 * code uses bpf_probe_read_kernel() to safely copy each field.
 */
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

/* Return the user-space buffer backing the msghdr for supported iov_iter types.
 *
 * tcp_sendmsg/tcp_recvmsg receive data through struct msghdr. The payload bytes
 * are described by msg_iter, a kernel "iterator" abstraction that can point to
 * different kinds of backing storage.
 *
 * ITER_IOVEC means msg_iter.iov points to a userspace struct iovec. That iovec
 * contains iov_base, the userspace payload pointer we can copy from, and
 * iov_len, the length of that userspace buffer.
 *
 * Some newer kernels may use ITER_UBUF for a single userspace buffer directly
 * stored in msg_iter.ubuf. Python patches __ITER_UBUF_CASE__ only when this
 * field exists on the running kernel.
 *
 * The field that stores the iterator type was renamed across kernel versions,
 * so Python patches __ITER_TYPE_FIELD__ to either "iter_type" or "type" before
 * BCC compiles this file.
 */
static void *iov_base_from_msg(struct msghdr *msg, size_t copied)
{
    void *base = 0;
    u8 iter_type = 0;
    struct iovec *iov = 0;
    size_t iov_len = 0;

    bpf_probe_read_kernel(&iter_type, sizeof(iter_type),
        &msg->msg_iter.__ITER_TYPE_FIELD__);

    /* Common path: payload is described by a userspace iovec. */
    if (iter_type == ITER_IOVEC) {
        bpf_probe_read_kernel(&iov, sizeof(iov), &msg->msg_iter.iov);
        if (iov == 0) {
            return 0;
        }
        bpf_probe_read_kernel(&base, sizeof(base), &iov->iov_base);
        bpf_probe_read_kernel(&iov_len, sizeof(iov_len), &iov->iov_len);
        /* Do not read beyond the first iovec segment we found. */
        if (copied > iov_len) {
            copied = iov_len;
        }
        return base;
    }

__ITER_UBUF_CASE__

    return 0;
}

/* Build and submit perf events containing socket metadata and payload bytes.
 *
 * This is shared by send and receive probes. A single tcp_sendmsg/tcp_recvmsg
 * can be larger than MAX_DATA, so this function emits several bounded chunks.
 * The loop must have a fixed MAX_CHUNKS limit so the eBPF verifier can prove it
 * will terminate. HTTP parsing is left to Python where it is easier and not
 * constrained by the verifier.
 */
static int submit_event(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg,
    int copied, u8 direction)
{
    if (copied <= 0) {
        return 0;
    }

    u32 pid = bpf_get_current_pid_tgid() >> 32;
    __PID_FILTER__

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

    u32 total_len = copied;
    u32 offset = 0;

    for (int i = 0; i < MAX_CHUNKS; i++) {
        if (offset >= total_len) {
            break;
        }

        read_len = total_len - offset;
        if (read_len > MAX_DATA) {
            read_len = MAX_DATA;
        }

        event->ts_ns = bpf_ktime_get_ns();
        event->pid = pid;
        event->direction = direction;
        event->offset = offset;
        event->copied = copied;
        event->data_len = read_len;
        bpf_get_current_comm(&event->task, sizeof(event->task));
        bpf_probe_read_user(event->data, read_len, (char *)base + offset);
        events.perf_submit(ctx, event, sizeof(*event));

        offset += read_len;
    }

    return 0;
}

/* Capture outgoing TCP payload from tcp_sendmsg.
 *
 * This probe fires when a process writes bytes to a TCP socket. For the exercise
 * curl test, this is where the HTTP GET request is observed.
 */
int trace_tcp_sendmsg(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg, size_t size)
{
    return submit_event(ctx, sk, msg, (int)size, DIR_OUT);
}

/* Store tcp_recvmsg arguments so the return probe can inspect copied bytes.
 *
 * At function entry we have the socket and destination buffer, but not the final
 * byte count. Store the pointers in a BPF hash keyed by pid/tid.
 */
int trace_tcp_recvmsg_entry(struct pt_regs *ctx, struct sock *sk, struct msghdr *msg)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct active_t active = {};
    active.sk = sk;
    active.msg = msg;
    active_recv.update(&pid_tgid, &active);
    return 0;
}

/* Capture incoming TCP payload after tcp_recvmsg has copied it to user space.
 *
 * At return, PT_REGS_RC(ctx) is the number of bytes copied into the user buffer.
 * We look up the saved entry arguments, read that buffer, then delete the state.
 */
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
