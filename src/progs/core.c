#define KBUILD_MODNAME ""
#include <kheaders.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#include "skb_parse.h"
#include "shared.h"
#include "core.h"

#ifdef KERN_VER
__u32 kern_ver SEC("version") = KERN_VER;
#endif

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(int));
	__uint(max_entries, 1024);
} m_ret SEC(".maps");

#ifdef __F_STACK_TRACE
struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 16384);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(stack_trace_t));
} m_stack SEC(".maps");
#endif

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(max_entries, 102400);
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(match_val_t));
} m_matched SEC(".maps");

typedef struct {
	u64 socket_key;
	u32 tid;
	u32 tgid;
	u32 uid;
	u32 socket_generation;
	u8 dns;
	u8 pad[3];
} perfetto_owner_t;

typedef struct {
	u32 saddr[4];
	u32 daddr[4];
	u16 sport;
	u16 dport;
	u16 proto_l3;
	u8 proto_l4;
	u8 pad;
	u32 netns;
} perfetto_flow_key_t;

typedef struct {
	perfetto_owner_t owner;
	u8 direction;
	u8 pad[3];
} perfetto_flow_owner_t;

typedef struct {
	u64 attempt_key;
	u64 start_ts;
	u64 socket_key;
	u32 socket_generation;
	s32 fd;
	u32 tid;
	u32 tgid;
	u32 uid;
	u16 family;
	u16 remote_port;
	u8 remote_addr[16];
} connect_pending_t;

typedef struct {
	u32 tgid;
	s32 fd;
} connect_fd_key_t;

typedef struct {
	connect_pending_t pending;
	u64 optval;
} connect_getsockopt_t;

typedef struct {
	perfetto_owner_t owner;
	perfetto_flow_key_t flow_key;
	perfetto_flow_owner_t flow_value;
	connect_pending_t connect_pending;
	connect_getsockopt_t connect_getsockopt;
	connect_event_t connect_event;
	network_syscall_event_t network_syscall;
	detail_socket_create_event_t socket_create_event;
	rx_handoff_event_t rx_handoff;
} perfetto_scratch_t;

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(perfetto_owner_t));
	__uint(max_entries, 16384);
} m_perfetto_socket_owner SEC(".maps");

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, 65536);
} m_perfetto_socket_generation SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, 1);
} m_perfetto_socket_generation_counter SEC(".maps");

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(perfetto_flow_key_t));
	__uint(value_size, sizeof(perfetto_flow_owner_t));
	__uint(max_entries, 32768);
} m_perfetto_flow_owner SEC(".maps");

/* Keep the owner/flow working set off the 512-byte BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(perfetto_scratch_t));
	__uint(max_entries, 1);
} m_perfetto_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(network_syscall_event_t));
	__uint(max_entries, 16384);
} m_network_syscalls SEC(".maps");

typedef struct {
	u64 head;
	u32 generation;
	u8 released;
	u8 io_multiple;
	u64 io_start_ts;
	u64 syscall_start_ts;
	u64 io_task;
	u64 io_socket_key;
	u32 io_socket_generation;
	u32 ingress_cpu;
	u64 ingress_ts;
} perfetto_packet_instance_t;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);
	__type(value, perfetto_packet_instance_t);
} m_perfetto_packets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} m_perfetto_packet_counter SEC(".maps");

typedef struct {
	u64 start_ts;
	u64 syscall_start_ts;
	u64 socket_key;
	u32 socket_generation;
	u32 depth;
	u16 func;
	u8 tx;
} perfetto_io_t;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, perfetto_io_t);
} m_perfetto_io SEC(".maps");

/* A missed protocol return must not carry an active call into the next
 * syscall. Saved per-skb submission evidence has a separate lifetime. */
static __always_inline void perfetto_io_syscall_boundary(u64 task)
{
	bpf_map_delete_elem(&m_perfetto_io, &task);
}

static __always_inline void perfetto_packet_remember_submission(
	perfetto_packet_instance_t *packet, const perfetto_io_t *io, u64 task)
{
	if (packet->io_start_ts &&
	    (packet->io_start_ts != io->start_ts || packet->io_task != task ||
	     packet->io_socket_key != io->socket_key ||
	     packet->io_socket_generation != io->socket_generation)) {
		packet->io_multiple = 1;
		return;
	}
	packet->io_start_ts = io->start_ts;
	packet->syscall_start_ts = io->syscall_start_ts;
	packet->io_task = task;
	packet->io_socket_key = io->socket_key;
	packet->io_socket_generation = io->socket_generation;
}

static __always_inline void perfetto_packet_apply_submission(
	const perfetto_packet_instance_t *packet, detail_event_t *detail)
{
	if (packet->io_multiple) {
		detail->io_multiple = 1;
		detail->io_start_ts = 0;
		detail->syscall_start_ts = 0;
		detail->io_tid = 0;
		detail->io_tgid = 0;
		detail->io_role = 0;
		return;
	}
	if (!packet->io_start_ts)
		return;
	if (detail->io_start_ts != packet->io_start_ts ||
	    detail->io_tid != (u32)packet->io_task ||
	    detail->io_tgid != packet->io_task >> 32)
		detail->io_role = 4;
	detail->io_start_ts = packet->io_start_ts;
	detail->syscall_start_ts = packet->syscall_start_ts;
	detail->io_tid = (u32)packet->io_task;
	detail->io_tgid = packet->io_task >> 32;
}

/* Keep the detailed drop event off the 512-byte combined BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(detail_drop_event_t));
	__uint(max_entries, 1);
} m_drop_scratch SEC(".maps");

/* Probe event payloads share CPU-local storage, as drop events already do.
 * BPF execution does not migrate CPUs; synchronous output finishes before
 * the next invocation reuses this buffer. Keep owner scratch separate. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, MAX_EVENT_SIZE);
	__uint(max_entries, 1);
} m_event_scratch SEC(".maps");

static __always_inline void *trace_event_buffer(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&m_event_scratch, &key);
}


struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(connect_pending_t));
	__uint(max_entries, 16384);
} m_connect_pending SEC(".maps");

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(connect_fd_key_t));
	__uint(value_size, sizeof(connect_pending_t));
	__uint(max_entries, 16384);
} m_connect_fd SEC(".maps");

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(connect_getsockopt_t));
	__uint(max_entries, 16384);
} m_connect_getsockopt SEC(".maps");

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(connect_pending_t));
	__uint(max_entries, 16384);
} m_connect_socket SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(__u64));
	__uint(max_entries, 512);
} m_stats SEC(".maps");

#ifdef __F_STACK_TRACE
static inline void try_trace_stack(context_info_t *info)
{
	if (!info->args->stack || !(info->func_status & FUNC_STATUS_STACK))
		return;

	info->e->stack_id = bpf_get_stackid(info->ctx, &m_stack, 0);
}
#else
static inline void try_trace_stack(context_info_t *info) { }
#endif

#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) u32 read_packet_netns(u64 sk_address, u64 skb_address)
{
	struct sock *sk = (void *)sk_address;
	struct sk_buff *skb = (void *)skb_address;
	struct net_device *dev;
	struct net *net;

	if (!sk)
		sk = _C(skb, sk);
	if (sk)
		net = _C(sk, __sk_common.skc_net.net);
	else {
		dev = _C(skb, dev);
		net = _C(dev, nd_net.net);
	}
	return _C(net, ns.inum);
}

static __always_inline int filter_by_netns(context_info_t *info)
{
	u32 netns = read_packet_netns((u64)info->sk, (u64)info->skb);
	if (info->args->detail)
		((detail_event_t *)info->e)->netns = netns;
	return info->args->netns && netns != info->args->netns;
}

static __always_inline void do_event_output(context_info_t *info,
					    const int size)
{
	EVENT_OUTPUT_PTR(info->ctx, info->e, size);
}

static __always_inline int check_rate_limit(bpf_args_t *args)
{
	u64 last_ts = args->__last_update, ts = 0;
	int budget = args->__rate_limit;
	int limit = args->rate_limit;

	if (!limit)
		return 0;

	if (!last_ts) {
		last_ts = bpf_ktime_get_ns();
		args->__last_update = last_ts;
	}

	if (budget <= 0) {
		ts = bpf_ktime_get_ns();
		budget = (((ts - last_ts) / 1000000) * limit) / 1000;
		budget = budget < limit ? budget : limit;
		if (budget <= 0)
			return -1;
		args->__last_update = ts;
	}

	budget--;
	args->__rate_limit = budget;

	return 0;
}

static inline void handle_tiny_output(context_info_t *info)
{
	tiny_event_t e = {
		.func = info->func,
		.meta = FUNC_TYPE_TINY,
#ifdef __PROG_TYPE_TRACING
		.key = (u64)(void *)_(info->skb),
#else
		.key = (u64)(void *)info->skb,
#endif
		.ts = bpf_ktime_get_ns(),
	};

	EVENT_OUTPUT(info->ctx, e);
}

/* Startup selects one trace mode for the entire lifetime of this object. */
#ifndef BPF_NO_GLOBAL_DATA
const volatile u32 capture_trace_mode;
#endif

static __always_inline u32 session_mode(const bpf_args_t *args)
{
#ifdef BPF_NO_GLOBAL_DATA
	return args->trace_mode;
#else
	return capture_trace_mode;
#endif
}

static inline bool mode_has_context(bpf_args_t *args)
{
	return session_mode(args) & TRACE_MODE_BPF_CTX_MASK;
}

static __always_inline u8 get_func_status(bpf_args_t *args, u16 func)
{
	u32 idx = func;

	/* Keep the bounds check and array index on the same verifier register. */
	asm volatile("" : "+r"(idx));
	if (idx >= TRACE_MAX)
		return 0;

	return args->trace_status[idx];
}

static __always_inline bool func_is_silent(bpf_args_t *args, u16 func)
{
	u32 idx = func >> 3;
	u8 mask = 1U << (func & 7);

	asm volatile("" : "+r"(idx));
	if (idx >= sizeof(args->trace_silent))
		return false;

	return !!(args->trace_silent[idx] & mask);
}

static inline bool func_is_free(u8 status)
{
	return status & (FUNC_STATUS_FREE | FUNC_STATUS_CFREE);
}

static inline bool func_is_cfree(u8 status)
{
	return status & FUNC_STATUS_CFREE;
}

static __always_inline u8 perfetto_status_direction(u8 status)
{
	if (status & FUNC_STATUS_RX)
		return PACKET_DIRECTION_RX;
	if (status & FUNC_STATUS_TX)
		return PACKET_DIRECTION_TX;
	return PACKET_DIRECTION_UNKNOWN;
}

static __always_inline bool perfetto_current_matches(bpf_args_t *args,
						      u32 tid, u32 uid)
{
	return !args_check(args, pid, tid) &&
	       (!args->uid_enabled || args->uid == uid);
}

#include "network_wakeup.h"

static __always_inline bool perfetto_owner_matches(bpf_args_t *args,
						    perfetto_owner_t *owner)
{
	if (args->pid && args->pid != owner->tid)
		return false;
	if (args->uid_enabled && args->uid != owner->uid)
		return false;
	return true;
}

static __always_inline bool perfetto_packet_supported(packet_t *pkt)
{
	return pkt->proto_l4 == IPPROTO_TCP ||
	       pkt->proto_l4 == IPPROTO_UDP ||
	       pkt->proto_l4 == IPPROTO_ICMP ||
	       pkt->proto_l4 == IPPROTO_ICMPV6;
}

static __always_inline bool perfetto_transport_packet_supported(packet_t *pkt)
{
	return pkt->proto_l4 == IPPROTO_TCP ||
	       pkt->proto_l4 == IPPROTO_UDP;
}

static __always_inline bool perfetto_packet_is_dns(packet_t *pkt)
{
	return pkt->proto_l4 == IPPROTO_UDP &&
	       (pkt->l4.min.sport == bpf_htons(53) ||
		pkt->l4.min.dport == bpf_htons(53));
}

static __always_inline bool perfetto_socket_supported(sock_t *sock)
{
	return sock->proto_l4 == IPPROTO_TCP ||
	       sock->proto_l4 == IPPROTO_UDP;
}

static __always_inline bool perfetto_socket_io(u16 func)
{
	return func == INDEX_tcp_sendmsg || func == INDEX_tcp_recvmsg ||
	       func == INDEX_udp_sendmsg || func == INDEX_udpv6_sendmsg ||
	       func == INDEX_udp_recvmsg || func == INDEX_udpv6_recvmsg;
}

static __always_inline bool perfetto_rx_copy(u16 func)
{
	return func == INDEX_skb_copy_datagram_iter ||
	       func == INDEX_skb_copy_and_csum_datagram_msg;
}

/* func is a compile-time constant at each function probe entry. Keeping
 * register reads here prevents shared handlers from treating a short
 * tracepoint record as pt_regs (and inflating its max_ctx_offset). */
static __always_inline void prepare_function_io_args(context_info_t *info,
						     u16 func)
{
	if (perfetto_socket_io(func))
		info->io_args.requested_bytes = (u64)info_get_arg(info, 2);
	else if (perfetto_rx_copy(func)) {
		info->io_args.copy.offset = (u32)(u64)info_get_arg(info, 1);
		if (func == INDEX_skb_copy_datagram_iter)
			info->io_args.copy.bytes = (u32)(u64)info_get_arg(info, 3);
	}
}

static __always_inline void perfetto_flow_key(packet_t *pkt,
					       perfetto_flow_key_t *key, u32 netns)
{
	key->netns = netns;
	key->proto_l3 = pkt->proto_l3;
	key->proto_l4 = pkt->proto_l4;
	key->sport = pkt->l4.min.sport;
	key->dport = pkt->l4.min.dport;
	if (pkt->proto_l3 == ETH_P_IPV6) {
#ifndef NT_DISABLE_IPV6
		__builtin_memcpy(key->saddr, pkt->l3.ipv6.saddr, 16);
		__builtin_memcpy(key->daddr, pkt->l3.ipv6.daddr, 16);
#endif
	} else {
		key->saddr[0] = pkt->l3.ipv4.saddr;
		key->daddr[0] = pkt->l3.ipv4.daddr;
	}
}

static __always_inline perfetto_flow_owner_t *perfetto_lookup_flow(
	packet_t *pkt, perfetto_flow_key_t *key, u32 netns)
{
	perfetto_flow_owner_t *flow;
	perfetto_owner_t *owner;
	if (!perfetto_transport_packet_supported(pkt))
		return NULL;
	__builtin_memset(key, 0, sizeof(*key));
	perfetto_flow_key(pkt, key, netns);
	flow = bpf_map_lookup_elem(&m_perfetto_flow_owner, key);
	if (!flow || !flow->owner.socket_key)
		return NULL;
	owner = bpf_map_lookup_elem(&m_perfetto_socket_owner, &flow->owner.socket_key);
	if (!owner || owner->socket_generation != flow->owner.socket_generation)
		return NULL;
	return flow;
}

static __always_inline void perfetto_store_flow(packet_t *pkt,
							 perfetto_owner_t *owner,
							 u8 direction,
							 perfetto_flow_key_t *key,
							 perfetto_flow_owner_t *value, u32 netns)
{
	u32 address;
	u16 port;
	int i;

	if (!direction || !perfetto_transport_packet_supported(pkt))
		return;
	__builtin_memset(key, 0, sizeof(*key));
	value->owner = *owner;
	value->direction = direction;
	perfetto_flow_key(pkt, key, netns);
	bpf_map_update_elem(&m_perfetto_flow_owner, key, value, BPF_ANY);

#pragma clang loop unroll(full)
	for (i = 0; i < 4; i++) {
		address = key->saddr[i];
		key->saddr[i] = key->daddr[i];
		key->daddr[i] = address;
	}
	port = key->sport;
	key->sport = key->dport;
	key->dport = port;
	value->direction = direction == PACKET_DIRECTION_TX ?
				   PACKET_DIRECTION_RX : PACKET_DIRECTION_TX;
	bpf_map_update_elem(&m_perfetto_flow_owner, key, value, BPF_ANY);
}

static __always_inline void perfetto_store_socket_owner(struct sock *sk,
							 perfetto_owner_t *owner)
{
	u64 key = (u64)(void *)sk;

	if (sk)
		bpf_map_update_elem(&m_perfetto_socket_owner, &key, owner,
				    BPF_ANY);
}

static __always_inline u32 perfetto_socket_generation(struct sock *sk,
						       bool created)
{
	u64 key = (u64)(void *)sk;
	u32 counter_key = 0;
	u32 *counter;
	u32 *stored;
	u32 generation;

	if (!sk)
		return 0;
	stored = bpf_map_lookup_elem(&m_perfetto_socket_generation, &key);
	if (stored && !created)
		return *stored;
	counter = bpf_map_lookup_elem(&m_perfetto_socket_generation_counter,
				      &counter_key);
	if (!counter)
		return 1;
	__sync_fetch_and_add(counter, 1);
	generation = *counter;
	if (!generation) {
		__sync_fetch_and_add(counter, 1);
		generation = *counter;
	}
	bpf_map_update_elem(&m_perfetto_socket_generation, &key,
			    &generation, created ? BPF_ANY : BPF_NOEXIST);
	stored = bpf_map_lookup_elem(&m_perfetto_socket_generation, &key);
	if (stored)
		return *stored;
	return generation;
}

/* Associate by the active task, never by a cached fd (fds can be reused).
 * Called only after the normal packet/owner/netns filters have passed.
 */
static __always_inline void network_syscall_bind(context_info_t *info)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	network_syscall_event_t *pending;

	if (info->is_return || !info->sk || !perfetto_socket_io(info->func))
		return;
	pending = bpf_map_lookup_elem(&m_network_syscalls, &pid_tgid);
	if (!pending)
		return;
	pending->socket_key = (u64)(void *)info->sk;
	pending->socket_generation = perfetto_socket_generation(info->sk, false);
	/* All six TCP/UDP protocol entry points take the byte count in arg 3.
 * This avoids reading ABI-dependent user msghdr/iovec layouts.
 */
	if (pending->kind != NETWORK_SYS_SENDMMSG &&
	    pending->kind != NETWORK_SYS_RECVMMSG) {
		pending->requested_bytes = info->io_args.requested_bytes;
		pending->requested_valid = true;
	}
}

#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) int perfetto_io_exit(u16 func)
{
	u64 task = bpf_get_current_pid_tgid();
	perfetto_io_t *io;

	if (!perfetto_socket_io(func))
		return 0;
	io = bpf_map_lookup_elem(&m_perfetto_io, &task);
	if (!io)
		return 0;
	if (io->depth > 1)
		io->depth--;
	else
		bpf_map_delete_elem(&m_perfetto_io, &task);
	return 0;
}

/* Scalar arguments let modern kernels verify this map operation once,
 * independently of the many packet parsing and ownership paths. */
#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) u32 perfetto_packet_generation(u64 key, bool release, bool udp_consume)
{
	struct sk_buff *skb = (void *)key;
	u64 head = (u64)_C(skb, head);
	perfetto_packet_instance_t *packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	if (!packet || packet->head != head ||
	    (packet->released && !release)) {
		u32 zero = 0, *counter = bpf_map_lookup_elem(&m_perfetto_packet_counter, &zero);
		if (counter) {
			/* The compatibility BPF target has XADD but not fetch-XADD.
			 * The skb address is part of identity, so generations need
			 * only distinguish reuse of the same address. */
			__sync_fetch_and_add(counter, 1);
			perfetto_packet_instance_t fresh = {
				.head = head, .generation = *counter,
			};
			bpf_map_update_elem(&m_perfetto_packets, &key, &fresh, BPF_ANY);
		}
		packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	}
	if (!packet)
		return 0;
	/* Modern UDP can inline the final free/defer path. The last reference
	 * at skb_consume_udp is a definitive end even without a free probe.
	 * Shared/peeked skbs keep their identity. */
	if (release || (udp_consume && _C(skb, users.refs.counter) == 1))
		packet->released = true;
	return packet->generation;
}

/* The normal transport entry wins. Only a subsequent application read
 * on this exact skb generation may consume an otherwise unused timestamp. */
static __always_inline void perfetto_take_ingress(detail_event_t *detail,
						  u64 key, u16 func)
{
	bool transport = func == INDEX_udp_rcv || func == INDEX_udpv6_rcv ||
			 func == INDEX_tcp_v4_rcv || func == INDEX_tcp_v6_rcv;
	perfetto_packet_instance_t *packet;
	u64 ts;

	if (!transport && detail->io_role != 2 && detail->io_role != 3)
		return;
	packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	if (!packet || !detail->key_generation ||
	    packet->generation != detail->key_generation)
		return;
	ts = packet->ingress_ts;
	packet->ingress_ts = 0;
	if (transport || !ts || ts >= detail->pkt.ts || detail->pkt.ts - ts > 1000000000ULL)
		return;
	detail->ingress_age_ns = detail->pkt.ts - ts;
	detail->ingress_cpu = packet->ingress_cpu;
}

/* tcp_skb_entail can run before an IP header exists. Retain the observed
 * call before packet parsing, keyed by the same allocation generation used
 * for later packet events. Clones and new heads deliberately start afresh. */
static __always_inline void perfetto_record_submission(context_info_t *info, u16 func)
{
	u64 task, key;
	perfetto_io_t *io;
	perfetto_packet_instance_t *packet;
	if (!info->args->ready || !info->args->perfetto || info->is_return || !info->skb)
		return;
	if (func != INDEX_tcp_skb_entail && func != INDEX_skb_entail &&
	    func != INDEX_udp_send_skb && func != INDEX_udp_v6_send_skb &&
	    func != INDEX_ip_output && func != INDEX_ip6_output)
		return;
	task = bpf_get_current_pid_tgid();
	io = bpf_map_lookup_elem(&m_perfetto_io, &task);
	if (!io || !io->tx || (info->sk && io->socket_key != (u64)info->sk))
		return;
	key = (u64)info->skb;
	if (!perfetto_packet_generation(key, false, false))
		return;
	packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	if (packet)
		perfetto_packet_remember_submission(packet, io, task);
}

#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) int perfetto_io_enter(u64 sk_key, u64 ts, u16 func, u8 func_status)
{
	u64 task = bpf_get_current_pid_tgid();
	network_syscall_event_t *call = bpf_map_lookup_elem(&m_network_syscalls, &task);
	u64 syscall_start_ts = call ? call->start_ts : 0;
	perfetto_io_t *io;
	io = bpf_map_lookup_elem(&m_perfetto_io, &task);
	if (io && io->socket_key == sk_key &&
	    io->syscall_start_ts == syscall_start_ts &&
	    io->tx == !!(func_status & FUNC_STATUS_TX)) {
		io->depth++;
	} else {
		perfetto_io_t fresh = {
			.start_ts = ts,
			.socket_key = sk_key,
			.socket_generation = perfetto_socket_generation((void *)sk_key, false),
			.depth = 1, .func = func,
			.tx = !!(func_status & FUNC_STATUS_TX),
			.syscall_start_ts = syscall_start_ts,
		};
		bpf_map_update_elem(&m_perfetto_io, &task, &fresh, BPF_ANY);
	}
	return 0;
}

#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) int perfetto_record_identity(detail_event_t *detail,
	u64 sk_key, u64 skb_key, u32 flags)
{
	u16 func = flags;
	u8 func_status = flags >> 16;
	bool is_return = flags & (1U << 24);
	u64 task = bpf_get_current_pid_tgid();
	perfetto_io_t *io;

	if (!detail)
		return 0;
	/* ICMP can be generated while a transport syscall is active. Keep its
	 * packet identity without attributing it to that unrelated operation. */
	if (skb_key && !perfetto_transport_packet_supported(&detail->pkt)) {
		detail->key_generation = perfetto_packet_generation(
			skb_key, func_is_free(func_status), false);
		return 0;
	}

	if (perfetto_socket_io(func) && !is_return)
		perfetto_io_enter(sk_key, detail->pkt.ts,
				  func, func_status);
	io = bpf_map_lookup_elem(&m_perfetto_io, &task);
	if (io) {
		/* A UDP copy probe reached inside a send is not receive evidence. */
		bool copy = perfetto_rx_copy(func) &&
			(detail->pkt.proto_l4 != IPPROTO_UDP || !io->tx);
		bool release = func == INDEX_skb_consume_udp && !io->tx &&
			io->socket_key == sk_key;
		bool tx = io->tx && detail->direction == PACKET_DIRECTION_TX &&
			detail->owner_socket_key == io->socket_key;
		if (!skb_key || copy || release || tx) {
			detail->io_start_ts = io->start_ts;
			detail->syscall_start_ts = io->syscall_start_ts;
			detail->io_tid = (u32)task;
			detail->io_tgid = task >> 32;
			detail->io_role = skb_key ? (copy ? 2 : (release ? 3 : 1)) : 0;
		}
	}
	if (skb_key) {
		detail->key_generation = perfetto_packet_generation(
			skb_key, func_is_free(func_status), func == INDEX_skb_consume_udp);
		if (detail->direction == PACKET_DIRECTION_TX) {
			perfetto_packet_instance_t *packet =
				bpf_map_lookup_elem(&m_perfetto_packets, &skb_key);
			if (packet && packet->generation == detail->key_generation &&
			    (!detail->owner_socket_key ||
			     (packet->io_socket_key == detail->owner_socket_key &&
			      packet->io_socket_generation == detail->owner_socket_generation)))
				perfetto_packet_apply_submission(packet, detail);
		}
	}
	if (is_return)
		perfetto_io_exit(func);
	return 0;
}

static __always_inline bool perfetto_resolve_socket_owner(
	struct sock *sk, bool trust_current, perfetto_owner_t *owner,
	u32 tid, u32 tgid, u32 uid)
{
	perfetto_owner_t *cached;
	u64 key;
	u32 sk_uid;

	if (!sk)
		return false;
	key = (u64)(void *)sk;
	sk_uid = _C(sk, sk_uid.val);
	cached = bpf_map_lookup_elem(&m_perfetto_socket_owner, &key);
	if (cached && cached->uid == sk_uid) {
		*owner = *cached;
		if (trust_current && uid == sk_uid && !owner->tid) {
			owner->tid = tid;
			owner->tgid = tgid;
			perfetto_store_socket_owner(sk, owner);
		}
		return true;
	}

	owner->socket_key = key;
	owner->socket_generation = perfetto_socket_generation(sk, false);
	owner->uid = sk_uid;
	if (trust_current && uid == sk_uid) {
		owner->tid = tid;
		owner->tgid = tgid;
		perfetto_store_socket_owner(sk, owner);
	}
	return true;
}

static __attribute__((noinline)) int perfetto_handle_owner(
	context_info_t *info, struct sock *sk, detail_event_t *detail, bool filter)
{
	bpf_args_t *args = info->args;
	event_t *event = info->e;
	struct sk_buff *skb = info->skb;
	perfetto_scratch_t *scratch;
	perfetto_owner_t *owner;
	perfetto_flow_owner_t *flow_owner;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tid = (u32)pid_tgid;
	u32 tgid = (u32)(pid_tgid >> 32);
	u32 uid = (u32)bpf_get_current_uid_gid();
	u8 direction = perfetto_status_direction(info->func_status);
	bool current_matches = perfetto_current_matches(args, tid, uid);
	bool icmp = skb && (event->pkt.proto_l4 == IPPROTO_ICMP ||
			    event->pkt.proto_l4 == IPPROTO_ICMPV6);
	bool owner_valid;
	u32 scratch_key = 0;

	scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
	if (!scratch)
		return -1;
	owner = &scratch->owner;
	__builtin_memset(owner, 0, sizeof(*owner));

	if (!sk && perfetto_rx_copy(info->func)) {
		perfetto_io_t *io = bpf_map_lookup_elem(&m_perfetto_io, &pid_tgid);
		if (io && !io->tx)
			sk = (void *)io->socket_key;
	}
	if (!sk && skb)
		sk = _C(skb, sk);
	owner_valid = perfetto_resolve_socket_owner(
		sk, !icmp && (direction == PACKET_DIRECTION_TX ||
			      (info->func_status & FUNC_STATUS_RET)), owner,
		tid, tgid, uid);

	if (skb) {
		if (!perfetto_packet_supported(&event->pkt))
			return -1;
		if (icmp && args->perfetto_skip_icmp)
			return -1;
		if (args->rx_context && args->uid_enabled && !args->pid &&
		    direction == PACKET_DIRECTION_RX) {
			/* A task or tuple match cannot establish an early RX owner.
			 * Unknown metadata is quarantined in userspace until this exact
			 * skb allocation reaches a directly observed target socket. */
			if (owner_valid) {
				if (!perfetto_owner_matches(args, owner))
					return -1;
				detail->owner_evidence = 1;
				goto resolved_owner;
			}
			detail->direction = direction;
			detail->owner_pending = 1;
			detail->owner_valid = 0;
			return 0;
		}
		flow_owner = perfetto_lookup_flow(&event->pkt,
						  &scratch->flow_key, detail->netns);
		if (flow_owner) {
			if (!owner_valid ||
			    (!owner->tid && owner->uid == flow_owner->owner.uid))
				*owner = flow_owner->owner;
			owner_valid = true;
			/* Shared policy checks do not establish TX/RX direction. */
			if (!direction && info->func != INDEX___xfrm_policy_check)
				direction = flow_owner->direction;
		}
	} else if (!perfetto_socket_supported(&event->ske) &&
		   !perfetto_socket_io(info->func) &&
		   !(owner_valid && owner->dns)) {
		return -1;
	}

	/* ICMP ownership requires socket evidence. A receive or kernel-generated
	 * reply can run in an unrelated task, even at an output probe. */
	if ((args->pid || args->uid_enabled) && (icmp || !current_matches) &&
	    (!owner_valid || !perfetto_owner_matches(args, owner)))
		return -1;

	if (!owner_valid && current_matches && !icmp) {
		*owner = (perfetto_owner_t) {
			.tid = tid,
			.tgid = tgid,
			.uid = uid,
			.socket_key = (u64)(void *)sk,
			.socket_generation =
				perfetto_socket_generation(sk, false),
		};
		owner_valid = true;
		if (sk && (direction == PACKET_DIRECTION_TX ||
			   (info->func_status & FUNC_STATUS_RET)))
			perfetto_store_socket_owner(sk, owner);
	}

resolved_owner:
	if (owner_valid && skb) {
		if (perfetto_packet_is_dns(&event->pkt)) {
			owner->dns = 1;
			if (sk)
				perfetto_store_socket_owner(sk, owner);
		}
		perfetto_store_flow(&event->pkt, owner, direction,
				    &scratch->flow_key, &scratch->flow_value, detail->netns);
	}

	detail->direction = direction;
	detail->owner_valid = owner_valid;
	if (owner_valid) {
		detail->owner_tid = owner->tid;
		detail->owner_tgid = owner->tgid;
		detail->owner_uid = owner->uid;
		detail->owner_socket_key = owner->socket_key;
		detail->owner_socket_generation = owner->socket_generation;
	}
	return 0;
}

static inline void consume_map_ctx(bpf_args_t *args, void *key)
{
	bpf_map_delete_elem(&m_matched, key);
	args->event_count++;
}

static inline void free_map_ctx(bpf_args_t *args, void *key)
{
	bpf_map_delete_elem(&m_matched, key);
}

static inline void init_ctx_match(void *skb, u16 func, bool ts)
{
	match_val_t matched = {
		.ts1 = ts ? bpf_ktime_get_ns() / 1000 : 0,
		.func1 = func,
	};

	bpf_map_update_elem(&m_matched, &skb, &matched, 0);
}

static __always_inline void update_stats_key(u32 key)
{
	u64 *stats = bpf_map_lookup_elem(&m_stats, &key);

	if (stats)
		(*stats)++;
}

static __always_inline void update_stats_log(u32 val)
{
	u32 key = 0, i = 0, tmp = 2;

	#pragma clang loop unroll_count(LAST_STATS_BUCKET)
	for (; i < LAST_STATS_BUCKET; i++) {
		if (val < tmp)
			break;
		tmp <<= 1;
		key++;
	}

	update_stats_key(key);
}

static inline int pre_tiny_output(context_info_t *info)
{
	handle_tiny_output(info);
	if (func_is_free(info->func_status))
		consume_map_ctx(info->args, &info->skb);
	else
		get_ret(info);
	return 1;
}

static inline int pre_handle_latency(context_info_t *info,
				     match_val_t *match_val)
{
	bpf_args_t *args = (void *)info->args;
	u32 delta;

	if (match_val) {
		if (args->latency_free || !func_is_free(info->func_status) ||
		    func_is_cfree(info->func_status)) {
			match_val->ts2 = bpf_ktime_get_ns() / 1000;
			match_val->func2 = info->func;
		}

		/* reentry the matcher, or the free of skb is not traced. */
		if (info->func_status & FUNC_STATUS_MATCHER &&
		    match_val->func1 == info->func)
			match_val->ts1 = bpf_ktime_get_ns() / 1000;

		if (func_is_free(info->func_status)) {
			delta = match_val->ts2 - match_val->ts1;
			/* skip a single match function */
			if (!match_val->func2 || delta < args->latency_min) {
				free_map_ctx(info->args, &info->skb);
				return 1;
			}
			if (args->latency_summary) {
				update_stats_log(delta);
				consume_map_ctx(info->args, &info->skb);
				return 1;
			}
			info->match_val = *match_val;
			return 0;
		}
		return 1;
	} else {
		/* skip single free function for latency total mode */
		if (func_is_free(info->func_status))
			return 1;
		/* if there isn't any filter, skip handle_entry() */
		if (!args->has_filter) {
			init_ctx_match(info->skb, info->func, true);
			return 1;
		}
	}
	info->no_event = true;
	return 0;
}

static inline bool trace_mode_latency(bpf_args_t *args)
{
	return session_mode(args) & TRACE_MODE_LATENCY_MASK;
}

/* return value:
 *   -1: invalid and return
 *    0: valid and continue
 *    1: valid and return
 */
/* Lifetime cleanup must run before context/pid filters can discard a free. */
#if defined(NO_BTF) || defined(INLINE_MODE)
static
#endif
__attribute__((noinline)) int perfetto_retire_packet(u64 key)
{
	perfetto_packet_instance_t *packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	if (packet)
		packet->released = true;
	return 0;
}

static inline int pre_handle_entry(context_info_t *info, u16 func)
{
	bpf_args_t *args = (void *)info->args;
	int ret = 0;

	if (!args->ready || check_rate_limit(args))
		return -1;

	if (args->max_event && args->event_count >= args->max_event)
		return -1;

	info->func_status = get_func_status(info->args, func);
	if (args->perfetto && info->skb && func_is_free(info->func_status))
		perfetto_retire_packet((u64)info->skb);
	if (mode_has_context(args) && info->skb) {
		match_val_t *match_val = bpf_map_lookup_elem(&m_matched,
							     &info->skb);

		if (!match_val) {
			/* skip no-matcher function in match mode if it is not
			 * matched.
			 */
			if (args->match_mode &&
			    !(info->func_status & FUNC_STATUS_MATCHER))
				return -1;
			/* If the first function is a free, just ignore it. */
			if (func_is_free(info->func_status))
				return -1;
		}

		/* skip handle_entry() for tiny case */
		if (match_val && args->tiny_output)
			ret = pre_tiny_output(info);
		else if (trace_mode_latency(args))
			ret = pre_handle_latency(info, match_val);
		else if (match_val)
			info->match_val = *match_val;
	}

	if (args->func_stats) {
		if (ret) {
			update_stats_key(func);
		} else if (!args->has_filter) {
			update_stats_key(func);
			args->event_count++;
			ret = 1;
		} else {
			info->no_event = true;
		}
	}

	return ret;
}

/* err:
 *   -1: not match
 *    0: match
 *    1: match and no output
 */
static inline void handle_entry_finish(context_info_t *info, int err)
{
	struct sk_buff *skb = info->skb;

	/* UDP can free its last reference without a separate free probe. Even
	 * a rejected owner/filter must end that instance before address reuse.
	 * Run after event identity is recorded, and never read freed fexit data. */
	if (info->args->perfetto && skb && !info->is_return &&
	    info->func == INDEX_skb_consume_udp &&
	    _C(skb, users.refs.counter) == 1)
		perfetto_retire_packet((u64)skb);
	if (err < 0)
		return;

	if (mode_has_context(info->args) && info->skb) {
		if (func_is_free(info->func_status)) {
			if (info->matched)
				consume_map_ctx(info->args, &info->skb);
		} else if (!info->matched) {
			init_ctx_match(info->skb, info->func,
				       trace_mode_latency(info->args));
		}
	} else {
		info->args->event_count++;
	}

	if (info->args->func_stats)
		update_stats_key(info->func);
}

static inline void try_set_latency(bpf_args_t *args, event_t *e,
				   match_val_t *val)
{
	if (!val->func1 || !trace_mode_latency(args))
		return;

	e->latency = val->ts2 - val->ts1;
	e->latency_func1 = val->func1;
	e->latency_func2 = val->func2;
}

/* return value:
 *   -1: invalid
 *    0: valid
 *    1: valid and no output
 */
static int auto_inline handle_entry(context_info_t *info)
{
	bpf_args_t *args = (void *)info->args;
	struct sk_buff *skb = info->skb;
	struct sock *sk = info->sk;
	struct net_device *dev;
	detail_event_t *detail;
	event_t *e = info->e;
	pkt_args_t *pkt_args;
	bool mode_ctx, filter;
	packet_t *pkt;
	u8 direction;
	u32 tid;
	int err;

	pr_debug_skb("begin to handle, func=%d", info->func);
	u64 pid_tgid = bpf_get_current_pid_tgid();
	tid = (u32)pid_tgid;
	u32 tgid = (u32)(pid_tgid >> 32);
	u32 uid = (u32)bpf_get_current_uid_gid();

	if (args->perfetto && !sk && perfetto_rx_copy(info->func)) {
		perfetto_io_t *io = bpf_map_lookup_elem(&m_perfetto_io, &pid_tgid);
		if (io && !io->tx)
			info->sk = sk = (void *)io->socket_key;
	}
	mode_ctx = mode_has_context(args) && skb;
	/* fexit retval aliases matched outside skb context modes. */
	filter = !(mode_ctx && info->matched);
	direction = args->perfetto ? perfetto_status_direction(info->func_status) :
				       PACKET_DIRECTION_UNKNOWN;
	pkt_args = &args->pkt;
	pkt = &e->pkt;

	if (filter && !args->perfetto &&
	    (args_check(args, pid, tid) ||
	     (args->uid_enabled && args->uid != uid)))
		goto err;

	/* why we call probe_parse_skb double times? because in the inline
	 * mode, 4.15 kernel will be confused with pkt_args.
	 */
	if (!filter) {
		if (!skb) {
			if (!(info->func_status & FUNC_STATUS_SK)) {
				pr_bpf_debug("no skb available, func=%d", info->func);
				goto err;
			}
			if (probe_parse_sk(sk, &e->ske, NULL))
				goto err;
		} else {
			probe_parse_skb(skb,
				args->perfetto && direction == PACKET_DIRECTION_RX ?
				NULL : sk, pkt, NULL);
		}
	} else if (info->func_status & FUNC_STATUS_SK) {
		if (!info->sk) {
			pr_bpf_debug("no sock available, func=%d", info->func);
			goto err;
		}
		err = probe_parse_sk(info->sk, &e->ske, pkt_args);
	} else {
		if (!skb) {
			pr_bpf_debug("no skb available, func=%d", info->func);
			goto err;
		}
		err = probe_parse_skb(skb,
			args->perfetto && direction == PACKET_DIRECTION_RX ?
			NULL : info->sk, pkt, pkt_args);
	}

	if (filter && err)
		goto err;

	if (filter_by_netns(info) && (args->perfetto || filter))
		goto err;
	if (args->perfetto && perfetto_handle_owner(info, sk, (void *)e, filter))
		goto err;

	if (args->perfetto)
		network_syscall_bind(info);

	/* latency total mode with filter condition case */
	if (info->no_event)
		return 1;

	if (!args->detail)
		goto out;

	/* store more (detail) information about net or task. */
	detail = (void *)e;

	bpf_get_current_comm(detail->task, sizeof(detail->task));
	dev = skb ? _C(skb, dev) : NULL;
	if (dev) {
		bpf_core_read_str(detail->ifname, sizeof(detail->ifname) - 1,
				  &dev->name);
		detail->ifindex = _C(dev, ifindex);
	} else if (skb) {
		detail->ifindex = _C(skb, skb_iif);
		detail->ifname[0] = '\0';
	}

out:
	pr_debug_skb("pkt matched");
	try_trace_stack(info);
	pkt->ts = bpf_ktime_get_ns();
	if (args->perfetto && args->detail) {
		detail = (void *)e;
		if (perfetto_rx_copy(info->func)) {
			detail->io_offset = info->io_args.copy.offset;
			if (info->func == INDEX_skb_copy_datagram_iter)
				detail->io_bytes = info->io_args.copy.bytes;
			else {
				u32 len = _C(skb, len);
				detail->io_bytes = len > detail->io_offset ? len - detail->io_offset : 0;
			}
		}
		perfetto_record_identity(detail, (u64)info->sk, (u64)skb,
			(u32)info->func | ((u32)info->func_status << 16) |
			((u32)info->is_return << 24));
		if (args->rx_ingress && skb && direction == PACKET_DIRECTION_RX &&
		    (detail->io_role != 2 || info->sk))
			perfetto_take_ingress(detail, (u64)skb, info->func);
	}
#ifdef __PROG_TYPE_TRACING
	e->key = skb ? (u64)(void *)_(skb) : (u64)(void *)_(info->sk);
#else
	e->key = skb ? (u64)(void *)skb : (u64)(void *)info->sk;
#endif
	if (args->perfetto && sk && !skb)
		e->key_generation = perfetto_socket_generation(sk, false);
	e->func = info->func;
	e->meta = info->is_return ? FUNC_TYPE_TRACING_RET : FUNC_TYPE_FUNC;
	e->tid = tid;
	e->tgid = tgid;
	e->uid = uid;

	try_set_latency(args, e, &info->match_val);

#ifdef __PROG_TYPE_TRACING
	e->retval = info->retval;
#endif
	if (args->perfetto && sk &&
	    (info->func == INDEX_tcp_close ||
	     info->func == INDEX_tcp_v4_destroy_sock ||
	     info->func == INDEX_udp_destroy_sock ||
	     info->func == INDEX_udpv6_destroy_sock)) {
		u64 socket_key = (u64)(void *)sk;

		bpf_map_delete_elem(&m_perfetto_socket_owner, &socket_key);
	}

	if (mode_ctx || (args->perfetto &&
			 (info->func_status & FUNC_STATUS_RET)))
		get_ret(info);
	return 0;
err:
	if (args->perfetto && skb && func_is_free(info->func_status)) {
		u64 key = (u64)skb;
		perfetto_packet_instance_t *packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
		if (packet)
			packet->released = true;
	}
	if (args->perfetto && info->is_return)
		perfetto_io_exit(info->func);
	return -1;
}

static inline int default_handle_entry(context_info_t *info)
{
	detail_event_t *storage = trace_event_buffer();
	int err;

	if (!storage)
		return -1;
	__builtin_memset(storage, 0, sizeof(*storage));
	info->e = (void *)storage;
	err = handle_entry(info);
	if (!err) {
		if (info->args->perfetto &&
		    func_is_silent(info->args, info->func))
			return 1;
#if defined(__F_INIT_EVENT) && defined(__F_OUTPUT_WHOLE)
		do_event_output(info, sizeof(*storage));
#else
		do_event_output(info, info->args->detail ? sizeof(*storage) : sizeof(event_t));
#endif
	}
	return err;
}


/**********************************************************************
 * 
 * Following is the definntion of all kind of BPF program.
 * 
 * DEFINE_ALL_PROBES() will define all the default implement of BPF
 * program, and the customize handle of kernel function or tracepoint
 * is defined following.
 * 
 **********************************************************************/

DEFINE_ALL_PROBES(KPROBE_DEFAULT, TP_DEFAULT, FNC)

/* The policy-check slow path excludes wrapper fast accepts and bypasses. */
DEFINE_KPROBE_SKB(__xfrm_policy_check, 2, 4)
{
	struct sk_buff *skb = info->skb;
	u16 family = (u64)info_get_arg(info, 3);
	u16 protocol;

	if (!skb)
		return -1;
	protocol = _C(skb, protocol);
	if (family == AF_INET) {
		if (protocol != bpf_htons(ETH_P_IP))
			return -1;
	} else if (family == AF_INET6) {
		if (protocol != bpf_htons(ETH_P_IPV6))
			return -1;
	} else {
		return -1;
	}

	return default_handle_entry(info);
}


#ifdef __PROG_TYPE_TRACING
#define info_tp_args(info, offset, index) (void *)((u64 *)(info->ctx) + index)
#else
#define info_tp_args(info, offset, index) ((void *)(info->ctx) + offset)
#endif

DEFINE_TP(kfree_skb, skb, kfree_skb, 0, 8)
{
	detail_drop_event_t *storage;
	pure_drop_event_t *e;
	u32 scratch_key = 0;
	int event_size;
	int err;
	int reason = 0;

	storage = bpf_map_lookup_elem(&m_drop_scratch, &scratch_key);
	if (!storage)
		return -1;
	__builtin_memset(storage, 0, sizeof(*storage));
	info->e = (void *)storage;
	err = handle_entry(info);
	if (err)
		return err;

	if (bpf_core_type_exists(enum skb_drop_reason)) {
		if (bpf_core_field_exists(struct trace_event_raw_kfree_skb, rx_sk))
			reason = *(int *)info_tp_args(info, 36, 3);
		else
			reason = *(int *)info_tp_args(info, 28, 2);
	} else if (info->args->drop_reason) {
		/* use probe, or we will fail if drop reason not supported */
		reason = _(*(int *)info_tp_args(info, 28, 0));
	}

	if (info->args->detail) {
		e = (void *)storage +
			offsetof(detail_drop_event_t, __event_filed);
		event_size = sizeof(*storage);
	} else {
		e = (void *)storage + offsetof(drop_event_t, __event_filed);
		event_size = sizeof(drop_event_t);
	}
	e->location = *(u64 *)info_tp_args(info, 16, 1);
	e->reason = reason;
	do_event_output(info, event_size);
	return 0;
}

DEFINE_TP_SK(inet_sock_set_state, sock, inet_sock_set_state, 0, 8)
{
	DECLARE_EVENT(sock_state_event_t, e)

	e->oldstate = *(int *)info_tp_args(info, 16, 1);
	e->newstate = *(int *)info_tp_args(info, 20, 2);

	return handle_entry_output(info, e);
}

static inline int bpf_ipt_do_table(context_info_t *info, struct xt_table *table,
				   u32 hook)
{
	DECLARE_EVENT(nf_event_t, e)

	e->hook = hook;
	if (bpf_core_type_exists(struct xt_table))
		_LC(&e->table, table, name);
	else
		_L(&e->table, table->name);
	return handle_entry_output(info, e);
}

#if __KERN_MAJOR == 3
DEFINE_KPROBE_INIT(ipt_do_table_legacy, ipt_do_table, 0,
		   .skb = ctx_get_arg(ctx, 0))
{
	struct xt_table *table = info_get_arg(info, 3);
	u32 hook = (u64)info_get_arg(info, 1);

	return bpf_ipt_do_table(info, table, hook);
}
#else
DEFINE_KPROBE_INIT(ipt_do_table_legacy, ipt_do_table, 0,
		   .skb = ctx_get_arg(ctx, 0))
{
	struct nf_hook_state *state = info_get_arg(info, 1);
	struct xt_table *table = info_get_arg(info, 2);

	return bpf_ipt_do_table(info, table, _C(state, hook));
}
#endif

DEFINE_KPROBE_SKB(ipt_do_table, 1, 3)
{
	struct nf_hook_state *state = info_get_arg(info, 2);
	struct xt_table *table = info_get_arg(info, 0);

	return bpf_ipt_do_table(info, table, _C(state, hook));
}

DEFINE_KPROBE_SKB(nf_hook_slow, 0, 4)
{
	struct nf_hook_state *state;
	int err;

	state = info_get_arg(info, 1);
	if (!info->args->hooks) {
		DECLARE_EVENT(nf_event_t, e)

		err = handle_entry(info);
		if (err)
			return err;

		e->hook = _C(state, hook);
		e->pf = _C(state, pf);
		handle_event_output(info, e);
		return 0;
	}

#ifndef __F_NO_NF_HOOK_ENTRIES
	DECLARE_EVENT(nf_hooks_event_t, hooks_event)
	struct nf_hook_entries *entries;
	int num, i;

	err = handle_entry(info);
	if (err)
		return err;

	hooks_event->hook = _C(state, hook);
	hooks_event->pf = _C(state, pf);
	entries = info_get_arg(info, 2);
	num = _(entries->num_hook_entries);

#pragma clang loop unroll_count(6)
	for (i = 0; i < 6 && i < num; i++)
		_L(hooks_event->hooks + i, &entries->hooks[i].hook);
	handle_event_output(info, hooks_event);
#endif
	return 0;
}

static __always_inline int
bpf_qdisc_handle(context_info_t *info, struct Qdisc *q)
{
	struct netdev_queue *txq;
	unsigned long start;
	DECLARE_EVENT(qdisc_event_t, e)

	txq = _C(q, dev_queue);

	if (bpf_core_helper_exist(jiffies64)) {
		start = _C(txq, trans_start);
		if (start) {
			e->last_update = bpf_jiffies64() - start;
			e->last_update_valid = 1;
		}
	}

	e->qlen = _C(&(q->q), qlen);
	e->state = _C(txq, state);
	e->flags = _C(q, flags);

	return handle_entry_output(info, e);
}

DEFINE_TP(qdisc_dequeue, qdisc, qdisc_dequeue, 3, 32)
{
	struct Qdisc *q = *(struct Qdisc **)info_tp_args(info, 8, 0);
	return bpf_qdisc_handle(info, q);
}

DEFINE_TP(qdisc_enqueue, qdisc, qdisc_enqueue, 2, 24)
{
	struct Qdisc *q = *(struct Qdisc **)info_tp_args(info, 8, 0);
	return bpf_qdisc_handle(info, q);
}

#if !defined(NT_DISABLE_NFT)

/* use the 'ignored suffix rule' feature of CO-RE, as described in:
 * https://nakryiko.com/posts/bpf-core-reference-guide/#handling-incompatible-field-and-type-changes
 */
struct nft_pktinfo___new {
	struct sk_buff			*skb;
	const struct nf_hook_state	*state;
	u8				flags;
	u8				tprot;
	u16				fragoff;
	u16				thoff;
	u16				inneroff;
};

/**
 * This function is used to the kernel version that don't support
 * kernel module BTF.
 */
DEFINE_KPROBE_INIT(nft_do_chain, nft_do_chain, 2,
		   .skb = _(((struct nft_pktinfo *)ctx_get_arg(ctx, 0))->skb))
{
	struct nf_hook_state __attribute__((__unused__))*state;
	void *chain_name, *table_name;
	struct nft_chain *chain;
	struct nft_table *table;
	int err;
	DECLARE_EVENT(nf_event_t, e)

	err = handle_entry(info);
	if (err)
		return err;

#if __KERN_MAJOR == 3
	chain = _C((struct nf_hook_ops *)info_get_arg(info, 1), priv);
#else
	chain = info_get_arg(info, 1);
#endif

#ifdef __F_NFT_NAME_ARRAY
	table = _(chain->table);
	chain_name = &chain->name;
	table_name = &table->name;
#else
	if (bpf_core_type_exists(struct nft_chain)) {
		table = _C(chain, table);
		chain_name = _C(chain, name);
		table_name = _C(table, name);
	} else {
		table = _(chain->table);
		chain_name = _(chain->name);
		table_name = _(table->name);
	}
#endif

	bpf_probe_read_kernel_str(e->chain, sizeof(e->chain), chain_name);
	bpf_probe_read_kernel_str(e->table, sizeof(e->table), table_name);

	handle_event_output(info, e);
	return 0;
}
#endif

DEFINE_KPROBE_INIT(tcp_v4_send_reset, tcp_v4_send_reset, 3,
		   	.sk = ctx_get_arg(ctx, 0),
			.skb = ctx_get_arg(ctx, 1))
{
	struct sock *sk = info_get_arg(info, 0);
	DECLARE_EVENT(reset_event_t, e)

	e->state = _C(sk, __sk_common.skc_state);
	e->reason = (u64)info_get_arg(info, 2);

	return handle_entry_output(info, e);
}

DEFINE_KPROBE_INIT(tcp_v6_send_reset, tcp_v6_send_reset, 3,
			.sk = ctx_get_arg(ctx, 0),
 			.skb = ctx_get_arg(ctx, 1))
{
	struct sock *sk = info_get_arg(info, 0);
	DECLARE_EVENT(reset_event_t, e)

	e->state = _C(sk, __sk_common.skc_state);
	e->reason = (u64)info_get_arg(info, 2);

	return handle_entry_output(info, e);
}

DEFINE_KPROBE_INIT(tcp_send_active_reset, tcp_send_active_reset, 3,
			.sk = ctx_get_arg(ctx, 0))
{
	struct sock *sk = info_get_arg(info, 0);
	DECLARE_EVENT(reset_event_t, e)

	e->state = _C(sk, __sk_common.skc_state);
	e->reason = (u64)info_get_arg(info, 2);

	return handle_entry_output(info, e);
}

/* This is the actual socket data-ready callback, not a guessed association
 * with the last skb seen on this CPU. In particular, kretprobe misses cannot
 * turn a later unrelated wakeup into a packet-induced wakeup. Scheduler
 * events remain independently observed by the accompanying system trace. */
DEFINE_KPROBE_INIT(sock_def_readable, sock_def_readable, 1,
			.sk = ctx_get_arg(ctx, 0))
{
	bpf_args_t *args = info->args;
	u64 task = bpf_get_current_pid_tgid();
	u32 tid = (u32)task, tgid = task >> 32;
	u32 uid = (u32)bpf_get_current_uid_gid(), zero = 0;
	perfetto_scratch_t *scratch;
	rx_handoff_event_t *event;
	perfetto_owner_t *owner;
	bool owner_valid;

	if (!args->perfetto || info->is_return || !info->sk)
		return -1;
	if (args->netns && args->netns != read_packet_netns((u64)info->sk, 0))
		return -1;
	scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &zero);
	if (!scratch)
		return -1;
	event = &scratch->rx_handoff;
	__builtin_memset(event, 0, sizeof(*event));
	if (probe_parse_sk(info->sk, &event->ske, &args->pkt) ||
	    !perfetto_socket_supported(&event->ske))
		return -1;
	owner = &scratch->owner;
	__builtin_memset(owner, 0, sizeof(*owner));
	/* The callback's current task is a waker, not necessarily a socket user. */
	owner_valid = perfetto_resolve_socket_owner(info->sk, false, owner,
						   tid, tgid, uid);
	if ((args->pid || args->uid_enabled) &&
	    !perfetto_current_matches(args, tid, uid) &&
	    (!owner_valid || !perfetto_owner_matches(args, owner)))
		return -1;
	event->meta = FUNC_TYPE_RX_HANDOFF;
	event->kind = RX_HANDOFF_READY;
	event->func = INDEX_sock_def_readable;
	event->ts = bpf_ktime_get_ns();
	event->socket_key = (u64)info->sk;
	event->socket_generation = perfetto_socket_generation(info->sk, false);
	event->tid = tid;
	event->tgid = tgid;
	event->uid = uid;
	event->netns = read_packet_netns((u64)info->sk, 0);
	event->owner_valid = owner_valid;
	if (owner_valid) {
		event->owner_tid = owner->tid;
		event->owner_tgid = owner->tgid;
		event->owner_uid = owner->uid;
	}
	bpf_get_current_comm(event->task, sizeof(event->task));
	EVENT_OUTPUT_PTR(info->ctx, event, sizeof(*event));
	return 0;
}

/*******************************************************************
 * 
 * Following is socket related custom BPF program.
 * 
 *******************************************************************/

#ifndef __PROG_TYPE_TRACING
#ifndef SOL_SOCKET
#define SOL_SOCKET 1
#endif
#ifndef SO_ERROR
#define SO_ERROR 4
#endif

static __always_inline bool connect_current_matches(bpf_args_t *args,
						     u32 tid, u32 uid)
{
	if (!args->ready || !args->perfetto || !args->connect_diagnostics)
		return false;
	if (args_check(args, pid, tid))
		return false;
	return !args->uid_enabled || args->uid == uid;
}

static __always_inline bool connect_read_endpoint(connect_pending_t *pending,
						   const void *address)
{
	u16 family = 0;

	if (!address || bpf_probe_read_user(&family, sizeof(family), address))
		return false;
	pending->family = family;
	if (family == AF_INET) {
		struct sockaddr_in ipv4 = {};

		if (bpf_probe_read_user(&ipv4, sizeof(ipv4), address))
			return false;
		pending->remote_port = bpf_ntohs(ipv4.sin_port);
		__builtin_memcpy(pending->remote_addr, &ipv4.sin_addr,
				 sizeof(ipv4.sin_addr));
		return true;
	}
#ifndef NT_DISABLE_IPV6
	if (family == AF_INET6) {
		struct sockaddr_in6 ipv6 = {};

		if (bpf_probe_read_user(&ipv6, sizeof(ipv6), address))
			return false;
		pending->remote_port = bpf_ntohs(ipv6.sin6_port);
		__builtin_memcpy(pending->remote_addr, &ipv6.sin6_addr,
				 sizeof(ipv6.sin6_addr));
		return true;
	}
#endif
	return false;
}

static __always_inline void connect_event_init(connect_event_t *event,
						 const connect_pending_t *pending,
						 u16 kind)
{
	event->meta = FUNC_TYPE_CONNECT;
	event->kind = kind;
	event->ts = bpf_ktime_get_ns();
	event->attempt_key = pending->attempt_key;
	event->socket_key = pending->socket_key;
	event->socket_generation = pending->socket_generation;
	event->fd = pending->fd;
	event->tid = pending->tid;
	event->tgid = pending->tgid;
	event->uid = pending->uid;
	event->family = pending->family;
	event->remote_port = pending->remote_port;
	__builtin_memcpy(event->remote_addr, pending->remote_addr,
			 sizeof(event->remote_addr));
	bpf_get_current_comm(event->task, sizeof(event->task));
}

static __always_inline void connect_forget(const connect_pending_t *pending)
{
	connect_fd_key_t fd_key = {
		.tgid = pending->tgid,
		.fd = pending->fd,
	};
	u64 socket_key = pending->socket_key;

	bpf_map_delete_elem(&m_connect_fd, &fd_key);
	if (socket_key)
		bpf_map_delete_elem(&m_connect_socket, &socket_key);
}

/* Decode the task ABI before comparing numbers. x32 uses the native register
 * layout but a separate syscall namespace; unsupported numbers stay unknown. */
static __always_inline u8 network_task_abi(long nr)
{
#if defined(__TARGET_ARCH_arm64) || defined(__TARGET_ARCH_x86)
	struct task_struct *task = (void *)bpf_get_current_task();
	unsigned long flags = _C(task, thread_info.flags);
#ifdef __TARGET_ARCH_arm64
	return !!(flags & (1UL << 22));
#else
	if (nr & 0x40000000UL)
		return 2;
	return !!(flags & (1UL << 29));
#endif
#else
	return 0;
#endif
}

static __always_inline int network_call_kind(bpf_args_t *args, long nr, u8 abi)
{
	int i;
#ifdef __TARGET_ARCH_x86
	if (abi == 2) {
		switch (nr & ~0x40000000UL) {
		case 0: return NETWORK_SYS_READ;
		case 1: return NETWORK_SYS_WRITE;
		case 44: return NETWORK_SYS_SENDTO;
		case 515: return NETWORK_SYS_READV;
		case 516: return NETWORK_SYS_WRITEV;
		case 517: return NETWORK_SYS_RECVFROM;
		case 518: return NETWORK_SYS_SENDMSG;
		case 519: return NETWORK_SYS_RECVMSG;
		case 537: return NETWORK_SYS_RECVMMSG;
		case 538: return NETWORK_SYS_SENDMMSG;
		default: return -1;
		}
	}
#endif
	/* time64 recvmmsg on 32-bit Linux. */
	if (abi == 1 && nr == 417)
		return NETWORK_SYS_RECVMMSG;
#pragma clang loop unroll(full)
	for (i = 0; i < NETWORK_SYS_COUNT; i++)
		if (nr >= 0 && (u32)nr == (abi == 1 ?
		    args->compat_network_syscall_nr[i] : args->network_syscall_nr[i]))
			return i;
	return -1;
}

SEC("tp/raw_syscalls/sys_enter")
int TRACE_NAME(network_sys_enter)(struct trace_event_raw_sys_enter *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tid = (u32)pid_tgid, uid = (u32)bpf_get_current_uid_gid();
	long nr = _(ctx->id);
	u32 zero = 0;
	u8 abi = network_task_abi(nr);
	int kind;
	u64 fd = _(ctx->args[0]), arg2 = _(ctx->args[2]);
	u64 arg3 = _(ctx->args[3]);
	perfetto_scratch_t *scratch;
	network_syscall_event_t *event;

	if (!args->ready || !args->perfetto ||
	    !perfetto_current_matches(args, tid, uid))
		return 0;
	/* Raw syscall boundaries are observed even when this syscall is not
	 * exported (or compat argument decoding below fails). */
	perfetto_io_syscall_boundary(pid_tgid);
	bpf_map_delete_elem(&m_network_syscalls, &pid_tgid);
	kind = network_call_kind(args, nr, abi);
#ifdef __TARGET_ARCH_x86
	/* i386 socketcall multiplexes network calls through a u32 user array. */
	if (abi == 1 && nr == 102) {
		u32 call_args[4];
		switch (fd) {
		case 9: kind = NETWORK_SYS_SEND; break;
		case 10: kind = NETWORK_SYS_RECV; break;
		case 11: kind = NETWORK_SYS_SENDTO; break;
		case 12: kind = NETWORK_SYS_RECVFROM; break;
		case 16: kind = NETWORK_SYS_SENDMSG; break;
		case 17: kind = NETWORK_SYS_RECVMSG; break;
		case 19: kind = NETWORK_SYS_RECVMMSG; break;
		case 20: kind = NETWORK_SYS_SENDMMSG; break;
		default: return 0;
		}
		/* sendmsg/recvmsg only have three arguments. */
		if (bpf_probe_read_user(call_args, 3 * sizeof(u32),
				(void *)(u64)(u32)_(ctx->args[1])))
			return 0;
		arg3 = 0;
		if (kind != NETWORK_SYS_SENDMSG && kind != NETWORK_SYS_RECVMSG &&
		    bpf_probe_read_user(&call_args[3], sizeof(u32),
				(void *)((u64)(u32)_(ctx->args[1]) + 12)))
			return 0;
		fd = call_args[0]; arg2 = call_args[2];
		if (kind != NETWORK_SYS_SENDMSG && kind != NETWORK_SYS_RECVMSG)
			arg3 = call_args[3];
	}
#endif
	if (kind < 0)
		return 0;

	scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &zero);
	if (!scratch)
		return 0;
	event = &scratch->network_syscall;
	__builtin_memset(event, 0, sizeof(*event));
	event->meta = FUNC_TYPE_SYSCALL;
	event->kind = kind;
	event->syscall_nr = nr;
	event->start_ts = event->ts = bpf_ktime_get_ns();
	network_wakeup_snapshot(event);
	event->tid = tid;
	event->tgid = pid_tgid >> 32;
	event->uid = uid;
	event->fd = (s32)fd;
	event->abi = abi;
	/* Ordinary file I/O must never appear as network I/O. */
	event->require_socket = args->network_socket_filter ||
		(kind >= NETWORK_SYS_READ && kind <= NETWORK_SYS_WRITEV);
	if (kind == NETWORK_SYS_SENDMMSG || kind == NETWORK_SYS_RECVMMSG) {
		event->requested_messages = arg2;
		event->flags = arg3;
	} else if (kind == NETWORK_SYS_SENDMSG || kind == NETWORK_SYS_RECVMSG) {
		event->flags = arg2;
	} else if (kind != NETWORK_SYS_READV && kind != NETWORK_SYS_WRITEV) {
		event->requested_bytes = abi == 1 ? (u32)arg2 : arg2;
		event->requested_valid = true;
		if (kind != NETWORK_SYS_READ && kind != NETWORK_SYS_WRITE)
			event->flags = arg3;
	}
	bpf_get_current_comm(event->task, sizeof(event->task));
	if (bpf_map_update_elem(&m_network_syscalls, &pid_tgid, event, BPF_ANY))
		return 0;
	EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
	args->event_count++;
	return 0;
}

SEC("tp/raw_syscalls/sys_exit")
int TRACE_NAME(network_sys_exit)(struct trace_event_raw_sys_exit *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	network_syscall_event_t *event;

	if (!args->ready || !args->perfetto)
		return 0;
	/* Also retire calls when capture started after sys_enter, or the entry
	 * was filtered; absence of a syscall event must not retain stale I/O. */
	perfetto_io_syscall_boundary(pid_tgid);
	event = bpf_map_lookup_elem(&m_network_syscalls, &pid_tgid);
	if (!event)
		return 0;
	if (event->syscall_nr == _(ctx->id)) {
		event->ts = bpf_ktime_get_ns();
		event->result = event->abi ? (s32)_(ctx->ret) : _(ctx->ret);
		event->finished = true;
		EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
		args->event_count++;
	}
	bpf_map_delete_elem(&m_network_syscalls, &pid_tgid);
	return 0;
}

SEC("tp/raw_syscalls/sys_enter")
int TRACE_NAME(connect_sys_enter)(struct trace_event_raw_sys_enter *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tid = (u32)pid_tgid;
	u32 tgid = (u32)(pid_tgid >> 32);
	u32 uid = (u32)bpf_get_current_uid_gid();
	long syscall_id = _(ctx->id);
	s32 fd = (s32)_(ctx->args[0]);
	u32 scratch_key = 0;
	connect_fd_key_t fd_key = { .tgid = tgid, .fd = fd };

	if (!connect_current_matches(args, tid, uid))
		return 0;
	if (syscall_id == args->getsockopt_syscall_nr) {
		perfetto_scratch_t *scratch;
		connect_pending_t *pending;
		connect_getsockopt_t *get;
		int level = (int)_(ctx->args[1]);
		int optname = (int)_(ctx->args[2]);

		if (level != SOL_SOCKET || optname != SO_ERROR)
			return 0;
		pending = bpf_map_lookup_elem(&m_connect_fd, &fd_key);
		if (!pending)
			return 0;
		scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
		if (!scratch)
			return 0;
		get = &scratch->connect_getsockopt;
		__builtin_memset(get, 0, sizeof(*get));
		get->pending = *pending;
		get->optval = _(ctx->args[3]);
		bpf_map_update_elem(&m_connect_getsockopt, &pid_tgid, get,
				    BPF_ANY);
		return 0;
	}
	if (syscall_id == args->connect_syscall_nr) {
		perfetto_scratch_t *scratch;
		connect_pending_t *pending;
		connect_event_t *event;
		const void *address = (void *)_(ctx->args[1]);

		scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
		if (!scratch)
			return 0;
		pending = &scratch->connect_pending;
		event = &scratch->connect_event;
		__builtin_memset(pending, 0, sizeof(*pending));
		__builtin_memset(event, 0, sizeof(*event));
		pending->start_ts = bpf_ktime_get_ns();
		pending->attempt_key = pending->start_ts ^
			(pid_tgid * 0x9e3779b97f4a7c15ULL);
		pending->fd = fd;
		pending->tid = tid;
		pending->tgid = tgid;
		pending->uid = uid;
		if (!connect_read_endpoint(pending, address))
			return 0;
		bpf_map_update_elem(&m_connect_pending, &pid_tgid, pending,
				    BPF_ANY);
		bpf_map_update_elem(&m_connect_fd, &fd_key, pending, BPF_ANY);
		connect_event_init(event, pending, CONNECT_EVENT_START);
		EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
		args->event_count++;
	}
	return 0;
}

SEC("tp/raw_syscalls/sys_exit")
int TRACE_NAME(connect_sys_exit)(struct trace_event_raw_sys_exit *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	long syscall_id = _(ctx->id);
	s64 result = _(ctx->ret);
	u32 scratch_key = 0;

	if (!args->ready || !args->perfetto || !args->connect_diagnostics)
		return 0;
	if (syscall_id == args->getsockopt_syscall_nr) {
		perfetto_scratch_t *scratch;
		connect_getsockopt_t *get;
		connect_event_t *event;
		int so_error = 0;

		get = bpf_map_lookup_elem(&m_connect_getsockopt, &pid_tgid);
		if (!get)
			return 0;
		scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
		if (!scratch) {
			bpf_map_delete_elem(&m_connect_getsockopt, &pid_tgid);
			return 0;
		}
		event = &scratch->connect_event;
		__builtin_memset(event, 0, sizeof(*event));
		if (!result && get->optval &&
		    !bpf_probe_read_user(&so_error, sizeof(so_error),
					 (const void *)get->optval)) {
			connect_event_init(event, &get->pending,
					   CONNECT_EVENT_SO_ERROR);
			event->result = so_error;
			EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
			args->event_count++;
			if (so_error != 115 && so_error != 114)
				connect_forget(&get->pending);
		}
		bpf_map_delete_elem(&m_connect_getsockopt, &pid_tgid);
		return 0;
	}
	if (syscall_id == args->connect_syscall_nr) {
		perfetto_scratch_t *scratch;
		connect_pending_t *pending;
		connect_event_t *event;
		bool async_pending;

		pending = bpf_map_lookup_elem(&m_connect_pending, &pid_tgid);
		if (!pending)
			return 0;
		scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
		if (!scratch) {
			connect_forget(pending);
			bpf_map_delete_elem(&m_connect_pending, &pid_tgid);
			return 0;
		}
		event = &scratch->connect_event;
		__builtin_memset(event, 0, sizeof(*event));
		connect_event_init(event, pending, CONNECT_EVENT_RESULT);
		event->result = result;
		async_pending = result == -115 || result == -114;
		if (async_pending)
			event->flags |= CONNECT_EVENT_ASYNC_PENDING;
		EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
		args->event_count++;
		if (!async_pending)
			connect_forget(pending);
		bpf_map_delete_elem(&m_connect_pending, &pid_tgid);
	}
	return 0;
}

SEC("tp/tcp/tcp_retransmit_skb")
int TRACE_NAME(connect_tcp_retransmit)(
	struct trace_event_raw_tcp_event_sk_skb *ctx)
{
	context_info_t info = {
		.func = INDEX_connect_tcp_retransmit,
		.ctx = ctx,
		.args = (void *)CONFIG(),
		.sk = (struct sock *)_(ctx->skaddr),
	};

	if (pre_handle_entry(&info, INDEX_connect_tcp_retransmit))
		return 0;
	handle_entry_finish(&info, default_handle_entry(&info));
	return 0;
}

SEC("kprobe/tcp_close")
int TRACE_NAME(tcp_close)(struct pt_regs *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	struct sock *sk = ctx_get_arg(ctx, 0);
	u64 socket_key = (u64)(void *)sk;
	connect_pending_t *pending;
	u8 state = sk ? _C(sk, __sk_common.skc_state) : TCP_CLOSE;
	context_info_t info = {
		.func = INDEX_tcp_close,
		.ctx = ctx,
		.args = args,
		.sk = sk,
	};

	if (args->ready && args->perfetto && args->connect_diagnostics && sk) {
		pending = bpf_map_lookup_elem(&m_connect_socket, &socket_key);
		if (pending) {
			if (state == TCP_SYN_SENT || state == TCP_SYN_RECV ||
			    state == TCP_CLOSE) {
				u32 scratch_key = 0;
				perfetto_scratch_t *scratch;
				connect_event_t *event;

				scratch = bpf_map_lookup_elem(&m_perfetto_scratch,
							      &scratch_key);
				if (scratch) {
					event = &scratch->connect_event;
					__builtin_memset(event, 0, sizeof(*event));
					connect_event_init(event, pending,
							   CONNECT_EVENT_CANCEL);
					EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
					args->event_count++;
				}
			}
			connect_forget(pending);
		}
	}
	if (pre_handle_entry(&info, INDEX_tcp_close))
		return 0;
	handle_entry_finish(&info, default_handle_entry(&info));
	return 0;
}

SEC("kprobe/inet_stream_connect")
int TRACE_NAME(inet_stream_connect)(struct pt_regs *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	perfetto_scratch_t *scratch;
	connect_pending_t *pending;
	connect_pending_t *updated;
	connect_event_t *event;
	connect_fd_key_t fd_key;
	perfetto_owner_t *owner;
	struct socket *socket;
	struct sock *sk;
	u32 scratch_key = 0;

	if (!args->ready || !args->perfetto || !args->connect_diagnostics)
		return 0;
	pending = bpf_map_lookup_elem(&m_connect_pending, &pid_tgid);
	if (!pending)
		return 0;
	socket = ctx_get_arg(ctx, 0);
	sk = socket ? _C(socket, sk) : NULL;
	if (!sk)
		return 0;
	scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
	if (!scratch)
		return 0;
	updated = &scratch->connect_pending;
	event = &scratch->connect_event;
	owner = &scratch->owner;
	__builtin_memset(event, 0, sizeof(*event));
	__builtin_memset(owner, 0, sizeof(*owner));
	*updated = *pending;
	updated->socket_key = (u64)(void *)sk;
	updated->socket_generation = perfetto_socket_generation(sk, false);
	fd_key.tgid = updated->tgid;
	fd_key.fd = updated->fd;
	bpf_map_update_elem(&m_connect_pending, &pid_tgid, updated, BPF_ANY);
	bpf_map_update_elem(&m_connect_fd, &fd_key, updated, BPF_ANY);
	bpf_map_update_elem(&m_connect_socket, &updated->socket_key, updated,
			    BPF_ANY);
	owner->socket_key = updated->socket_key;
	owner->socket_generation = updated->socket_generation;
	owner->tid = updated->tid;
	owner->tgid = updated->tgid;
	owner->uid = updated->uid;
	perfetto_store_socket_owner(sk, owner);
	connect_event_init(event, updated, CONNECT_EVENT_SOCKET);
	probe_parse_sk(sk, &event->ske, &args->pkt);
	EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
	args->event_count++;
	return 0;
}

struct {
#ifdef BPF_MAP_TYPE_LRU_HASH
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
#else
	__uint(type, BPF_MAP_TYPE_HASH);
#endif
	__uint(key_size, sizeof(u64));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, 1024);
} m_socket_create_start SEC(".maps");

SEC("kprobe/sk_alloc")
int TRACE_NAME(sk_alloc)(struct pt_regs *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 tid = (u32)pid_tgid;
	u32 uid = (u32)bpf_get_current_uid_gid();
	u64 start_ts;

	if (!args->ready || !args->perfetto || args_check(args, pid, tid) ||
	    (args->uid_enabled && args->uid != uid))
		return 0;
	start_ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&m_socket_create_start, &pid_tgid, &start_ts,
			    BPF_ANY);
	return 0;
}

SEC("kretprobe/sk_alloc")
int TRACE_RET_NAME(sk_alloc)(struct pt_regs *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	perfetto_scratch_t *scratch;
	detail_socket_create_event_t *event;
	perfetto_owner_t *owner;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u64 *start_ts;
	struct sock *sk;
	u32 scratch_key = 0;

	if (!args->ready || !args->perfetto)
		return 0;
	start_ts = bpf_map_lookup_elem(&m_socket_create_start, &pid_tgid);
	if (!start_ts)
		return 0;
	sk = (void *)PT_REGS_RC(ctx);
	if (!sk)
		goto out;
	scratch = bpf_map_lookup_elem(&m_perfetto_scratch, &scratch_key);
	if (!scratch)
		goto out;
	event = &scratch->socket_create_event;
	owner = &scratch->owner;
	__builtin_memset(event, 0, sizeof(*event));
	__builtin_memset(owner, 0, sizeof(*owner));

	event->event.func = INDEX_sk_alloc;
	event->event.meta = FUNC_TYPE_FUNC;
	event->event.key = (u64)(void *)sk;
	event->event.key_generation = perfetto_socket_generation(sk, true);
	event->event.ske.ts = bpf_ktime_get_ns();
	event->event.tid = (u32)pid_tgid;
	event->event.tgid = (u32)(pid_tgid >> 32);
	event->event.uid = (u32)bpf_get_current_uid_gid();
	owner->tid = event->event.tid;
	owner->tgid = event->event.tgid;
	owner->uid = event->event.uid;
	owner->socket_key = (u64)(void *)sk;
	owner->socket_generation = event->event.key_generation;
	perfetto_store_socket_owner(sk, owner);
	event->event.owner_tid = owner->tid;
	event->event.owner_tgid = owner->tgid;
	event->event.owner_uid = owner->uid;
	event->event.owner_socket_key = owner->socket_key;
	event->event.owner_socket_generation = owner->socket_generation;
	event->event.owner_valid = 1;
	bpf_get_current_comm(event->event.task, sizeof(event->event.task));
	event->start_ts = *start_ts;
	if (!func_is_silent(args, INDEX_sk_alloc)) {
		EVENT_OUTPUT_PTR(ctx, event, sizeof(*event));
		args->event_count++;
	}
out:
	bpf_map_delete_elem(&m_socket_create_start, &pid_tgid);
	return 0;
}
#endif

DEFINE_KPROBE_INIT(inet_listen, inet_listen, 2,
		   .sk = _C((struct socket *)ctx_get_arg(ctx, 0), sk))
{
	return default_handle_entry(info);
}

DEFINE_KPROBE_INIT(tcp_ack_update_rtt, tcp_ack_update_rtt, 6,
		   .sk = ctx_get_arg(ctx, 0))
{
	u64 first_rtt, last_rtt;

	first_rtt = (u64)info_get_arg(info, 2);
	last_rtt = (u64)info_get_arg(info, 4);

	if ((long)first_rtt < 0)
		return -1;

	if (first_rtt < info->args->first_rtt || last_rtt < info->args->last_rtt)
		return -1;

	if (session_mode(info->args) & TRACE_MODE_RTT_MASK &&
	    !info->args->has_filter) {
		update_stats_log(first_rtt);
		return 0;
	}

	DECLARE_EVENT(rtt_event_t, e)

	if (handle_entry(info))
		return -1;

	if (session_mode(info->args) & TRACE_MODE_RTT_MASK) {
		update_stats_log(first_rtt);
		return 0;
	}

	e->first_rtt = first_rtt;
	e->last_rtt = last_rtt;

	handle_event_output(info, e);
	return 0;
}

char _license[] SEC("license") = "GPL";
