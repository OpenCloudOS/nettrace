#ifndef _H_PROGS_SHARED
#define _H_PROGS_SHARED

#define MAX_FUNC_STACK 16

#include "skb_shared.h"
#include "kprobe_trace.h"

enum perfetto_mode {
	PERFETTO_MODE_COMPACT = 0,
	PERFETTO_MODE_TAGS = 1,
	PERFETTO_MODE_DETAIL = 2,
};

enum network_syscall_kind {
	NETWORK_SYS_SENDTO, NETWORK_SYS_RECVFROM,
	NETWORK_SYS_SENDMSG, NETWORK_SYS_RECVMSG,
	NETWORK_SYS_SENDMMSG, NETWORK_SYS_RECVMMSG,
	NETWORK_SYS_READ, NETWORK_SYS_WRITE,
	NETWORK_SYS_READV, NETWORK_SYS_WRITEV,
	NETWORK_SYS_SEND, NETWORK_SYS_RECV,
	NETWORK_SYS_COUNT,
};

typedef struct {
	pkt_args_t pkt;
	u32  trace_mode;
	u32  pid;
	u32  uid;
	bool uid_enabled;
	u32  netns;
	u32  max_event;
	bool drop_reason;
	bool detail;
	bool hooks;
	bool ready;
	bool stack;
	bool tiny_output;
	bool has_filter;
	bool latency_summary;
	bool func_stats;
	bool match_mode;
	bool latency_free;
	bool perfetto;
	bool perfetto_skip_icmp;
	u8   perfetto_mode;
	bool connect_diagnostics;
	bool wakeup_chain;
	bool rx_context;
	bool rx_ingress;
	u32  connect_syscall_nr;
	u32  getsockopt_syscall_nr;
	u32  network_syscall_nr[NETWORK_SYS_COUNT];
	u32  compat_network_syscall_nr[NETWORK_SYS_COUNT];
	bool network_socket_filter;
	u32  first_rtt;
	u32  last_rtt;
	u32  rate_limit;
	u32  latency_min;
	int  __rate_limit;
	u64  __last_update;
	u8   trace_status[TRACE_MAX];
	u8   trace_silent[(TRACE_MAX + 7) / 8];
	u64  event_count;
} bpf_args_t;

typedef struct {
	u16		meta;
	u16		func;
	u64		key;
	u32		key_generation;
	union {
		packet_t	pkt;
		sock_t		ske;
	};
	union {
		/* For FEXIT program only for now */
		u64	retval;
		struct {
			u16 latency_func1;
			u16 latency_func2;
			u32 latency;
		};
	};
#ifdef __F_STACK_TRACE
	u32		stack_id;
#endif
	u32		tid;
	u32		tgid;
	u32		uid;
	int		__event_filed[0];
} event_t;

typedef struct {
	u16 meta;
	u16 func;
	u64 key;
	u32 key_generation;
	u64 ts;
} tiny_event_t;

typedef struct {
	u16		meta;
	u16		func;
	u64		key;
	u32		key_generation;
	union {
		packet_t	pkt;
		sock_t		ske;
	};
	u64		retval;
#ifdef __F_STACK_TRACE
	u32		stack_id;
#endif
	u32		tid;
	u32		tgid;
	u32		uid;
	/* fields above are exactly the same as event_t's, and the below
	 * fields are what we need to add for detail event.
	 */
	char		task[16];
	char		ifname[16];
	u32		ifindex;
	u32		netns;
	/* The execution context above remains the real kernel/app context.
	 * These fields associate RX softirq/NAPI work with the owning socket.
	 */
	u32		owner_tid;
	u32		owner_tgid;
	u32		owner_uid;
	u64		owner_socket_key;
	u32		owner_socket_generation;
	u8		direction;
	u8		owner_valid;
	u8		owner_pending; /* RX metadata held until exact socket evidence. */
	u8		owner_evidence; /* 1 direct socket, 2 confirmed same skb instance. */
	/* Actual protocol call in whose context this packet was submitted/copied. */
	u64 io_start_ts;
	u64 syscall_start_ts;
	u32 io_tid;
	u32 io_tgid;
	u32 io_offset;
	u32 io_bytes;
	u8 io_role; /* 1 TX context, 2 RX copy attempt, 3 RX release, 4 stored TX context */
	u8 io_multiple; /* More than one submission call was observed for this skb. */
	u16 ingress_cpu;
	u32 ingress_age_ns; /* Nonzero only on a read missing its transport event. */
	int		__event_filed[0];
} detail_event_t;

typedef struct {
} pure_event_t;

enum {
	FUNC_TYPE_FUNC,
	FUNC_TYPE_RET,
	FUNC_TYPE_TINY,
	FUNC_TYPE_TRACING_RET,
	FUNC_TYPE_CONNECT,
	FUNC_TYPE_SYSCALL,
	FUNC_TYPE_RX_HANDOFF,
	FUNC_TYPE_MAX,
};

enum connect_event_kind {
	CONNECT_EVENT_START,
	CONNECT_EVENT_SOCKET,
	CONNECT_EVENT_RESULT,
	CONNECT_EVENT_SO_ERROR,
	CONNECT_EVENT_CANCEL,
};

typedef struct {
	u16 meta;
	u16 kind;
	u32 flags;
	u64 ts;
	u64 attempt_key;
	u64 socket_key;
	u32 socket_generation;
	s32 fd;
	s64 result;
	u32 tid;
	u32 tgid;
	u32 uid;
	u16 family;
	u16 remote_port;
	u8 remote_addr[16];
	sock_t ske;
	char task[16];
} connect_event_t;

#define CONNECT_EVENT_ASYNC_PENDING (1 << 0)



typedef struct {
	u16 meta;
	u16 kind;
	u32 syscall_nr;
	u64 start_ts;
	u64 ts;
	u64 socket_key;
	u64 requested_bytes;
	s64 result;
	u32 socket_generation;
	u32 tid;
	u32 tgid;
	u32 uid;
	s32 fd;
	u32 flags;
	u8 finished;
	u8 requested_valid;
	u8 require_socket;
	u8 abi; /* 0 native, 1 compat32, 2 x32 */
	u32 requested_messages;
	char task[16];
	/* Scheduler evidence for the uninterrupted running segment at entry.
	 * This is a direct wake/run observation, not application task causality. */
	u64 waking_ts;
	u64 wakeup_ts;
	u64 run_start_ts;
	u64 waker_start_time;
	u32 waker_tid;
	u32 waker_tgid;
	u32 waking_cpu;
	u32 run_cpu;
	u32 waking_preempt_count;
	u8 wakeup_status; /* 0 disabled, 1 unknown, 2 observed, 3 run without wake */
	u8 waking_context; /* 0 unknown, 1 task, 2 hardirq, 3 softirq, 4 nmi */
	char waker_task[16];
} network_syscall_event_t;

enum rx_handoff_kind {
	RX_HANDOFF_READY,
};

/* Direct socket callback observation. This does not identify a triggering
 * packet or a scheduler wakee, which need independent evidence. */
typedef struct {
	u16 meta;
	u16 kind;
	u16 func;
	u64 ts;
	u64 socket_key;
	u32 socket_generation;
	u32 tid;
	u32 tgid;
	u32 uid;
	u32 owner_tid;
	u32 owner_tgid;
	u32 owner_uid;
	u32 netns;
	u8 owner_valid;
	char task[16];
	sock_t ske;
} rx_handoff_event_t;

enum {
	PACKET_DIRECTION_UNKNOWN,
	PACKET_DIRECTION_TX,
	PACKET_DIRECTION_RX,
};


#define FUNC_STATUS_FREE	(1 << 0)
#define FUNC_STATUS_SK		(1 << 1)
#define FUNC_STATUS_RX		(1 << 2)
#define FUNC_STATUS_MATCHER	(1 << 3)
#define FUNC_STATUS_STACK	(1 << 4)
#define FUNC_STATUS_RET		(1 << 5)
#define FUNC_STATUS_CFREE	(1 << 6) /* custom skb free function */
#define FUNC_STATUS_TX		(1 << 7)

#undef DEFINE_EVENT
#define DEFINE_EVENT(name, fields...)		\
typedef struct {				\
	event_t event;				\
	int __event_filed[0];			\
	fields					\
} name;						\
typedef struct {				\
	detail_event_t event;			\
	int __event_filed[0];			\
	fields					\
} detail_##name;				\
typedef struct {				\
	fields					\
} pure_##name;
#define event_field(type, name) type name;

DEFINE_EVENT(drop_event_t,
	event_field(u64, location)
	event_field(u32, reason)
)

DEFINE_EVENT(reset_event_t,
	event_field(unsigned char, state)
	event_field(u32, reason)
)

DEFINE_EVENT(nf_event_t,
	event_field(char, table[8])
	event_field(char, chain[8])
	event_field(u8, hook)
	event_field(u8, pf)
)

DEFINE_EVENT(nf_hooks_event_t,
	event_field(char, table[8])
	event_field(char, chain[8])
	event_field(u8, hook)
	event_field(u8, pf)
	event_field(u64, hooks[6])
)

DEFINE_EVENT(qdisc_event_t,
	event_field(u64, last_update)
	event_field(u32, state)
	event_field(u32, qlen)
	event_field(u32, flags)
	event_field(u8, last_update_valid)
)

DEFINE_EVENT(rtt_event_t,
	event_field(u32, first_rtt)
	event_field(u32, last_rtt)
)

DEFINE_EVENT(socket_create_event_t,
	event_field(u64, start_ts)
)

DEFINE_EVENT(sock_state_event_t,
	event_field(int, oldstate)
	event_field(int, newstate)
)

#define MAX_EVENT_SIZE sizeof(detail_nf_hooks_event_t)

typedef struct __attribute__((__packed__)) {
	u16 meta;
	u16 func;
	u32 tid;
	u64 ts;
	u64 val;
} retevent_t;

typedef enum trace_mode {
	TRACE_MODE_BASIC,
	TRACE_MODE_DROP,
	TRACE_MODE_TIMELINE,
	TRACE_MODE_DIAG,
	TRACE_MODE_SOCK,
	TRACE_MODE_MONITOR,
	TRACE_MODE_RTT,
	TRACE_MODE_LATENCY,
	/* following is some fake mode */
	TRACE_MODE_TINY = 16,
} trace_mode_t;

enum rule_type {
	/* equal */
	RULE_RETURN_EQ = 1,
	/* not equal */
	RULE_RETURN_NE,
	/* less than */
	RULE_RETURN_LT,
	/* greater then */
	RULE_RETURN_GT,
	/* in range */
	RULE_RETURN_RANGE,
	/* always active this rule */
	RULE_RETURN_ANY,
};

#define MAX_RULE_COUNT	8
#define MAX_STATS_BUCKETS 17
#define LAST_STATS_BUCKET (MAX_STATS_BUCKETS - 1)
typedef struct {
	int expected[MAX_RULE_COUNT];
	int op[MAX_RULE_COUNT];
} rules_ret_t;

#define TRACE_MODE_BASIC_MASK		(1 << TRACE_MODE_BASIC)
#define TRACE_MODE_TIMELINE_MASK	(1 << TRACE_MODE_TIMELINE)
#define TRACE_MODE_DIAG_MASK		(1 << TRACE_MODE_DIAG)
#define TRACE_MODE_DROP_MASK		(1 << TRACE_MODE_DROP)
#define TRACE_MODE_SOCK_MASK		(1 << TRACE_MODE_SOCK)
#define TRACE_MODE_MONITOR_MASK		(1 << TRACE_MODE_MONITOR)
#define TRACE_MODE_RTT_MASK		(1 << TRACE_MODE_RTT)
#define TRACE_MODE_LATENCY_MASK		(1 << TRACE_MODE_LATENCY)
#define TRACE_MODE_TINY_MASK		(1 << TRACE_MODE_TINY)

#define TRACE_MODE_SKB_REQUIRE_MASK				\
	(TRACE_MODE_BASIC_MASK | TRACE_MODE_TIMELINE_MASK |	\
	 TRACE_MODE_DIAG_MASK | TRACE_MODE_DROP_MASK |		\
	 TRACE_MODE_RTT_MASK | TRACE_MODE_LATENCY_MASK)
#define TRACE_MODE_SOCK_REQUIRE_MASK	TRACE_MODE_SOCK_MASK
#define TRACE_MODE_ALL_MASK					\
	(TRACE_MODE_SKB_REQUIRE_MASK | TRACE_MODE_MONITOR_MASK |\
	 TRACE_MODE_SOCK_REQUIRE_MASK)
#define TRACE_MODE_BPF_CTX_MASK		\
	(TRACE_MODE_DIAG_MASK | TRACE_MODE_TIMELINE_MASK |	\
	 TRACE_MODE_LATENCY_MASK)
#define TRACE_MODE_CTX_MASK		\
	(TRACE_MODE_DIAG_MASK | TRACE_MODE_TIMELINE_MASK)

#define __MACRO_SIZE(macro)	sizeof(#macro)
#define MACRO_SIZE(macro)	__MACRO_SIZE(macro)
#define __MACRO_CONCAT(a, b)	a##b
#define MACRO_CONCAT(a, b)	__MACRO_CONCAT(a, b)

#define TRACE_PREFIX		__trace_
#define TRACE_RET_PREFIX	ret__trace_
#define TRACE_PREFIX_LEN	MACRO_SIZE(TRACE_PREFIX)
#define TRACE_NAME(name)	MACRO_CONCAT(TRACE_PREFIX, name)
#define TRACE_RET_NAME(name)	MACRO_CONCAT(TRACE_RET_PREFIX, name)

/* Pack default kprobe metadata into the 64-bit attach cookie so multiple
 * kprobes can share a single verified BPF program on Linux 5.15+. */
#define KPROBE_COOKIE_ENCODE(func, skb_idx, sk_idx) \
	(((u64)(u16)(func)) | (((u64)((skb_idx) & 0xf)) << 16) | \
	 (((u64)((sk_idx) & 0xf)) << 20))
#define KPROBE_COOKIE_FUNC(cookie)	((u16)((cookie) & 0xffff))
#define KPROBE_COOKIE_SKB_IDX(cookie)	((u8)(((cookie) >> 16) & 0xf))
#define KPROBE_COOKIE_SK_IDX(cookie)	((u8)(((cookie) >> 20) & 0xf))

#if defined(__F_NO_SK_FLAGS_OFFSET) && defined(__F_SK_PRPTOCOL_LEGACY)
#define __F_DISABLE_SOCK
#endif

#ifdef INLINE_MODE
#define __F_INIT_EVENT
#endif

#endif
