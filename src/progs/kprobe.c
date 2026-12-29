#define KBUILD_MODNAME ""

#include "skb_parse.h"
#include "shared.h"
#include "core.h"

#define pt_regs_param_0 PT_REGS_PARM1
#define pt_regs_param_1 PT_REGS_PARM2
#define pt_regs_param_2 PT_REGS_PARM3
#define pt_regs_param_3 PT_REGS_PARM4
#define pt_regs_param_4 PT_REGS_PARM5

#define ctx_get_arg(ctx, index) (void *)pt_regs_param_##index((struct pt_regs*)ctx)
#define info_get_arg(info, index) ctx_get_arg(info->ctx, index)

#define DECLARE_FAKE_FUNC(name)					\
	static inline int name(context_info_t *info)

/* one trace may have more than one implement */
#define __DEFINE_KPROBE_INIT(name, target, info_init...)	\
	DECLARE_FAKE_FUNC(fake__##name);			\
	SEC("kretprobe/"#target)				\
	int TRACE_RET_NAME(name)(struct pt_regs *ctx)		\
	{							\
		return handle_exit(ctx, INDEX_##name);		\
	}							\
	SEC("kprobe/"#target)					\
	int TRACE_NAME(name)(struct pt_regs *ctx)		\
	{							\
		context_info_t info = {				\
			.func = INDEX_##name,			\
			.ctx = ctx,				\
			.args = (void *)CONFIG(),		\
			info_init				\
		};						\
		prepare_function_io_args(&info, INDEX_##name);\
		perfetto_record_submission(&info, INDEX_##name);\
		if (pre_handle_entry(&info, INDEX_##name))	\
			return 0;				\
		handle_entry_finish(&info,			\
				    fake__##name(&info));	\
		return 0;					\
	}							\
	DECLARE_FAKE_FUNC(fake__##name)

/* expand name and target sufficiently */
#define DEFINE_KPROBE_INIT(name, target, dummy, info_init...)	\
	__DEFINE_KPROBE_INIT(name, target, info_init)

#define KPROBE_DEFAULT(name, skb_index, sk_index, dummy)	\
	DEFINE_KPROBE_INIT(name, name, dummy,			\
		.skb = nt_ternary_take(skb_index,		\
				       ctx_get_arg(ctx, skb_index),\
				       NULL),			\
		.sk = nt_ternary_take(sk_index,			\
				      ctx_get_arg(ctx, sk_index),\
				      NULL)) {			\
	return default_handle_entry(info);			\
}

#define DEFINE_TP_INIT(name, cata, tp, info_init...)		\
	DECLARE_FAKE_FUNC(fake__##name);			\
	SEC("tp/"#cata"/"#tp)					\
	int TRACE_NAME(name)(void *ctx) {			\
		context_info_t info = {				\
			.func = INDEX_##name,			\
			.ctx = ctx,				\
			.args = (void *)CONFIG(),		\
			info_init				\
		};						\
		if (pre_handle_entry(&info, INDEX_##name))	\
			return 0;				\
		handle_entry_finish(&info,			\
				    fake__##name(&info));	\
		return 0;					\
	}							\
	DECLARE_FAKE_FUNC(fake__##name)
#define DEFINE_TP(name, cata, tp, skb_index, offset)		\
	DEFINE_TP_INIT(name, cata, tp,				\
		       .skb = *(void **)(ctx + offset))
#define DEFINE_TP_SK(name, cata, tp, sk_index, offset)		\
	DEFINE_TP_INIT(name, cata, tp,				\
		       .sk = *(void **)(ctx + offset))
#define TP_DEFAULT(name, cata, tp, skb, offset)			\
	DEFINE_TP(name, cata, tp, skb, offset)			\
	{							\
		return default_handle_entry(info);		\
	}
#define FNC(name)

static inline int handle_exit(struct pt_regs *ctx, int func);
static inline void get_ret(context_info_t *info);
static inline int default_handle_entry(context_info_t *info);

#include "core.c"

#ifndef NO_BTF
/* Keep an independent receive observation for a live, already tracked skb.
 * Never create identities or attribute socket ownership in this raw hook. */
SEC("raw_tp/netif_receive_skb")
int anettrace_ingress(u64 *ctx)
{
	bpf_args_t *args = (void *)CONFIG();
	u64 key = ctx[0];
	struct sk_buff *skb = (void *)key;
	perfetto_packet_instance_t *packet;

	if (!args || !args->ready || !args->rx_ingress || !key)
		return 0;
	packet = bpf_map_lookup_elem(&m_perfetto_packets, &key);
	if (packet && !packet->released && packet->head &&
	    packet->head == (u64)_C(skb, head)) {
		packet->ingress_cpu = bpf_get_smp_processor_id();
		packet->ingress_ts = bpf_ktime_get_ns();
	}
	return 0;
}
#endif

static __always_inline u64 get_ret_key(int func)
{
	return (bpf_get_current_pid_tgid() << 32) + func;
}

static inline void get_ret(context_info_t *info)
{
	int *ref;
	u64 key;

	if (!(info->func_status & FUNC_STATUS_RET))
		return;

	key = get_ret_key(info->func);
	ref = bpf_map_lookup_elem(&m_ret, &key);
	if (!ref) {
		int v = 1;

		bpf_map_update_elem(&m_ret, &key, &v, 0);
		return;
	}
	(*ref)++;
}

static inline int put_ret(bpf_args_t *args, int func)
{
	int *ref;
	u64 key;

	if (!(get_func_status(args, func) & FUNC_STATUS_RET))
		return 1;

	key = get_ret_key(func);
	ref = bpf_map_lookup_elem(&m_ret, &key);
	if (!ref || *ref <= 0) {
		bpf_map_delete_elem(&m_ret, &key);
		return 1;
	}
	(*ref)--;
	return 0;
}

static inline int handle_exit(struct pt_regs *ctx, int func)
{
	bpf_args_t *args = (void *)CONFIG();
	retevent_t event;

	if (!args->ready || put_ret(args, func))
		return 0;

	event = (retevent_t) {
		.ts = bpf_ktime_get_ns(),
		.func = func,
		.meta = FUNC_TYPE_RET,
		.val = PT_REGS_RC(ctx),
		.tid = (u32)bpf_get_current_pid_tgid(),
	};

	if (args->perfetto)
		perfetto_io_exit(func);
	if (func == INDEX_skb_clone)
		init_ctx_match((void *)event.val, func, false);
	if (args->perfetto && func_is_silent(args, func))
		return 0;

	EVENT_OUTPUT(ctx, event);
	return 0;
}

#ifndef NO_BTF
static u64 (*const _nt_get_attach_cookie)(void *ctx) =
	(void *)BPF_FUNC_get_attach_cookie;

static __always_inline void *pt_regs_arg_by_idx(struct pt_regs *ctx, u8 idx)
{
	unsigned long val = 0;

	/* Keep each ctx load at a constant offset and converge verifier states. */
	if (idx == 1) {
		val = PT_REGS_PARM1(ctx);
		asm volatile("" : "+r"(val));
	} else if (idx == 2) {
		val = PT_REGS_PARM2(ctx);
		asm volatile("" : "+r"(val));
	} else if (idx == 3) {
		val = PT_REGS_PARM3(ctx);
		asm volatile("" : "+r"(val));
	} else if (idx == 4) {
		val = PT_REGS_PARM4(ctx);
		asm volatile("" : "+r"(val));
	} else if (idx == 5) {
		val = PT_REGS_PARM5(ctx);
		asm volatile("" : "+r"(val));
	} else {
		asm volatile("" : "+r"(val));
	}
	return (void *)val;
}

SEC("kprobe")
int __trace_kprobe_shared(struct pt_regs *ctx)
{
	u64 cookie = _nt_get_attach_cookie(ctx);
	u16 func = KPROBE_COOKIE_FUNC(cookie);
	u8 skb_idx = KPROBE_COOKIE_SKB_IDX(cookie);
	u8 sk_idx = KPROBE_COOKIE_SK_IDX(cookie);
	context_info_t info = {
		.func = func,
		.ctx = ctx,
		.args = (void *)CONFIG(),
		.skb = pt_regs_arg_by_idx(ctx, skb_idx),
		.sk = pt_regs_arg_by_idx(ctx, sk_idx),
	};

	prepare_function_io_args(&info, func);
	perfetto_record_submission(&info, func);
	if (pre_handle_entry(&info, func))
		return 0;
	handle_entry_finish(&info, default_handle_entry(&info));
	return 0;
}

SEC("kprobe")
int __trace_kprobe_sk_shared(struct pt_regs *ctx)
{
	u64 cookie = _nt_get_attach_cookie(ctx);
	u16 func = KPROBE_COOKIE_FUNC(cookie);
	u8 sk_idx = KPROBE_COOKIE_SK_IDX(cookie);
	context_info_t info = {
		.func = func,
		.ctx = ctx,
		.args = (void *)CONFIG(),
		.skb = NULL,
		.sk = pt_regs_arg_by_idx(ctx, sk_idx),
	};

	prepare_function_io_args(&info, func);
	if (pre_handle_entry(&info, func))
		return 0;
	handle_entry_finish(&info, default_handle_entry(&info));
	return 0;
}

SEC("kretprobe")
int __trace_kretprobe_shared(struct pt_regs *ctx)
{
	u16 func = KPROBE_COOKIE_FUNC(_nt_get_attach_cookie(ctx));

	return handle_exit(ctx, func);
}
#endif
