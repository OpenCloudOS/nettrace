#include <errno.h>
#include <sys/sysinfo.h>
#include <parse_sym.h>

#include "trace.h"
#include "progs/kprobe.skel.h"
#include "analysis.h"

#define MAX_CPU_COUNT 1024

const char *kprobe_type = "/sys/bus/event_source/devices/kprobe/type";

struct list_head cpus[MAX_CPU_COUNT];
trace_ops_t probe_ops;
static struct kprobe *skel;
static bool use_shared_kprobe;
static int shared_kprobe_support = -1;
static bool tracepoints_attached;
static struct bpf_link **probe_links;
static size_t probe_link_count;
static size_t probe_link_cap;

static void probe_track_link(struct bpf_link *link)
{
	struct bpf_link **grown;
	size_t next_cap;

	if (!link)
		return;
	if (probe_link_count == probe_link_cap) {
		next_cap = probe_link_cap ? probe_link_cap * 2 : 64;
		grown = realloc(probe_links, next_cap * sizeof(*probe_links));
		if (!grown)
			return;
		probe_links = grown;
		probe_link_cap = next_cap;
	}
	probe_links[probe_link_count++] = link;
}

static void probe_destroy_links(void)
{
	size_t i;

	for (i = 0; i < probe_link_count; i++)
		bpf_link__destroy(probe_links[i]);
	free(probe_links);
	probe_links = NULL;
	probe_link_count = 0;
	probe_link_cap = 0;
	tracepoints_attached = false;
}

bool probe_supports_shared_kprobe(void)
{
#ifndef NO_BTF
	if (shared_kprobe_support < 0) {
		shared_kprobe_support = file_exist(kprobe_type) &&
			libbpf_probe_bpf_helper(BPF_PROG_TYPE_KPROBE,
						BPF_FUNC_get_attach_cookie,
						NULL) == 1;
	}
	return shared_kprobe_support > 0;
#else
	return false;
#endif
}

#ifndef NO_BTF
static bool probe_trace_uses_shared(const trace_t *trace)
{
	return use_shared_kprobe && trace->type == TRACE_FUNCTION &&
	       !trace->custom && (trace->skb || trace->sk) &&
	       trace->skb <= 5 && trace->sk <= 5;
}
#endif

static bool probe_wakeup_required(trace_t *trace)
{
	if (!trace_ctx.bpf_args.wakeup_chain)
		return false;
	return trace->index == INDEX_network_sched_waking ||
	       trace->index == INDEX_network_sched_wakeup ||
	       trace->index == INDEX_network_sched_switch ||
	       trace->index == INDEX_network_sys_enter ||
	       trace->index == INDEX_network_sys_exit;
}

static int probe_trace_attach_manual(trace_t *trace, char *prog_name,
				     bool retprobe)
{
	struct bpf_program *prog;
	struct bpf_link *link;
	bool legacy;
	int err;

	prog = bpf_pbn(skel->obj, prog_name);
	if (!prog) {
		pr_verb("failed to find prog %s\n", prog_name);
		return -ENOENT;
	}

	bpf_program__set_autoattach(prog, false);
	if (!trace_is_func(trace)) {
		char category[64], event[64];

		if (!trace->tp || sscanf(trace->tp, "%63[^/]/%63s", category,
					 event) != 2)
			return -EINVAL;
		link = bpf_program__attach_tracepoint(prog, category, event);
		err = libbpf_get_error(link);
		if (err) {
			pr_warn("tracepoint %s unavailable: %s (%d); its events will be missing\n",
				trace->tp, strerror(-err), err);
			return err;
		}
		probe_track_link(link);
		pr_verb("manually attach tracepoint %s success\n", trace->tp);
		return 0;
	}
	legacy = !file_exist(kprobe_type);

again:
	if (!legacy) {
		link = bpf_program__attach_kprobe(prog, retprobe, trace->name);
		err = libbpf_get_error(link);
		if (!err)
			probe_track_link(link);
	}
	else
		err = compat_bpf_attach_kprobe(bpf_program__fd(prog),
					       trace->name, retprobe);

	if (err && !legacy) {
		pr_verb("retring to attach in legacy mode, prog=%s, func=%s\n",
			prog_name, trace->name);
		legacy = true;
		goto again;
	}

	if (err) {
		pr_err("failed to manually attach program prog=%s, func=%s\n",
		       prog_name, trace->name);
		return err;
	}

	pr_verb("manually attach prog %s success\n", prog_name);
	return 0;
}

int probe_attach_tracepoints(void)
{
	trace_t *trace;

	if (tracepoints_attached)
		return 0;
	trace_for_each(trace) {
		int err;

		if (!trace_is_usable(trace) || trace_is_func(trace))
			continue;
		err = probe_trace_attach_manual(trace, trace->prog, false);
		if (err && ((trace_ctx.args.connect_diagnostics &&
			     trace->connect_required) || probe_wakeup_required(trace)))
			return err;
	}
	tracepoints_attached = true;
	return 0;
}

#ifndef NO_BTF
static int probe_attach_kprobe_one(trace_t *trace, struct bpf_program *prog,
				   const char *prog_name, u64 cookie,
				   bool retprobe, bool shared)
{
	DECLARE_LIBBPF_OPTS(bpf_kprobe_opts, opts,
		.retprobe = retprobe,
		.bpf_cookie = cookie,
	);
	struct bpf_link *link;
	int err;

	link = bpf_program__attach_kprobe_opts(prog, trace->name, &opts);
	err = libbpf_get_error(link);
	if (!err) {
		probe_track_link(link);
		pr_verb("attach prog %s func %s success\n", prog_name, trace->name);
		return 0;
	}
	if (!shared) {
		pr_verb("retring to attach in legacy mode, prog=%s, func=%s\n",
			prog_name, trace->name);
		err = compat_bpf_attach_kprobe(bpf_program__fd(prog),
					       trace->name, retprobe);
		if (!err)
			return 0;
	}
	pr_err("failed to attach program prog=%s, func=%s (%d)\n",
	       prog_name, trace->name, err);
	return err;
}

static int probe_trace_attach_shared(void)
{
	char kret_name[128];
	trace_t *trace;
	int err;

	err = probe_attach_tracepoints();
	if (err)
		return err;

	err = trace_finalize_symbols();
	if (err)
		return err;
	bpf_set_config(skel, bss, trace_ctx.bpf_args);

	trace_startup_mark("attach_begin");
	trace_for_each(trace) {
		struct bpf_program *prog;
		bool shared;

		if (!trace_is_usable(trace) || !trace_is_func(trace))
			continue;
		shared = probe_trace_uses_shared(trace);
		if (!trace_is_retonly(trace)) {
			prog = shared ?
			       (trace->skb ? skel->progs.__trace_kprobe_shared :
					     skel->progs.__trace_kprobe_sk_shared) :
			       bpf_pbn(skel->obj, trace->prog);
			if (prog) {
				err = probe_attach_kprobe_one(
					trace, prog, trace->prog,
					shared ? KPROBE_COOKIE_ENCODE(
						trace->index, trace->skb, trace->sk) : 0,
					false, shared);
				if (err && ((trace_ctx.args.connect_diagnostics &&
					     trace->connect_required) ||
					    probe_wakeup_required(trace)))
					return err;
			}
		}
		if (!trace_is_ret(trace))
			continue;
		if (shared) {
			prog = skel->progs.__trace_kretprobe_shared;
		} else {
			snprintf(kret_name, sizeof(kret_name), "ret%s", trace->prog);
			prog = bpf_pbn(skel->obj, kret_name);
		}
		if (prog) {
			err = probe_attach_kprobe_one(
				trace, prog, trace->prog,
				shared ? KPROBE_COOKIE_ENCODE(trace->index, 0, 0) : 0,
				true, shared);
			if (err && trace_ctx.args.connect_diagnostics &&
			    trace->connect_required)
				return err;
		}
	}
	return 0;
}
#endif

static int probe_trace_attach()
{
	bool auto_attach = false;
	char kret_name[128];
	trace_t *trace;

#ifndef NO_BTF
	if (use_shared_kprobe)
		return probe_trace_attach_shared();
#endif

	trace_startup_mark("attach_begin");
again:
	trace_for_each(trace) {
		int err;

		if (!trace_is_usable(trace))
			continue;
		if ((auto_attach && !(trace->status & TRACE_ATTACH_MANUAL)) ||
		    (!auto_attach && (trace->status & TRACE_ATTACH_MANUAL))) {
			err = probe_trace_attach_manual(trace, trace->prog, false);
			if (err && ((trace_ctx.args.connect_diagnostics &&
				     trace->connect_required) || probe_wakeup_required(trace)))
				return err;
			if (!trace_is_ret(trace))
				continue;

			sprintf(kret_name, "ret%s", trace->prog);
			err = probe_trace_attach_manual(trace, kret_name, true);
			if (err && trace_ctx.args.connect_diagnostics &&
			    trace->connect_required)
				return err;
		}
	}

	if (!auto_attach && kprobe__attach(skel)) {
		/* libbpf may have attached earlier programs before failing.
		 * Drop those skeleton-owned links before manually retrying,
		 * otherwise the same probe emits every event twice. Explicit
		 * manual links are not owned by the skeleton and remain intact. */
		kprobe__detach(skel);
		auto_attach = true;
		pr_warn("failed to auto attach kprobe, trying manual attach...\n");
		goto again;
	}

	return 0;
}

/* In kprobe, we only enable the monitor for the traces with "any" rule */
static void probe_check_monitor()
{
	trace_t *trace;

	if (trace_ctx.mode != TRACE_MODE_MONITOR)
		return;

	trace_for_each(trace) {
		if (!trace_is_func(trace) || trace_is_invalid(trace))
			continue;

		/* kprobe don't support to monitor function exit */
		if (trace->monitor == TRACE_MONITOR_EXIT) {
			pr_debug("disabled monitor_exit for kprobe\n");
			trace_set_invalid_reason(trace, "monitor");
		}
	}
}

static void probe_prune_unused_maps(void)
{
	/* set the max entries of perf event map to current cpu count */
	bpf_map__set_max_entries(skel->maps.m_event, get_nprocs_conf());
	if (!trace_ctx.bpf_args.wakeup_chain)
		bpf_map__set_max_entries(skel->maps.m_network_wakeups, 1);
	if (!trace_ctx.bpf_args.connect_diagnostics) {
		bpf_map__set_max_entries(skel->maps.m_connect_pending, 1);
		bpf_map__set_max_entries(skel->maps.m_connect_fd, 1);
		bpf_map__set_max_entries(skel->maps.m_connect_getsockopt, 1);
		bpf_map__set_max_entries(skel->maps.m_connect_socket, 1);
	}
	if (!trace_ctx.bpf_args.perfetto) {
		bpf_map__set_max_entries(skel->maps.m_perfetto_socket_owner, 1);
		bpf_map__set_max_entries(skel->maps.m_perfetto_socket_generation, 1);
		bpf_map__set_max_entries(skel->maps.m_perfetto_flow_owner, 1);
		bpf_map__set_max_entries(skel->maps.m_network_syscalls, 1);
		bpf_map__set_max_entries(skel->maps.m_perfetto_packets, 1);
		bpf_map__set_max_entries(skel->maps.m_perfetto_io, 1);
		bpf_map__set_max_entries(skel->maps.m_socket_create_start, 1);
	}
#ifdef __F_STACK_TRACE
	if (!trace_ctx.bpf_args.stack)
		bpf_map__set_max_entries(skel->maps.m_stack, 1);
#endif
	if (!(trace_ctx.mode_mask & TRACE_MODE_BPF_CTX_MASK))
		bpf_map__set_max_entries(skel->maps.m_matched, 1);
}

static int probe_trace_load()
{
	DECLARE_LIBBPF_OPTS(bpf_object_open_opts, opts,
		.btf_custom_path = trace_ctx.args.btf_path,
	);
	int i = 0, load_err;

	use_shared_kprobe = false;
	trace_startup_mark("skel_open_begin");
	skel = kprobe__open_opts(&opts);
	if (!skel) {
		pr_err("failed to open kprobe-based eBPF\n");
		goto err;
	}
	trace_startup_mark("skel_open_end");
	pr_debug("eBPF is opened successfully\n");

	probe_prune_unused_maps();
	trace_startup_mark("helper_probe_begin");
#ifndef BPF_NO_GLOBAL_DATA
	skel->rodata->bpf_func_exist[BPF_LOCAL_FUNC_jiffies64] =
		libbpf_probe_bpf_helper(BPF_PROG_TYPE_KPROBE, BPF_FUNC_jiffies64, NULL) == 1;
	skel->rodata->capture_trace_mode = trace_ctx.bpf_args.trace_mode;
#endif
#ifdef NO_BTF
	trace_ctx.bpf_args.rx_ingress = false;
#else
	use_shared_kprobe = probe_supports_shared_kprobe();
	trace_ctx.bpf_args.rx_ingress = trace_ctx.bpf_args.rx_ingress &&
		!trace_is_invalid(&trace___netif_receive_skb_core) &&
		libbpf_probe_bpf_prog_type(BPF_PROG_TYPE_RAW_TRACEPOINT, NULL) == 1;
	bpf_program__set_autoload(skel->progs.anettrace_ingress, trace_ctx.bpf_args.rx_ingress);
	bpf_program__set_autoattach(skel->progs.anettrace_ingress, false);
	bpf_program__set_autoattach(skel->progs.__trace_kprobe_shared, false);
	bpf_program__set_autoattach(skel->progs.__trace_kprobe_sk_shared, false);
	bpf_program__set_autoattach(skel->progs.__trace_kretprobe_shared, false);
#endif
	trace_startup_mark("helper_probe_end");

	if (!use_shared_kprobe) {
		load_err = trace_finalize_symbols();
		if (load_err)
			goto err;
	}

	trace_ctx.obj = skel->obj;
	trace_startup_mark("autoload_begin");
	load_err = trace_pre_load();
#ifndef NO_BTF
	if (!load_err) {
		bool need_skb = false, need_sk = false, need_ret = false;

		if (use_shared_kprobe) {
			struct bpf_program *prog;
			char kret_name[128];
			trace_t *trace;

			trace_for_each(trace) {
				if (!probe_trace_uses_shared(trace))
					continue;
				prog = bpf_pbn(skel->obj, trace->prog);
				if (prog)
					bpf_program__set_autoload(prog, false);
				snprintf(kret_name, sizeof(kret_name), "ret%s", trace->prog);
				prog = bpf_pbn(skel->obj, kret_name);
				if (prog)
					bpf_program__set_autoload(prog, false);
				if (!trace_is_usable(trace))
					continue;
				if (!trace_is_retonly(trace)) {
					if (trace->skb)
						need_skb = true;
					else
						need_sk = true;
				}
				if (trace_is_ret(trace))
					need_ret = true;
			}
		}
		bpf_program__set_autoload(skel->progs.__trace_kprobe_shared, need_skb);
		bpf_program__set_autoload(skel->progs.__trace_kprobe_sk_shared, need_sk);
		bpf_program__set_autoload(skel->progs.__trace_kretprobe_shared, need_ret);
	}
#endif
	if (!load_err) {
		trace_startup_mark("autoload_end");
		load_err = trace_load_skeleton(skel->skeleton, trace_ctx.args.verifier_stats);
	}
	if (load_err) {
		pr_err("failed to load kprobe-based eBPF (error %d); use --libbpf-debug for verifier details\n", load_err);
		goto err;
	}
	pr_debug("eBPF is loaded successfully\n");

#ifndef NO_BTF
	if (trace_ctx.bpf_args.rx_ingress) {
		struct bpf_link *link = bpf_program__attach_raw_tracepoint(
			skel->progs.anettrace_ingress, "netif_receive_skb");
		if (libbpf_get_error(link)) {
			trace_ctx.bpf_args.rx_ingress = false;
			pr_warn("optional netif_receive_skb backup unavailable\n");
		} else {
			probe_track_link(link);
		}
	}
#endif
	bpf_set_config(skel, bss, trace_ctx.bpf_args);

	for (; i < ARRAY_SIZE(cpus); i++)
		INIT_LIST_HEAD(&cpus[i]);

	return 0;
err:
	return -1;
}

static bool is_trace_supported(trace_t *trace)
{
	struct kprobe *tmp = kprobe__open();
	struct bpf_program *prog;
	int err;

	if (!tmp) {
		pr_verb("failed to open kernel feature probe for trace: %s\n", trace->prog);
		return false;
	}
#ifndef BPF_NO_GLOBAL_DATA
	tmp->rodata->capture_trace_mode = trace_ctx.bpf_args.trace_mode;
#endif
	bpf_object__for_each_program(prog, tmp->obj) {
		if (strcmp(trace->prog, bpf_program__name(prog)) != 0)
			bpf_program__set_autoload(prog, false);
	}
	err = kprobe__load(tmp);
	kprobe__destroy(tmp);

	if (err)
		pr_verb("kernel feature probe failed for trace: %s\n",
			trace->prog);
	else
		pr_debug("kernel feature probe success for trace: %s\n",
			 trace->prog);

	return err == 0;
}

static void probe_trace_feat_probe()
{
	trace_t *trace;

	trace_for_each(trace) {
		if (!trace->probe || !trace_is_usable(trace))
			continue;
		if (!is_trace_supported(trace))
			trace_set_invalid(trace);
	}
}

void probe_trace_close()
{
	trace_cancel_async_symbols();
	probe_destroy_links();
	if (skel)
		kprobe__destroy(skel);
	skel = NULL;
}

static struct list_head *entry_head(u32 key)
{
	/* simple hash function to avoid collision */
	return &cpus[key % MAX_CPU_COUNT];
}

static analyzer_result_t probe_analy_exit(trace_t *trace, analy_exit_t *e)
{
	struct list_head *head;
	u32 key = e->event.tid;
	analy_entry_t *pos;

	head = entry_head(key);
	if (list_empty(head)) {
		pr_debug("no entry found for exit: %s pid=%d (list empty)\n",
			 trace->name, key);
		goto out;
	}

	/* the entry is added to the head, so the lastest added entry will be
	 * matched first.
	 */
	list_for_each_entry(pos, head, ret_list) {
		if (pos->event->func == e->event.func &&
		    pos->event->tid == key)
			goto found;
	}
	pr_debug("no entry found for exit: %s pid: %d; func: %d, "
		 "last_func: %d\n", trace->name, key,
		 e->event.func, pos->event->func);
	goto out;
found:
	pos->status |= ANALY_ENTRY_RETURNED;
	pos->priv = e->event.val;
	list_del(&pos->ret_list);
	put_fake_analy_ctx(pos->fake_ctx);
	e->entry = pos;
	pos->status &= ~ANALY_ENTRY_ONLIST;
	pr_debug("found exit for entry: %s(%llx) pid=%d with return "
		 "value %llx, ctx:%llx:%u\n", trace->name, pos->event->key,
		 key, e->event.val, PTR2X(pos->ctx),
		 pos->ctx->refs);
out:
	return RESULT_CONT;
}

static analyzer_result_t probe_analy_entry(trace_t *trace, analy_entry_t *e)
{
	struct list_head *head;

	if (!trace_is_ret(trace)) {
		pr_debug("entry found for %s(%llx), ctx:%llx:%d\n", trace->name,
			 (u64)e->event->key, PTR2X(e->ctx),
			 e->ctx->refs);
		goto out;
	}
	head = entry_head(e->event->tid);
	list_add(&e->ret_list, head);
	get_fake_analy_ctx(e->fake_ctx);
	pr_debug("mounted entry %s(%llx) pid %d, ctx:%llx:%d\n", trace->name,
		 (u64)e->event->key, e->event->tid, PTR2X(e->ctx),
		 e->ctx->refs);
	e->status |= ANALY_ENTRY_ONLIST;

out:
	return RESULT_CONT;
}

static void probe_trace_ready()
{
	bpf_set_config_field(skel, bss, bpf_args_t, ready, true);
}

#ifdef __F_STACK_TRACE
static void probe_print_stack(int key)
{
	if (key <= 0)
	{
		pr_info("Call Stack Error! Invalid stack id:%d.\n", key);
		return;
	}

	int map_fd = bpf_map__fd(skel->maps.m_stack);
	__u64 ip[PERF_MAX_STACK_DEPTH] = {};
	struct sym_result *sym;
	int i = 0;

	if (bpf_map_lookup_elem(map_fd, &key, ip)) {
		pr_info("Call Stack Error!\n");
		return;
	}

	pr_info("Call Stack:\n");
	for (; i < PERF_MAX_STACK_DEPTH && ip[i]; i++) {
		sym = sym_parse(ip[i]);
		if (!sym)
			break;
		pr_info("    -> %s\n", sym->desc);
	}
	pr_info("\n");
}
#else
static void probe_print_stack(int key) { }
#endif

static bool probe_trace_supported()
{
	return true;
}

analyzer_t probe_analyzer = {
	.mode = TRACE_MODE_CTX_MASK | TRACE_MODE_TINY_MASK,
	.analy_entry = probe_analy_entry,
	.analy_exit = probe_analy_exit,
};

trace_ops_t probe_ops = {
	.trace_attach = probe_trace_attach,
	.trace_load = probe_trace_load,
	.trace_close = probe_trace_close,
	.trace_ready = probe_trace_ready,
	.trace_feat_probe = probe_trace_feat_probe,
	.trace_supported = probe_trace_supported,
	.print_stack = probe_print_stack,
	.prepare_traces = probe_check_monitor,
	.analyzer = &probe_analyzer,
};
