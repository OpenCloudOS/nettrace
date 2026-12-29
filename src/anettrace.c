// SPDX-License-Identifier: MulanPSL-2.0

#include <errno.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdarg.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <bpf/libbpf.h>

#include <arg_parse.h>

#include "anettrace.h"
#include "trace.h"
#include "traffic.h"
#include "perfetto_export.h"
#include "trace_capture.h"
#include "tcpdump.h"

arg_config_t config = {
	.name = "anettrace",
	.summary = "a tool to trace skb in kernel and diagnose network problem",
	.desc = "Perfetto network trace modes:\n"
		"  Tags (--trace-tags): minimal TCP/UDP(DNS) app entry/exit, TX driver handoff\n"
		"    (dev_hard_start_xmit) and RX arrival/app-copy; no arrows or extra tracks.\n"
		"  Compact (default): app calls, TX/RX boundaries, TCP state bars, drops/retrans.\n"
		"  Detailed (--trace-detail): full registered network stack probes incl. ICMP.\n"
		"    Explicit --trace (JSONL only), --trace-exclude and --connect-diagnostics\n"
		"    still constrain probe selection; this is not a full kernel call tree.\n"
		"  --force works with any network mode; supplied filters stay active.\n"
		"  --socket-overview enables per-socket TX/RX mirror tracks (off by default).\n"
		"  --trace-profile selects system data sources: oplus (default), ui, sched, or full.\n"
		"\nExamples (network capture requires root; replace UID with the app UID):\n"
		"  anettrace --capture-trace --uid 10187 --duration 10 --output compact.pftrace\n"
		"  anettrace --capture-trace --uid 10187 --trace-detail --duration 10 --output detailed.pftrace\n"
		"  For unfiltered capture, replace --uid 10187 with --force in either command.\n"
		"\nCopyright (C) ron\nAuthor: ron\n"
		"GitHub: https://github.com/ron159/Anettrace",
};

static int print_all_levels(enum libbpf_print_level level, const char *format,
			    va_list args)
{
	(void)level;
	return vfprintf(stdout, format, args);
}

static void do_parse_args(int argc, char *argv[])
{
	bool show_log = false, debug = false, version = false;
	bool libbpf_debug = false;
	bool timestamp = false, date = false;
	bool pid_set = false, tid_set = false;
	bool perf_buffer_pages_set = false;
	bool capture_queue_set = false;
	trace_args_t *trace_args = &trace_ctx.args;
	bpf_args_t *bpf_args = &trace_ctx.bpf_args;
	pkt_args_t *pkt_args = &bpf_args->pkt;
	u8 addr_buf[16], saddr_buf[16], daddr_buf[16];
	u16 addr_pf = 0, saddr_pf = 0, daddr_pf = 0;
	int proto_l = 0;
	u16 proto;

	option_item_t opts[] = {
		{
			.type = OPTION_GROUP,
			.desc = "Packet and owner filters",
		},
		{
			.lname = "saddr",
			.sname = 's',
			.dest = saddr_buf,
			.type = OPTION_IPV4ORIPV6,
			.set = &saddr_pf,
			.desc = "filter source ip/ipv6 address",
		},
		{
			.lname = "daddr",
			.sname = 'd',
			.dest = daddr_buf,
			.type = OPTION_IPV4ORIPV6,
			.set = &daddr_pf,
			.desc = "filter dest ip/ipv6 address",
		},
		{
			.lname = "addr",
			.dest = addr_buf,
			.type = OPTION_IPV4ORIPV6,
			.set = &addr_pf,
			.desc = "filter source or dest ip/ipv6 address",
		},
		{
			.lname = "sport",
			.sname = 'S',
			.dest = &pkt_args->sport,
			.type = OPTION_U16BE,
			.desc = "filter source TCP/UDP port",
		},
		{
			.lname = "dport",
			.sname = 'D',
			.dest = &pkt_args->dport,
			.type = OPTION_U16BE,
			.desc = "filter dest TCP/UDP port",
		},
		{
			.lname = "port",
			.sname = 'P',
			.dest = &pkt_args->port,
			.type = OPTION_U16BE,
			.desc = "filter source or dest TCP/UDP port",
		},
		{
			.lname = "proto",
			.sname = 'p',
			.dest = &proto,
			.type = OPTION_PROTO,
			.set = &proto_l,
			.desc = "filter L3/L4 protocol, such as 'tcp', 'arp'",
		},
		{
			.lname = "netns",
			.dest = &bpf_args->netns,
			.type = OPTION_U32,
			.desc = "filter by net namespace inode",
		},
		{
			.lname = "netns-current",
			.dest = &trace_args->netns_current,
			.type = OPTION_BOOL,
			.desc = "filter by current net namespace",
		},
		{
			.lname = "pid", .type = OPTION_U32,
			.dest = &bpf_args->pid,
			.set = &pid_set,
			.desc = "filter by current thread id (legacy --pid semantics)",
		},
		{
			.lname = "tid", .type = OPTION_U32,
			.dest = &bpf_args->pid,
			.set = &tid_set,
			.desc = "filter by thread id (same as legacy --pid; not a process id)",
		},
		{
			.lname = "uid", .type = OPTION_U32,
			.dest = &bpf_args->uid,
			.set = &bpf_args->uid_enabled,
			.desc = "filter by current user id(uid), including uid 0",
		},
		{
			.lname = "min-latency", .dest = &trace_args->min_latency,
			.type = OPTION_U32,
			.desc = "filter by the minimal time to live of the skb in us",
		},
		{
			.lname = "pkt-len", .dest = &trace_args->pkt_len,
			.type = OPTION_STRING,
			.desc = "filter by the IP packet length (include header) in byte",
		},
		{
			.lname = "tcp-flags", .dest = &trace_args->tcp_flags,
			.type = OPTION_STRING,
			.desc = "filter by TCP flags, such as: SAPR",
		},
		{
			.type = OPTION_GROUP,
			.desc = "Analysis modes",
		},
		{
			.lname = "traffic", .dest = &trace_args->traffic,
			.type = OPTION_BOOL,
			.desc = "show per-thread TCP/UDP bytes in the legacy scrolling table",
		},
		{
			.lname = "traffic-ui", .dest = &trace_args->traffic_ui,
			.type = OPTION_BOOL,
			.desc = "interactive TCP/UDP rates, totals and history (implies --traffic; p/f/h/j/k/q)",
		},
		{
			.lname = "interval", .dest = &trace_args->traffic_interval,
			.type = OPTION_U32,
			.desc = "traffic refresh interval in seconds (default 1)",
		},
		{
			.lname = "basic", .dest = &trace_args->basic,
			.type = OPTION_BOOL,
			.desc = "use 'basic' trace mode, don't trace skb's life",
		},
		{
			.lname = "diag", .dest = &trace_args->intel,
			.type = OPTION_BOOL,
			.desc = "enable 'diagnose' mode",
		},
		{
			.lname = "diag-quiet", .dest = &trace_args->intel_quiet,
			.type = OPTION_BOOL,
			.desc = "only print abnormal packet",
		},
		{
			.lname = "diag-keep", .dest = &trace_args->intel_keep,
			.type = OPTION_BOOL,
			.desc = "don't quit when abnormal packet found",
		},
		{
			.lname = "drop", .dest = &trace_args->drop,
			.type = OPTION_BOOL,
			.desc = "skb drop monitor mode, for replace of 'droptrace'",
		},
#ifdef __F_STACK_TRACE
		{
			.lname = "drop-stack", .dest = &trace_args->drop_stack,
			.type = OPTION_BOOL,
			.desc = "print the kernel function call stack of kfree_skb",
		},
#endif
		{
			.lname = "sock", .dest = &trace_args->sock,
			.type = OPTION_BOOL,
			.desc = "enable 'sock' mode",
		},
		{
			.lname = "monitor", .dest = &trace_args->monitor,
			.type = OPTION_BOOL,
			.desc = "enable 'monitor' mode",
		},
		{
			.lname = "rtt", .dest = &trace_args->rtt,
			.type = OPTION_BOOL,
			.desc = "enable 'rtt' in statistics mode",
		},
		{
			.lname = "rtt-detail", .dest = &trace_args->rtt_detail,
			.type = OPTION_BOOL,
			.desc = "enable 'rtt' in detail mode",
		},
		{
			.lname = "filter-srtt", .dest = &bpf_args->first_rtt,
			.type = OPTION_U32,
			.desc = "filter by the minial first-acked rtt in ms",
		},
		{
			.lname = "filter-minrtt", .dest = &bpf_args->last_rtt,
			.type = OPTION_U32,
			.desc = "filter by the minial last-acked rtt in ms",
		},
		{
			.lname = "latency-show", .dest = &trace_args->latency_show,
			.type = OPTION_BOOL,
			.desc = "show latency between kernel functions",
		},
		{
			.lname = "latency-free", .dest = &bpf_args->latency_free,
			.type = OPTION_BOOL,
			.desc = "account the latency of skb free",
		},
		{
			.lname = "latency", .dest = &trace_args->latency,
			.type = OPTION_BOOL,
			.desc = "enable 'latency' mode",
		},
		{
			.lname = "latency-summary", .dest = &bpf_args->latency_summary,
			.type = OPTION_BOOL,
			.desc = "show latency by statistics",
		},
		{
			.type = OPTION_GROUP,
			.desc = "Trace capture and export",
		},
		{
			.lname = "trace", .sname = 't',
			.dest = &trace_args->traces,
			.desc = "select traces/groups ('?' lists, 'all' selects registered probes);\n"
				"                     incompatible with --capture-trace; availability/exclusions apply",
		},
		{
			.lname = "perfetto-events", .dest = &trace_args->perfetto_events,
			.type = OPTION_STRING,
			.desc = "write socket and packet timeline metadata as JSONL for Perfetto",
		},
		{
			.lname = "capture-trace", .dest = &trace_args->capture_trace,
			.type = OPTION_BOOL,
			.desc = "capture system plus Anettrace events without terminal trace output",
		},
		{
			.lname = "tcpdump", .dest = &trace_args->tcpdump,
			.type = OPTION_BOOL,
			.desc = "with --capture-trace: tcpdump -i any to a sibling .pcapng;\n"
				"                     full packets across all UIDs, filters only limit thread annotations",
		},
		{
			.lname = "system-trace-only", .dest = &trace_args->system_trace_only,
			.type = OPTION_BOOL,
			.desc = "with --capture-trace: only system Perfetto; no BPF or root requirement",
		},
		{
			.lname = "ring-buffer", .dest = &trace_args->ring_buffer,
			.type = OPTION_BOOL,
			.desc = "run until interrupted and save the trailing --duration window",
		},
		{
			.lname = "trace-tags", .dest = &trace_args->trace_tags,
			.type = OPTION_BOOL,
			.desc = "minimal network tags; keep packet details and socket creation, hide arrows;\n"
				"                     requires --capture-trace or --perfetto-events",
		},
		{
			.lname = "trace-detail", .dest = &trace_args->trace_detail,
			.type = OPTION_BOOL,
			.desc = "show detailed network stages (default: compact key events);\n"
				"                     requires --capture-trace or --perfetto-events",
		},
		{
			.lname = "socket-overview", .dest = &trace_args->socket_overview,
			.type = OPTION_BOOL,
			.desc = "emit per-socket TX/RX mirror tracks (off by default);\n"
				"                     requires --capture-trace or --perfetto-events",
		},
		{
			.lname = "connect-diagnostics",
			.dest = &trace_args->connect_diagnostics,
			.type = OPTION_BOOL,
			.desc = "collect bounded TCP connect diagnostic evidence",
		},
		{
			.lname = "wakeup-chain", .dest = &bpf_args->wakeup_chain,
			.type = OPTION_BOOL,
			.desc = "record observed wake-to-run context for network calls;\n"
				"                     requires Perfetto output and sched tracepoints",
		},
		{
			.lname = "rx-context", .dest = &bpf_args->rx_context,
			.type = OPTION_BOOL,
			.desc = "retain early RX events pending same-skb socket evidence;\n"
				"                     requires Perfetto output and --uid without --tid/--pid",
		},
		{
			.lname = "trace-profile", .dest = &trace_args->trace_profile,
			.type = OPTION_STRING,
			.desc = "system data sources: oplus (default), ui, sched, or full;\n"
				"                     independent of network --trace-detail",
		},
		{
			.lname = "perfetto-config",
			.dest = &trace_args->perfetto_config,
			.type = OPTION_STRING,
			.desc = "custom Perfetto text config; top-level "
				"duration_ms is ignored",
		},
		{
			.lname = "duration", .dest = &trace_args->duration,
			.type = OPTION_U32,
			.desc = "capture duration, or ring-buffer retention window, in seconds",
		},
		{
			.lname = "perf-buffer-pages", .dest = &trace_args->perf_buffer_pages,
			.type = OPTION_U32,
			.set = &perf_buffer_pages_set,
			.desc = "BPF perf pages per CPU: power of two, 64..16384;\n"
				"                     default 16 MiB/CPU for Perfetto, 1024 pages for terminal",
		},
		{
			.lname = "capture-queue-mib", .dest = &trace_args->capture_queue_mib,
			.type = OPTION_U32,
			.set = &capture_queue_set,
			.desc = "raw event export queue in MiB: 1..512; requires --capture-trace;\n"
				"                     default 32, or 256 for unfiltered --force --trace-detail",
		},
		{
			.lname = "output", .dest = &trace_args->output,
			.type = OPTION_STRING,
			.desc = "output .pftrace file or existing output directory",
		},
		{
			.type = OPTION_GROUP,
			.desc = "Event display",
		},
		{
			.lname = "date", .dest = &date,
			.type = OPTION_BOOL,
			.desc = "print local date and time",
		},
		{
			.lname = "timestamp", .dest = &timestamp,
			.type = OPTION_BOOL,
			.desc = "print the raw monotonic timestamp",
		},
		{
			.lname = "id", .dest = &trace_args->show_id,
			.type = OPTION_BOOL,
			.desc = "show IPv4 id in hexadecimal",
		},
		{
			.lname = "mark", .dest = &trace_args->show_mark,
			.type = OPTION_BOOL,
			.desc = "show skb mark in hexadecimal",
		},
		{
			.lname = "count", .sname = 'c', .dest = &trace_args->count,
			.type = OPTION_U32,
			.desc = "exit after count packets, or count reports in traffic mode",
		},
		{
			.lname = "hooks", .dest = &bpf_args->hooks,
			.type = OPTION_BOOL,
			.desc = "print netfilter hooks if dropping by netfilter",
		},
		{
			.lname = "tiny-show", .dest = &bpf_args->tiny_output,
			.type = OPTION_BOOL,
			.desc = "set this option to show less infomation",
		},
		{
			.type = OPTION_GROUP,
			.desc = "Advanced trace controls",
		},
		{
			.lname = "force", .dest = &trace_args->force,
			.type = OPTION_BOOL,
			.desc = "allow unfiltered or broad UID 0 capture;\n"
				"                     keeps supplied filters and compact/detailed mode unchanged",
		},
		{
			.lname = "ret", .dest = &trace_args->ret,
			.type = OPTION_BOOL,
			.desc = "show function return value",
		},
		{
			.lname = "detail", .dest = &bpf_args->detail,
			.type = OPTION_BOOL,
			.desc = "include packet fields (PID, interface, etc.);\n"
				"                     does not select detailed network stages (use --trace-detail)",
		},
		{
			.lname = "trace-stack", .dest = &trace_args->traces_stack,
			.type = OPTION_STRING,
			.desc = "print kernel call stacks at selected traces/groups",
		},
		{
			.lname = "trace-matcher", .dest = &trace_args->trace_matcher,
			.type = OPTION_STRING,
			.desc = "traces that can match packet(default all)",
		},
		{
			.lname = "trace-exclude", .dest = &trace_args->trace_exclude,
			.type = OPTION_STRING,
			.desc = "traces that should be disabled",
		},
		{
			.lname = "trace-noclone", .dest = &trace_args->traces_noclone,
			.type = OPTION_BOOL,
			.desc = "don't trace skb clone",
		},
		{
			.lname = "trace-free", .dest = &trace_args->trace_free,
			.type = OPTION_STRING,
			.desc = "custom the free functions",
		},
		{
			.lname = "func-stats", .dest = &bpf_args->func_stats,
			.type = OPTION_BOOL,
			.desc = "only do the statistics for function call",
		},
		{
			.lname = "rate-limit", .dest = &bpf_args->rate_limit,
			.type = OPTION_U32,
			.desc = "limit the output to N/s, not valid in diag/default mode",
		},
		{
			.lname = "btf-path", .dest = &trace_args->btf_path,
			.type = OPTION_STRING,
			.desc = "custom the path of BTF info of vmlinux",
		},
		{
			.type = OPTION_GROUP,
			.desc = "Diagnostics and general",
		},
		{
			.sname = 'v', .dest = &show_log,
			.type = OPTION_BOOL,
			.desc = "show log information",
		},
		{
			.lname = "debug", .dest = &debug,
			.type = OPTION_BOOL,
			.desc = "show debug information",
		},
		{
			.lname = "verifier-stats", .dest = &trace_args->verifier_stats,
			.type = OPTION_BOOL,
			.desc = "report per-program verifier statistics for packet tracing",
		},
		{
			.lname = "libbpf-debug", .dest = &libbpf_debug,
			.type = OPTION_BOOL,
			.desc = "show libbpf debug information",
		},
		{
			.lname = "bpf-debug", .dest = &libbpf_debug,
			.type = OPTION_BOOL,
			.desc = "compatibility alias for --libbpf-debug",
		},
#ifdef BPF_DEBUG
		{
			.lname = "bpf-program-debug", .dest = &bpf_args->pkt.bpf_debug,
			.type = OPTION_BOOL,
			.desc = "show in-kernel BPF debug information",
		},
#endif
		{
			.lname = "help",
			.sname = 'h',
			.type = OPTION_HELP,
			.desc = "show help information",
		},
		{
			.lname = "version", .dest = &version,
			.sname = 'V',
			.type = OPTION_BOOL,
			.desc = "show anettrace version",
		},
	};

	if (parse_args(argc, argv, &config, opts, ARRAY_SIZE(opts)))
		goto err;
	if (pid_set && tid_set) {
		pr_err("--pid and --tid are aliases; specify only one\n");
		goto err;
	}
	if (date && timestamp) {
		pr_err("--date and --timestamp cannot be used together\n");
		goto err;
	}

	if (show_log)
		set_log_level(1);

	if (!debug && !libbpf_debug)
		libbpf_set_print(NULL);
	if (libbpf_debug)
		libbpf_set_print(print_all_levels);
	if (debug)
		set_log_level(2);

	if (version) {
		pr_version();
		exit(0);
	}
	if (trace_args->system_trace_only) {
		const char *allowed[] = {
			"capture-trace", "system-trace-only", "ring-buffer",
			"trace-profile", "perfetto-config", "duration", "output",
			"debug", "help", "version", "date", "timestamp",
		};
		size_t i, j;

		if (!trace_args->capture_trace) {
			pr_err("--system-trace-only requires --capture-trace\n");
			goto err;
		}
		for (i = 0; i < ARRAY_SIZE(opts); i++) {
			if (!opts[i].__is_set)
				continue;
			for (j = 0; j < ARRAY_SIZE(allowed); j++)
				if (opts[i].lname && !strcmp(opts[i].lname, allowed[j]))
					break;
			if (j == ARRAY_SIZE(allowed)) {
				pr_err("--system-trace-only cannot be combined with --%s\n",
				       opts[i].lname);
				goto err;
			}
		}
	}
	if (trace_args->traffic_ui)
		trace_args->traffic = true;
	if (trace_args->verifier_stats && trace_args->traffic && !trace_args->capture_trace) {
		pr_err("--traffic requires --capture-trace to report --verifier-stats\n");
		goto err;
	}
	if (capture_queue_set &&
	    (!trace_args->capture_trace || !trace_args->capture_queue_mib ||
	     trace_args->capture_queue_mib > 512)) {
		pr_err("--capture-queue-mib requires --capture-trace and a value from 1 to 512\n");
		goto err;
	}
	if (perf_buffer_pages_set &&
	    (trace_args->perf_buffer_pages < 64 ||
	     trace_args->perf_buffer_pages > 16384 ||
	     (trace_args->perf_buffer_pages & (trace_args->perf_buffer_pages - 1)))) {
		pr_err("--perf-buffer-pages must be a power of two from 64 to 16384\n");
		goto err;
	}
	if (trace_args->traffic && trace_args->perfetto_events) {
		pr_err("--traffic cannot be combined with --perfetto-events\n");
		goto err;
	}
	if (trace_args->tcpdump && !trace_args->capture_trace) {
		pr_err("--tcpdump requires --capture-trace\n");
		goto err;
	}
	if (trace_args->capture_trace && trace_args->perfetto_events) {
		pr_err("--capture-trace and --perfetto-events are separate output modes\n");
		goto err;
	}
	if (trace_args->capture_trace && trace_args->traces) {
		pr_err("--capture-trace and --trace are standalone; run them separately\n");
		goto err;
	}
	if (trace_args->output && !trace_args->capture_trace) {
		pr_err("--output requires --capture-trace\n");
		goto err;
	}
	if (trace_args->ring_buffer && !trace_args->capture_trace) {
		pr_err("--ring-buffer requires --capture-trace\n");
		goto err;
	}
	if (trace_args->duration && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--duration requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (trace_args->trace_profile && !trace_args->capture_trace) {
		pr_err("--trace-profile requires --capture-trace\n");
		goto err;
	}
	if (trace_args->perfetto_config && !trace_args->capture_trace) {
		pr_err("--perfetto-config requires --capture-trace\n");
		goto err;
	}
	if (trace_args->perfetto_config && trace_args->trace_profile) {
		pr_err("--perfetto-config and --trace-profile are mutually exclusive\n");
		goto err;
	}
	if (trace_args->perfetto_config &&
	    access(trace_args->perfetto_config, R_OK)) {
		pr_err("cannot read Perfetto config %s: %s\n",
		       trace_args->perfetto_config, strerror(errno));
		goto err;
	}
	if (trace_args->trace_tags && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--trace-tags requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (trace_args->trace_tags &&
	    (trace_args->trace_detail || trace_args->connect_diagnostics)) {
		pr_err("--trace-tags cannot be combined with --trace-detail or --connect-diagnostics\n");
		goto err;
	}
	if (trace_args->trace_detail && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--trace-detail requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (trace_args->connect_diagnostics && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--connect-diagnostics requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (bpf_args->wakeup_chain && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--wakeup-chain requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (bpf_args->rx_context && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--rx-context requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (bpf_args->rx_context && (!bpf_args->uid_enabled || pid_set || tid_set)) {
		pr_err("--rx-context requires --uid without --tid/--pid\n");
		goto err;
	}
	if (trace_args->socket_overview && !trace_args->capture_trace &&
	    !trace_args->perfetto_events) {
		pr_err("--socket-overview requires --capture-trace or --perfetto-events\n");
		goto err;
	}
	if (trace_args->trace_tags && trace_args->socket_overview) {
		pr_err("--trace-tags cannot be combined with --socket-overview\n");
		goto err;
	}
	if (trace_args->capture_trace && trace_args->trace_profile &&
	    strcmp(trace_args->trace_profile, "oplus") &&
	    strcmp(trace_args->trace_profile, "ui") &&
	    strcmp(trace_args->trace_profile, "full") &&
	    strcmp(trace_args->trace_profile, "sched")) {
		pr_err("--trace-profile must be oplus, ui, sched, or full\n");
		goto err;
	}
	if (trace_args->capture_trace && !trace_args->duration)
		trace_args->duration = 10;
	if (trace_args->capture_trace && !trace_args->trace_profile &&
	    !trace_args->perfetto_config)
		trace_args->trace_profile = "oplus";
	if (trace_args->connect_diagnostics) {
		bpf_args->connect_diagnostics = true;
		bpf_args->connect_syscall_nr = SYS_connect;
		bpf_args->getsockopt_syscall_nr = SYS_getsockopt;
	}
	memset(bpf_args->network_syscall_nr, 0xff, sizeof(bpf_args->network_syscall_nr));
	memset(bpf_args->compat_network_syscall_nr, 0xff,
	       sizeof(bpf_args->compat_network_syscall_nr));
#ifdef SYS_sendto
	bpf_args->network_syscall_nr[NETWORK_SYS_SENDTO] = SYS_sendto;
#endif
#ifdef SYS_recvfrom
	bpf_args->network_syscall_nr[NETWORK_SYS_RECVFROM] = SYS_recvfrom;
#endif
#ifdef SYS_sendmsg
	bpf_args->network_syscall_nr[NETWORK_SYS_SENDMSG] = SYS_sendmsg;
#endif
#ifdef SYS_recvmsg
	bpf_args->network_syscall_nr[NETWORK_SYS_RECVMSG] = SYS_recvmsg;
#endif
#ifdef SYS_sendmmsg
	bpf_args->network_syscall_nr[NETWORK_SYS_SENDMMSG] = SYS_sendmmsg;
#endif
#ifdef SYS_recvmmsg
	bpf_args->network_syscall_nr[NETWORK_SYS_RECVMMSG] = SYS_recvmmsg;
#endif
#ifdef SYS_read
	bpf_args->network_syscall_nr[NETWORK_SYS_READ] = SYS_read;
#endif
#ifdef SYS_write
	bpf_args->network_syscall_nr[NETWORK_SYS_WRITE] = SYS_write;
#endif
#ifdef SYS_readv
	bpf_args->network_syscall_nr[NETWORK_SYS_READV] = SYS_readv;
#endif
#ifdef SYS_writev
	bpf_args->network_syscall_nr[NETWORK_SYS_WRITEV] = SYS_writev;
#endif
#ifdef SYS_send
	bpf_args->network_syscall_nr[NETWORK_SYS_SEND] = SYS_send;
#endif
#ifdef SYS_recv
	bpf_args->network_syscall_nr[NETWORK_SYS_RECV] = SYS_recv;
#endif
	/* Linux arch/arm64/include/asm/unistd32.h and x86 syscall_32.tbl. */
#if defined(__aarch64__)
	const u32 compat_calls[NETWORK_SYS_COUNT] = {
		290, 292, 296, 297, 374, 365, 3, 4, 145, 146, 289, 291
	};
#elif defined(__x86_64__)
	const u32 compat_calls[NETWORK_SYS_COUNT] = {
		369, 371, 370, 372, 345, 337, 3, 4, 145, 146, ~0U, ~0U
	};
#endif
#if defined(__aarch64__) || defined(__x86_64__)
	memcpy(bpf_args->compat_network_syscall_nr, compat_calls, sizeof(compat_calls));
#endif

/* convert the args to the eBPF pkt_arg struct */
#define FILL_ADDR_PROTO(name, subfix, args, pf) if (name##_pf == pf) {	\
	memcpy(&(args)->name##subfix, name##_buf,			\
	       sizeof((args)->name##subfix));				\
	if ((args)->l3_proto && (args)->l3_proto != pf) { 		\
		pr_err("ip" #subfix " protocol is excepted!\n");	\
		goto err;						\
	}								\
	(args)->l3_proto = pf;						\
}
#define FILL_ADDR(name, args)						\
	FILL_ADDR_PROTO(name, _v6, args, ETH_P_IPV6)			\
	FILL_ADDR_PROTO(name, , args, ETH_P_IP)

	switch (proto_l) {
	case 3:
		pkt_args->l3_proto = proto;
		break;
	case 4:
		pkt_args->l4_proto = proto;
		break;
	default:
		break;
	}

	/* set L3 protocol if addr is offered */
	FILL_ADDR(saddr, pkt_args)
	FILL_ADDR(daddr, pkt_args)
	FILL_ADDR(addr, pkt_args)

	pkt_args->saddr_v6_enable = !!saddr_pf;
	pkt_args->daddr_v6_enable = !!daddr_pf;
	pkt_args->addr_v6_enable = !!addr_pf;

	if (date)
		trace_args->time_mode = TIME_MODE_DATE;
	else if (timestamp)
		trace_args->time_mode = TIME_MODE_MONOTONIC;
	else
		trace_args->time_mode = TIME_MODE_LOCAL;

	if (bpf_args->detail) {
		trace_args->show_id = true;
		trace_args->show_mark = true;
	}

	return;
err:
	exit(-EINVAL);
}

static volatile sig_atomic_t system_capture_stop;

static void request_exit(int code)
{
	(void)code;
	trace_ctx.stop = true;
	system_capture_stop = 1;
}

static void finish_trace(void)
{
	static bool is_exited = false;
	bpf_args_t *bpf_args;
	u64 event_count;

	if (is_exited)
		return;

	is_exited = true;
	bpf_args = get_bpf_args();
	event_count = bpf_args->event_count;

	pr_info("end trace...\n");
	pr_debug("begin destory BPF skel...\n");
	trace_ctx.ops->trace_close();
	pr_debug("BPF skel is destroied\n");
	trace_ctx.stop = true;
	perfetto_export_close(event_count);

	pr_info("total event: %llu, %d context skipped\n",
		event_count, ctx_count);
}

static int prepare_network_capture(void)
{
	if (trace_ctx.stop)
		return -EINTR;
	if (trace_bpf_load_and_attach()) {
		pr_err("failed to load bpf\n");
		return -1;
	}
	return trace_ctx.stop ? -EINTR : 0;
}

int main(int argc, char *argv[])
{
	int tcpdump_err = 0;
	int poll_err;
	bool traffic_started = false;

	output_time_init();
	init_trace_group();
	do_parse_args(argc, argv);
	/* Startup may wait for Perfetto's data-source acknowledgement. Handle
	 * cancellation before starting that child so the abort path reaps it. */
	signal(SIGTERM, request_exit);
	signal(SIGINT, request_exit);
	if (trace_ctx.args.system_trace_only) {
		if (trace_capture_start(trace_ctx.args.output,
					trace_ctx.args.duration,
					trace_ctx.args.trace_profile,
					trace_ctx.args.perfetto_config,
					trace_ctx.args.ring_buffer, NULL,
					&system_capture_stop))
			return -1;
		return trace_capture_wait_system(&system_capture_stop) ? -1 : 0;
	}
	if (trace_ctx.args.traffic && !trace_ctx.args.capture_trace)
		return traffic_run(&trace_ctx.args, &trace_ctx.bpf_args);

	if (trace_prepare())
		goto err;
	if (perfetto_export_open(trace_ctx.args.perfetto_events))
		goto err;

	if (trace_ctx.args.capture_trace) {
		if (trace_capture_start(trace_ctx.args.output,
					trace_ctx.args.duration,
					trace_ctx.args.trace_profile,
					trace_ctx.args.perfetto_config,
					trace_ctx.args.ring_buffer, prepare_network_capture,
					&system_capture_stop))
			goto err;
		if (trace_ctx.args.tcpdump) {
			tcpdump_err = tcpdump_start(trace_capture_output_path(),
				trace_ctx.args.ring_buffer ? trace_ctx.args.duration : 0);
			if (tcpdump_err) {
				pr_err("failed to start tcpdump -i any: %s\n", strerror(-tcpdump_err));
				goto err;
			}
		}
		if ((trace_ctx.args.ring_buffer ?
		     perfetto_export_native_open_ring(
			     trace_capture_network_path(),
			     trace_ctx.args.duration) :
			     perfetto_export_native_open(trace_capture_network_path())))
			goto err;
	} else if (prepare_network_capture()) {
		goto err;
	}
	if (trace_ctx.args.traffic) {
		if (traffic_start(&trace_ctx.args, &trace_ctx.bpf_args))
			goto err;
		traffic_started = true;
	}
	if (trace_ctx.stop)
		goto err;
	poll_err = trace_poll();
	if (traffic_started) {
		traffic_stop(true);
		traffic_started = false;
	}
	if (trace_ctx.args.capture_trace)
		trace_capture_stop();
	finish_trace();
	if (poll_err) {
		pr_err("trace polling failed: %s\n", strerror(-poll_err));
		tcpdump_finish(false);
		trace_capture_abort();
		return -1;
	}
	if (perfetto_export_failed()) {
		pr_err("failed to write Anettrace Perfetto events\n");
		tcpdump_finish(false);
		trace_capture_abort();
		return -1;
	}
	if (trace_ctx.args.capture_trace) {
		int capture_err = trace_capture_finish();

		/* A system-trace failure must not discard complete packet data. */
		tcpdump_err = tcpdump_finish(true);
		if (tcpdump_err || capture_err)
			return -1;
	}
	/* Finish draining and preserve the output and its loss counts, but
	 * never signal a complete capture when the collector reported loss. */
	if (perfetto_export_lost_events())
		return -1;
	return 0;
err:
	trace_cancel_async_symbols();
	if (traffic_started)
		traffic_stop(false);
	perfetto_export_close(0);
	tcpdump_finish(false);
	if (tcpdump_err)
		trace_capture_cancel_startup();
	else
		trace_capture_abort();
	return -1;
}
