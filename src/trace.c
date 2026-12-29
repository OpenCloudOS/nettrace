// SPDX-License-Identifier: MulanPSL-2.0

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <list.h>
#include <errno.h>
#include <time.h>
#include <sys/utsname.h>

#include <parse_sym.h>

#include "trace.h"
#include "analysis.h"
#include "dropreason.h"
#include "rstreason.h"
#include "perfetto_export.h"
#include "traffic.h"
#include "capture_queue.h"
#include "trace_capture.h"
#include "tcpdump.h"

trace_context_t trace_ctx = {
	.mode = TRACE_MODE_TIMELINE,
	.args.traffic_interval = 1,
};

extern trace_ops_t tracing_ops;
extern trace_ops_t probe_ops;
trace_ops_t *trace_ops_all[] = { &tracing_ops, &probe_ops };

static struct timespec startup_start;
static bool startup_wait_sample;
static pthread_mutex_t startup_mark_lock = PTHREAD_MUTEX_INITIALIZER;

void trace_startup_mark(const char *stage)
{
	struct timespec now;
	double elapsed_ms;

	if (log_level < 2 || clock_gettime(CLOCK_MONOTONIC, &now))
		return;
	pthread_mutex_lock(&startup_mark_lock);
	if (!startup_start.tv_sec && !startup_start.tv_nsec)
		startup_start = now;
	elapsed_ms = (now.tv_sec - startup_start.tv_sec) * 1000.0 +
		     (now.tv_nsec - startup_start.tv_nsec) / 1000000.0;
	pr_debug("trace startup: stage=%s elapsed_ms=%.3f\n", stage, elapsed_ms);
	pthread_mutex_unlock(&startup_mark_lock);
}

static bool trace_name_matches(const trace_t *trace, const char *name)
{
	size_t length;

	if (!trace || !name)
		return false;
	length = strlen(name);
	return !strncmp(trace->name, name, length) &&
	       (!trace->name[length] || trace->name[length] == '.');
}

bool trace_event_visible(const trace_t *trace, const event_t *event)
{
	static const char *const compact_events[] = {
		"sk_alloc",
		"inet_sock_set_state",
		"tcp_close",
		"tcp_v4_destroy_sock",
		"udp_destroy_sock",
		"udpv6_destroy_sock",
		"skb_copy_datagram_iter",
		"skb_copy_and_csum_datagram_msg",
		"skb_consume_udp",
		"tcp_v4_rcv",
		"tcp_v6_rcv",
		"sock_def_readable",
		"udp_rcv",
		"udpv6_rcv",
		"connect_sys_enter",
		"connect_sys_exit",
		"inet_stream_connect",
		"connect_tcp_retransmit",
		"tcp_retransmit_skb",
		"tcp_v4_send_reset",
		"tcp_v6_send_reset",
		"tcp_send_active_reset",
		"tcp_ack_update_rtt",
		"kfree_skb",
	};
	static const char *const tag_events[] = {
		"tcp_v4_rcv",
		"tcp_v6_rcv",
		"udp_rcv",
		"udpv6_rcv",
		"skb_copy_datagram_iter",
		"skb_copy_and_csum_datagram_msg",
		"skb_consume_udp",
	};
	bool icmp_allowed = !trace_ctx.bpf_args.perfetto_skip_icmp;
	bool tx_proto_ok;
	size_t i;

	if (!trace || !event || !trace_ctx.bpf_args.perfetto ||
	    trace_ctx.args.trace_detail)
		return true;
	tx_proto_ok = event->pkt.proto_l4 == IPPROTO_TCP ||
		      event->pkt.proto_l4 == IPPROTO_UDP ||
		      (icmp_allowed &&
		       (event->pkt.proto_l4 == IPPROTO_ICMP ||
			event->pkt.proto_l4 == IPPROTO_ICMPV6));
	if (trace_name_matches(trace, "dev_hard_start_xmit"))
		return tx_proto_ok;
	if (icmp_allowed &&
	    (trace_name_matches(trace, "icmp_rcv") ||
	     trace_name_matches(trace, "icmpv6_rcv")))
		return true;
	if (trace_ctx.args.trace_tags) {
		for (i = 0; i < sizeof(tag_events) / sizeof(tag_events[0]); i++)
			if (trace_name_matches(trace, tag_events[i]))
				return true;
		return false;
	}
	if (trace_name_matches(trace, "__tcp_transmit_skb"))
		return trace_ctx.args.connect_diagnostics;
	for (i = 0; i < sizeof(compact_events) / sizeof(compact_events[0]); i++)
		if (trace_name_matches(trace, compact_events[i]))
			return true;
	return false;
}

const char *trace_event_name(const trace_t *trace, const event_t *event)
{
	const packet_t *packet;
	bool tx_out, tx;

	if (!trace)
		return "unknown";
	if (!trace_ctx.bpf_args.perfetto || trace_ctx.args.trace_detail)
		return trace->name;
	if (trace_name_matches(trace, "sk_alloc"))
		return "socket create";
	if (trace_name_matches(trace, "inet_sock_set_state"))
		return "TCP state change";
	if (trace_name_matches(trace, "udp_destroy_sock") ||
	    trace_name_matches(trace, "udpv6_destroy_sock"))
		return "UDP socket destroy";
	if (trace_name_matches(trace, "skb_copy_datagram_iter") ||
	    trace_name_matches(trace, "skb_copy_and_csum_datagram_msg") ||
	    trace_name_matches(trace, "skb_consume_udp"))
		return "APP-RX";
	if (trace_name_matches(trace, "tcp_close"))
		return "TCP socket close";
	if (trace_name_matches(trace, "tcp_sendmsg"))
		return "TCP write";
	if (trace_name_matches(trace, "tcp_recvmsg"))
		return "TCP read";
	if (trace_name_matches(trace, "tcp_queue_rcv"))
		return "TCP receive queue attempt";
	if (trace_name_matches(trace, "tcp_data_queue_ofo"))
		return "TCP out-of-order queue attempt";
	if (trace_name_matches(trace, "udp_queue_rcv_skb") ||
	    trace_name_matches(trace, "udpv6_queue_rcv_skb") ||
	    trace_name_matches(trace, "__udp_queue_rcv_skb") ||
	    trace_name_matches(trace, "__udp_enqueue_schedule_skb"))
		return "UDP receive queue attempt";
	if (trace_name_matches(trace, "udp_sendmsg") ||
	    trace_name_matches(trace, "udpv6_sendmsg"))
		return event && (ntohs(event->ske.l4.min.sport) == 53 ||
			 ntohs(event->ske.l4.min.dport) == 53) ?
		       "DNS write" : "UDP write";
	if (trace_name_matches(trace, "udp_recvmsg") ||
	    trace_name_matches(trace, "udpv6_recvmsg"))
		return event && (ntohs(event->ske.l4.min.sport) == 53 ||
			 ntohs(event->ske.l4.min.dport) == 53) ?
		       "DNS read" : "UDP read";
	if (!event)
		return trace->name;

	packet = &event->pkt;
	tx_out = trace_name_matches(trace, "dev_hard_start_xmit") ||
		 trace_name_matches(trace, "ip_output") ||
		 trace_name_matches(trace, "ip6_output");
	if (packet->proto_l4 == IPPROTO_ICMP &&
	    (tx_out || trace_name_matches(trace, "icmp_rcv")))
		return tx_out ? "ICMP TX" : "ICMP RX";
	if (packet->proto_l4 == IPPROTO_ICMPV6 &&
	    (tx_out || trace_name_matches(trace, "icmpv6_rcv")))
		return tx_out ? "ICMPv6 TX" : "ICMPv6 RX";
	tx = trace_name_matches(trace, "__tcp_transmit_skb") ||
	     (tx_out && packet->proto_l4 == IPPROTO_TCP);
	if (tx || trace_name_matches(trace, "tcp_v4_rcv") ||
	    trace_name_matches(trace, "tcp_v6_rcv")) {
		if (packet->l4.tcp.flags & TCP_FLAGS_SYN)
			return packet->l4.tcp.flags & TCP_FLAGS_ACK ?
			       (tx ? "TX SYN-ACK" : "RX SYN-ACK") :
			       (tx ? "TX SYN" : "RX SYN");
		if (packet->l4.tcp.flags & TCP_FLAGS_RST)
			return tx ? "TX RST" : "RX RST";
		if (packet->l4.tcp.flags & TCP_FLAGS_FIN)
			return tx ? "TX FIN" : "RX FIN";
		return tx ? "TX" : "RX";
	}
	if ((tx_out || trace_name_matches(trace, "udp_rcv") ||
	     trace_name_matches(trace, "udpv6_rcv")) &&
	    packet->proto_l4 == IPPROTO_UDP &&
	    ntohs(packet->l4.min.sport) != 53 &&
	    ntohs(packet->l4.min.dport) != 53)
		return tx_out ? "TX" : "RX";
	if (tx_out)
		return packet->proto_l4 == IPPROTO_UDP &&
		       ntohs(packet->l4.min.dport) == 53 ?
		       "TX query" : "TX resp";
	if (trace_name_matches(trace, "udp_rcv") ||
	    trace_name_matches(trace, "udpv6_rcv"))
		return ntohs(packet->l4.min.sport) == 53 ?
		       "RX resp" : "RX query";
	return trace->name;
}

static bool trace_group_valid(trace_group_t *group)
{
	trace_list_t *trace_list;
	trace_group_t *pos;

	if (!list_empty(&group->traces)) {
		list_for_each_entry(trace_list, &group->traces, list)
			if (!trace_is_invalid(trace_list->trace) ||
			    (trace_list->trace->status & TRACE_SYMBOL_AMBIGUOUS))
				return true;
		return false;
	}

	if (!list_empty(&group->children)) {
		list_for_each_entry(pos, &group->children, list)
			if (trace_group_valid(pos))
				return true;
	}
	return false;
}

static void __print_trace_group(trace_group_t *group, int level)
{
	char prefix[32] = {}, buf[32], *name;
	trace_list_t *trace_list;
	trace_group_t *pos;
	trace_t *trace;
	u32 status;
	int i = 0;

	for (; i< level; i++)
		prefix[i] = '\t';

	if (!trace_group_valid(group))
		return;

	pr_info("%s"PFMT_EMPH"%s"PFMT_END": %s\n", prefix, group->name,
		group->desc);
	if (!list_empty(&group->traces))
		goto print_trace;

	if (list_empty(&group->children))
		return;

	list_for_each_entry(pos, &group->children, list)
		__print_trace_group(pos, level + 1);

	return;
print_trace:
	list_for_each_entry(trace_list, &group->traces, list) {
		trace = trace_list->trace;
		status = trace->status;

		if (status & TRACE_SYMBOL_AMBIGUOUS) {
			pr_info("%s  - %s [unavailable: ambiguous symbol]\n",
				prefix, trace->name);
			continue;
		}

#if 1
		if (trace_is_invalid(trace))
			continue;
#endif

		buf[0] = '\0';
		if (status & TRACE_LOADED)
			sprintf_end(buf, ",%s", PFMT_EMPH_STR("loaded"));
#if 0
		if (trace_is_enable(trace))
			sprintf_end(buf, ",%s", PFMT_EMPH_STR("enabled"));
#endif
		if (status & TRACE_INVALID)
			sprintf_end(buf, ",%s", PFMT_WARN_STR("invalid"));

		if (trace->monitor)
			sprintf_end(buf, ",%s", PFMT_WARN_STR("monitor"));

		/* skip the prefix of __trace_ */
		name = trace->prog + TRACE_PREFIX_LEN - 1;
		if (buf[0]) {
			buf[0] = ' ';
			pr_info("%s  - %s:%s\n",  prefix, name, buf);
		} else {
			pr_info("%s  - %s\n",  prefix, name);
		}
		if (trace->desc && trace->desc[0])
			pr_info("%s    %s\n", prefix, trace->desc);
	}
}

void trace_show(trace_group_t *group)
{
	__print_trace_group(group, 0);
}

static trace_group_t *_search_trace_group(char *name, trace_group_t *group)
{
	trace_group_t *pos, *tmp;

	if (strcmp(group->name, name) == 0)
		return group;

	list_for_each_entry(pos, &group->children, list) {
		tmp = _search_trace_group(name, pos);
		if (tmp)
			return tmp;
	}

	return NULL;
}

trace_group_t *search_trace_group(char *name)
{
	return _search_trace_group(name, &root_group);
}

trace_t *search_trace_enabled(char *name)
{
	trace_t *t;

	trace_for_each(t) {
		if (strcmp(t->name, name) == 0)
			return t;
	}
	return NULL;
}

static int trace_set_target(trace_t *t, int target)
{
	int err = 0;

	switch (target) {
	case 1:
		trace_set_enable(t);
		break;
	case 2:
		err = trace_set_stack(t);
		break;
	case 3:
		trace_set_status(t->index, FUNC_STATUS_MATCHER);
		break;
	case 4:
		trace_set_invalid_reason(t, "exclude");
		break;
	case 5:
		trace_set_status(t->index, FUNC_STATUS_CFREE);
		t->status |= TRACE_CFREE;
		break;
	}

	return err;
}

int trace_enable(char *name, int target)
{
	bool found = false;
	int err = 0;
	trace_t *t;

	trace_for_each(t) {
		if (strcmp(t->name, name))
			continue;

		if (target != 4)
			t->status |= TRACE_EXPLICIT;
		err = trace_set_target(t, target);
		if (err)
			return err;
		found = true;
	}
	if (!found)
		pr_err("trace not found: %s\n", name);
	return !found;
}

static int __trace_group_enable(trace_group_t *group, int target)
{
	trace_group_t *pos;
	trace_list_t *t;
	int err = 0;

	list_for_each_entry(pos, &group->children, list) {
		err = __trace_group_enable(pos, target);
		if (err)
			return err;
	}

	list_for_each_entry(t, &group->traces, list) {
		err = trace_set_target(t->trace, target);
		if (err)
			return err;
	}

	return 0;
}

/* enable all traces in the group of 'name' */
int trace_group_enable(char *name, int target)
{
	trace_group_t *g = search_trace_group(name);

	if (!g)
		return trace_enable(name, target);

	return __trace_group_enable(g, target);
}

bool trace_analyzer_enabled(analyzer_t *analyzer)
{
	trace_t *t;

	trace_for_each(t) {
		if (TRACE_HAS_ANALYZER(t, free) && trace_is_enable(t))
			return true;
	}
	return false;
}

/* enable 'return value trace' for all function traces */
static void trace_all_set_ret()
{
	trace_t *trace;

	trace_for_each(trace)
	if (trace_is_func(trace))
		trace_set_ret(trace);
}

static bool trace_has_pkt_filter()
{
	pkt_args_t *pkt_args = &trace_ctx.bpf_args.pkt;

	return pkt_args->daddr || pkt_args->addr || pkt_args->saddr ||
	       pkt_args->saddr_v6[0] || pkt_args->daddr_v6[0] ||
	       pkt_args->addr_v6[0]|| pkt_args->sport ||
	       pkt_args->dport|| pkt_args->port||
	       pkt_args->l3_proto || pkt_args->l4_proto;
}

/* By default, don't allow to trace 'all' without any filter condition,
 * as it will cause performance problem.
 */
static int trace_check_force()
{
	bpf_args_t *bpf_args = &trace_ctx.bpf_args;
	trace_args_t *args = &trace_ctx.args;

	if (args->drop || args->force || args->monitor || args->show_traces ||
	    args->rtt)
		return 0;

	if (trace_has_pkt_filter() || bpf_args->pid || bpf_args->uid_enabled ||
	    bpf_args->first_rtt ||
	    bpf_args->last_rtt ||
	    (args->traces && strcmp(args->traces, "all") != 0) ||
	    args->count)
		return 0;

	return -1;
}

static int trace_prepare_mode(trace_args_t *args)
{	trace_t *trace;

	switch (trace_ctx.mode) {
	case TRACE_MODE_DIAG:
		trace_all_set_ret();
	case TRACE_MODE_TIMELINE:
		if (!trace_ctx.args.traces_noclone &&
		    !(trace_ctx.bpf_args.perfetto && trace_ctx.args.trace_tags)) {
			/* enable skb clone trace */
			trace_set_ret(&trace_skb_clone);
		}
		break;
	case TRACE_MODE_LATENCY:
		trace_set_invalid_reason(&trace_skb_clone, "latency");
		break;
	case TRACE_MODE_DROP:
		if (!trace_ctx.drop_reason)
			pr_warn("skb drop reason is not support by your kernel"
				", drop reason will not be printed\n");
		if (args->drop_stack) {
			if (trace_set_stack(&trace_kfree_skb))
				goto err;
		}
		trace_set_enable(&trace_kfree_skb);
	case TRACE_MODE_BASIC:
	case TRACE_MODE_SOCK:
		break;
	case TRACE_MODE_MONITOR:
		trace_for_each(trace) {
			if (!trace->monitor) {
				trace_set_invalid_reason(trace, "monitor");
				continue;
			}
			if (!trace_is_func(trace))
				continue;
			switch (trace->monitor) {
			case TRACE_MONITOR_EXIT:
				trace_set_retonly(trace);
				trace_set_ret(trace);
				break;
			default:
				break;
			}
		}
		break;
	case TRACE_MODE_RTT:
		trace_set_enable(&trace_tcp_ack_update_rtt);
		break;
	default:
		pr_err("mode not supported!\n");
		goto err;
	}

	if (!args->ret)
		return 0;

	switch (trace_ctx.mode) {
	case TRACE_MODE_BASIC:
		pr_err("return value trace is only supported on "
		       "default and 'diag' mode\n");
		goto err;
	case TRACE_MODE_TIMELINE:
		trace_all_set_ret();
		break;
	case TRACE_MODE_DIAG:
	default:
		break;
	}
	return 0;

err:
	return -EINVAL;
}

static int trace_parse_traces(char *traces, int target)
{
	char *tmp, *cur;

	if (!traces)
		return 0;

	tmp = calloc(strlen(traces) + 1, 1);
	strcpy(tmp, traces);
	cur = strtok(tmp, ",");
	while (cur) {
		if (trace_group_enable(cur, target)) {
			free(tmp);
			return -EINVAL;
		}
		cur = strtok(NULL, ",");
	}
	free(tmp);

	return 0;
}

static int parse_tcp_flasg(char *flags_str)
{
	u8 flags = 0;

	while (*flags_str != '\0') {
		switch (*flags_str) {
		case 'S':
			flags |= TCP_FLAGS_SYN;
			break;
		case 'A':
			flags |= TCP_FLAGS_ACK;
			break;
		case 'P':
			flags |= TCP_FLAGS_PSH;
			break;
		case 'R':
			flags |= TCP_FLAGS_RST;
			break;
		case 'F':
			flags |= TCP_FLAGS_FIN;
			break;
		default:
			return -EINVAL;
		}
		flags_str++;
	}
	return flags;
}

static void trace_check_sock_skb()
{
	int mode_mask = 1 << trace_ctx.mode;
	bool require_skb, require_sk;
	trace_t *trace;

	if (trace_ctx.bpf_args.perfetto)
		return;

	require_skb = mode_mask & TRACE_MODE_SKB_REQUIRE_MASK;
	require_sk = mode_mask & TRACE_MODE_SOCK_REQUIRE_MASK;

	/* disable traces that don't support sk in SOCK_MODE, and disable
	 * traces that don't support skb in !(SOCK_MODE || MONITOR_MODE).
	 */
	trace_for_each_cond(trace, (require_skb && !trace->skb) ||
				   (require_sk && !trace->sk))
			trace_set_invalid_reason(trace, "sock or sk mode");
}

static void trace_prepare_pesudo(trace_args_t *args, bpf_args_t *bpf_args)
{
	static trace_t *perfetto_rx_traces[] = {
		&trace_napi_gro_receive_entry, &trace___netif_receive_skb_core,
		&trace_dev_gro_receive, &trace_enqueue_to_backlog,
		&trace_netif_receive_generic_xdp, &trace_xdp_do_generic_redirect,
		&trace_ip_rcv, &trace_ip_rcv_core, &trace_ip_rcv_finish,
		&trace_ip_local_deliver, &trace_ip_local_deliver_finish,
		&trace_ipv6_rcv, &trace_ip6_rcv_core, &trace_ip6_rcv_finish,
		&trace_ip6_input, &trace_ip6_input_finish,
		&trace_tcp_v4_rcv, &trace_tcp_v6_rcv,
		&trace_tcp_v4_do_rcv, &trace_tcp_v6_do_rcv,
		&trace_tcp_rcv_established, &trace_tcp_recvmsg,
		&trace_tcp_rcv_state_process, &trace_tcp_queue_rcv,
		&trace_tcp_data_queue_ofo,
		&trace_tcp_filter, &trace_tcp_child_process,
		&trace_udp_rcv, &trace___udp4_lib_rcv, &trace_udpv6_rcv,
		&trace___udp6_lib_rcv, &trace_udp_unicast_rcv_skb,
		&trace_udp6_unicast_rcv_skb, &trace_udp_queue_rcv_skb,
		&trace_udpv6_queue_rcv_skb, &trace___udp_queue_rcv_skb,
		&trace___udp_enqueue_schedule_skb, &trace_udp_recvmsg,
		&trace_udpv6_recvmsg, &trace_skb_consume_udp,
		&trace_skb_copy_datagram_iter, &trace_skb_copy_and_csum_datagram_msg,
		&trace_icmp_rcv, &trace_icmp_echo, &trace_icmp_reply,
		&trace_icmpv6_rcv, &trace_icmpv6_echo_reply, &trace_ping_rcv,
		&trace___ping_queue_rcv_skb, &trace_ping_queue_rcv_skb,
		&trace_ping_lookup,
	};
	static trace_t *perfetto_tx_traces[] = {
		&trace_tcp_sendmsg, &trace_tcp_sendmsg_locked,
		&trace_tcp_skb_entail,
		&trace_skb_entail, &trace___tcp_transmit_skb,
		&trace_udp_sendmsg, &trace_udpv6_sendmsg,
		&trace_udp_send_skb, &trace_udp_v6_send_skb,
		&trace___ip_queue_xmit, &trace___ip_local_out,
		&trace_ip_output, &trace_ip_finish_output,
		&trace_ip_finish_output_gso, &trace_ip_finish_output2,
		&trace_ip6_local_out, &trace_ip6_output,
		&trace_ip6_finish_output, &trace___dev_queue_xmit,
		&trace_ip6_finish_output2, &trace_ip6_send_skb,
		&trace_qdisc_enqueue, &trace_qdisc_dequeue,
		&trace_dev_hard_start_xmit,
	};
	static char perfetto_tags_traces[] =
		"network_sys_enter,network_sys_exit,"
		"sk_alloc,tcp_sendmsg,tcp_recvmsg,udp_sendmsg,udpv6_sendmsg,"
		"udp_recvmsg,udpv6_recvmsg,tcp_close,tcp_v4_destroy_sock,"
		"udp_destroy_sock,udpv6_destroy_sock,"
		"ip_output,ip6_output,dev_hard_start_xmit,"
		"tcp_skb_entail,skb_entail,"
		"tcp_v4_rcv,tcp_v6_rcv,tcp_v4_do_rcv,tcp_v6_do_rcv,"
		"udp_rcv,udpv6_rcv,udp_unicast_rcv_skb,udp6_unicast_rcv_skb,"
		"skb_copy_datagram_iter,skb_copy_and_csum_datagram_msg,"
		"consume_skb,skb_consume_udp";
	static char perfetto_compact_traces[] =
		"network_sys_enter,network_sys_exit,"
		"sk_alloc,inet_sock_set_state,tcp_sendmsg,tcp_recvmsg,tcp_close,tcp_v4_destroy_sock,"
		"udp_destroy_sock,udpv6_destroy_sock,skb_consume_udp,skb_copy_datagram_iter,skb_copy_and_csum_datagram_msg,"
		"consume_skb,kfree_skb,__kfree_skb,kfree_skb_partial,skb_attempt_defer_free,"
		"__tcp_transmit_skb,udp_sendmsg,udpv6_sendmsg,"
		"ip_output,ip6_output,dev_hard_start_xmit,"
		"tcp_v4_rcv,tcp_v6_rcv,udp_rcv,udpv6_rcv,udp_recvmsg,udpv6_recvmsg,"
		"sock_def_readable,tcp_retransmit_skb,tcp_v4_send_reset,tcp_v6_send_reset,"
		"tcp_send_active_reset";
	/* Detailed capture follows the complete registered catalogue, including
	 * optional kernel paths. Availability and explicit exclusions still apply.
	 * Protocol parsing and export remain scoped to TCP/UDP and ICMP events. */
	static char perfetto_detailed_traces[] = "all";
	static char connect_diagnostic_traces[] =
		"connect_sys_enter,connect_sys_exit,inet_stream_connect,"
		"sk_alloc,inet_sock_set_state,tcp_close,__tcp_transmit_skb,"
		"tcp_v4_rcv,tcp_v6_rcv,connect_tcp_retransmit,"
		"tcp_ack_update_rtt,kfree_skb";
	size_t i;

	if (args->perfetto_events || args->capture_trace) {
		bool icmp_requested =
			bpf_args->pkt.l4_proto == IPPROTO_ICMP ||
			bpf_args->pkt.l4_proto == IPPROTO_ICMPV6;

		bpf_args->perfetto = true;
		bpf_args->detail = true;
		bpf_args->perfetto_mode = args->trace_detail ?
			PERFETTO_MODE_DETAIL :
			(args->trace_tags ? PERFETTO_MODE_TAGS :
					    PERFETTO_MODE_COMPACT);
		bpf_args->perfetto_skip_icmp =
			!args->trace_detail && !icmp_requested;
		bpf_args->rx_ingress = args->tcpdump && !args->traces &&
			!args->trace_detail && !args->connect_diagnostics;
		if (!args->traces)
			args->traces = args->connect_diagnostics ?
				connect_diagnostic_traces :
				(args->trace_detail ? perfetto_detailed_traces :
				(args->trace_tags ? perfetto_tags_traces :
						    perfetto_compact_traces));
		trace_set_ret(&trace_sk_alloc);
		trace_set_ret(&trace_tcp_sendmsg);
		trace_set_ret(&trace_tcp_recvmsg);
		trace_set_ret(&trace_udp_sendmsg);
		trace_set_ret(&trace_udpv6_sendmsg);
		trace_set_ret(&trace_udp_recvmsg);
		trace_set_ret(&trace_udpv6_recvmsg);
		for (i = 0; i < ARRAY_SIZE(perfetto_rx_traces); i++)
			trace_set_status(perfetto_rx_traces[i]->index,
					 FUNC_STATUS_RX);
		for (i = 0; i < ARRAY_SIZE(perfetto_tx_traces); i++)
			trace_set_status(perfetto_tx_traces[i]->index,
					 FUNC_STATUS_TX);
	}
	if (args->rtt_detail) {
		args->traces = "tcp_ack_update_rtt";
		args->sock = true;
		args->rtt = false;
	}

	if (bpf_args->latency_summary)
		args->latency = true;
}

static void trace_enable_default()
{
	trace_t *trace;

	trace_for_each(trace) {
		if (trace->def)
			trace_set_enable(trace);
	}
}

static void trace_enable_perfetto_output()
{
	static trace_t *silent_common[] = {
		&trace_tcp_sendmsg, &trace_tcp_recvmsg,
		&trace_udp_sendmsg, &trace_udpv6_sendmsg,
		&trace_udp_recvmsg, &trace_udpv6_recvmsg,
		&trace_ip_output, &trace_ip6_output,
		&trace_tcp_skb_entail, &trace_skb_entail,
		&trace_udp_send_skb, &trace_udp_v6_send_skb,
		&trace_consume_skb,
		&trace___kfree_skb, &trace_kfree_skb_partial,
		&trace_skb_attempt_defer_free, &trace_skb_clone,
	};
	static trace_t *silent_rx_internal[] = {
		&trace_tcp_v4_do_rcv, &trace_tcp_v6_do_rcv,
		&trace_tcp_rcv_established, &trace_tcp_rcv_state_process,
		&trace_tcp_queue_rcv, &trace_tcp_data_queue_ofo,
		&trace_udp_unicast_rcv_skb, &trace_udp6_unicast_rcv_skb,
		&trace_udp_queue_rcv_skb, &trace_udpv6_queue_rcv_skb,
		&trace___udp_queue_rcv_skb, &trace___udp_enqueue_schedule_skb,
	};
	static trace_t *silent_tags_only[] = {
		&trace_sk_alloc,
		&trace_tcp_close, &trace_tcp_v4_destroy_sock,
		&trace_udp_destroy_sock, &trace_udpv6_destroy_sock,
	};
	size_t i;

	if (trace_ctx.bpf_args.wakeup_chain) {
		trace_set_enable(&trace_network_sched_waking);
		trace_set_enable(&trace_network_sched_wakeup);
		trace_set_enable(&trace_network_sched_switch);
		trace_set_enable(&trace_network_sys_enter);
		trace_set_enable(&trace_network_sys_exit);
	} else {
		/* --trace all/--trace-detail must not turn on this opt-in cost. */
		trace_set_invalid_reason(&trace_network_sched_waking, "wakeup-chain disabled");
		trace_set_invalid_reason(&trace_network_sched_wakeup, "wakeup-chain disabled");
		trace_set_invalid_reason(&trace_network_sched_switch, "wakeup-chain disabled");
	}
	if (!trace_ctx.bpf_args.perfetto || trace_ctx.args.connect_diagnostics)
		return;
	/* Explicit protocol groups need the same lifetime and application-call
	 * anchors as the default preset. Exclusions below still take precedence. */
	trace_set_enable(&trace_sk_alloc);
	trace_set_enable(&trace_network_sys_enter);
	trace_set_enable(&trace_network_sys_exit);
	if (!trace_ctx.args.trace_tags)
		trace_set_enable(&trace_inet_sock_set_state);
	if (!trace_ctx.bpf_args.perfetto_skip_icmp && !trace_ctx.args.trace_detail) {
		trace_set_enable(&trace_icmp_rcv);
		trace_set_enable(&trace_icmpv6_rcv);
		trace_set_enable(&trace_dev_hard_start_xmit);
	}
	if (trace_is_enable(&trace___tcp_transmit_skb)) {
		trace_set_enable(&trace_ip_output);
		trace_set_enable(&trace_ip6_output);
		trace_set_enable(&trace_dev_hard_start_xmit);
		trace_set_enable(&trace_tcp_skb_entail);
		trace_set_enable(&trace_skb_entail);
	}
	if (trace_is_enable(&trace_udp_sendmsg))
		trace_set_enable(&trace_udp_send_skb);
	if (trace_is_enable(&trace_udpv6_sendmsg))
		trace_set_enable(&trace_udp_v6_send_skb);
	if (trace_is_enable(&trace_udp_send_skb)) {
		trace_set_enable(&trace_ip_output);
		trace_set_enable(&trace_dev_hard_start_xmit);
	}
	if (trace_is_enable(&trace_udp_v6_send_skb)) {
		trace_set_enable(&trace_ip6_output);
		trace_set_enable(&trace_dev_hard_start_xmit);
	}
	if (trace_is_enable(&trace_icmp_rcv)) {
		trace_set_enable(&trace_ip_output);
		trace_set_enable(&trace_dev_hard_start_xmit);
	}
	if (trace_is_enable(&trace_icmpv6_rcv)) {
		trace_set_enable(&trace_ip6_output);
		trace_set_enable(&trace_dev_hard_start_xmit);
	}
	/* Socket ownership first becomes observable below the transport entry.
	 * Keep correlation probes silent in L1/L2 so BPF maintains maps without
	 * flooding the perf buffer. */
	if (trace_is_enable(&trace_tcp_v4_rcv) ||
	    trace_is_enable(&trace_tcp_v6_rcv) ||
	    trace_is_enable(&trace_tcp_recvmsg)) {
		trace_set_enable(&trace_tcp_v4_do_rcv);
		trace_set_enable(&trace_tcp_v6_do_rcv);
		trace_set_enable(&trace_skb_copy_datagram_iter);
		if (!trace_ctx.args.trace_tags) {
			trace_set_enable(&trace_tcp_rcv_established);
			trace_set_enable(&trace_tcp_rcv_state_process);
			trace_set_enable(&trace_tcp_queue_rcv);
			trace_set_enable(&trace_tcp_data_queue_ofo);
			trace_set_enable(&trace_sock_def_readable);
		}
	}
	if (trace_is_enable(&trace_udp_rcv) || trace_is_enable(&trace_udpv6_rcv) ||
	    trace_is_enable(&trace_udp_recvmsg) || trace_is_enable(&trace_udpv6_recvmsg)) {
		trace_set_enable(&trace_udp_unicast_rcv_skb);
		trace_set_enable(&trace_udp6_unicast_rcv_skb);
		trace_set_enable(&trace_skb_consume_udp);
		trace_set_enable(&trace_skb_copy_datagram_iter);
		trace_set_enable(&trace_skb_copy_and_csum_datagram_msg);
		if (!trace_ctx.args.trace_tags) {
			trace_set_enable(&trace_udp_queue_rcv_skb);
			trace_set_enable(&trace_udpv6_queue_rcv_skb);
			trace_set_enable(&trace___udp_queue_rcv_skb);
			trace_set_enable(&trace___udp_enqueue_schedule_skb);
			trace_set_enable(&trace_sock_def_readable);
		}
	}
	if (trace_ctx.args.trace_detail) {
		/* Avoid capturing tcpdump's own PF_PACKET traffic by default. */
		if (!(trace_packet_rcv.status & TRACE_EXPLICIT))
			trace_set_invalid_reason(&trace_packet_rcv, "detail default");
		if (!(trace_tpacket_rcv.status & TRACE_EXPLICIT))
			trace_set_invalid_reason(&trace_tpacket_rcv, "detail default");
		if (!(trace_packet_direct_xmit.status & TRACE_EXPLICIT))
			trace_set_invalid_reason(&trace_packet_direct_xmit, "detail default");
		return;
	}
	/* L1/L2: silence correlation-only probes in BPF so they update owner,
	 * flow, I/O and packet-generation maps without emitting perf events. */
	for (i = 0; i < ARRAY_SIZE(silent_common); i++)
		trace_set_silent(silent_common[i]->index);
	if (!trace_ctx.args.connect_diagnostics)
		trace_set_silent(trace___tcp_transmit_skb.index);
	if (!trace_ctx.bpf_args.rx_context) {
		for (i = 0; i < ARRAY_SIZE(silent_rx_internal); i++)
			trace_set_silent(silent_rx_internal[i]->index);
	}
	if (trace_ctx.args.trace_tags) {
		for (i = 0; i < ARRAY_SIZE(silent_tags_only); i++)
			trace_set_silent(silent_tags_only[i]->index);
	}
}

static int trace_prepare_args()
{
	bpf_args_t *bpf_args = &trace_ctx.bpf_args;
	trace_args_t *args = &trace_ctx.args;
	char *traces_stack = args->traces_stack;
	bool explicit_traces = args->traces != NULL;
	bool fix_trace;
	char *traces;
	int err;

	trace_prepare_pesudo(args, bpf_args);
	traces = args->traces;

	if (args->basic + args->intel + args->drop + args->sock +
	    args->rtt + args->latency > 1) {
		pr_err("multi-mode specified!\n");
		goto err;
	}

#define ASSIGN_MODE(name, __mode) do {			\
	if (args->name)					\
		trace_ctx.mode = TRACE_MODE_##__mode;	\
} while (0)

	ASSIGN_MODE(basic, BASIC);
	ASSIGN_MODE(intel, DIAG);
	ASSIGN_MODE(sock, SOCK);
	ASSIGN_MODE(monitor, MONITOR);
	ASSIGN_MODE(drop, DROP);
	ASSIGN_MODE(rtt, RTT);
	ASSIGN_MODE(latency, LATENCY);

	trace_ctx.mode_mask = 1 << trace_ctx.mode;
	fix_trace = args->drop || args->rtt;
	if (!traces) {
		if (!fix_trace)
			trace_enable_default();
	} else if (strcmp(traces, "?") == 0) {
		args->show_traces = true;
		traces = "all";
	} else {
		if (fix_trace) {
			pr_err("can't specify traces in this mode!\n");
			goto err;
		}
		trace_parse_traces(traces, 1);
	}

	if (!explicit_traces) {
		trace_t *trace;

		/* Built-in presets are optional; named user controls below are not. */
		trace_for_each(trace)
			trace->status &= ~TRACE_EXPLICIT;
	}
	trace_parse_traces(traces_stack, 2);
	if (!debugfs_mounted()) {
		pr_err("tracefs is unavailable; mount it at /sys/kernel/tracing "
		       "or mount debugfs at /sys/kernel/debug\n");
		goto err;
	}

	if (drop_reason_support()) {
		bpf_args->drop_reason = true;
		trace_ctx.drop_reason = true;
		get_drop_reason(1);
	}

	if (reset_reason_support()) {
		trace_ctx.reset_reason = true;
		get_reset_reason(1);
	}

	if (bpf_args->rate_limit && (trace_ctx.mode_mask & TRACE_MODE_BPF_CTX_MASK)) {
		pr_err("--rate-limit can't be used in timeline(default)/diag mode\n");
		goto err;
	}
	bpf_args->__rate_limit = bpf_args->rate_limit;
	bpf_args->network_socket_filter = trace_has_pkt_filter() || bpf_args->netns;
	bpf_args->has_filter = trace_has_pkt_filter() || bpf_args->pid ||
		bpf_args->uid_enabled;
	if (bpf_args->perfetto && !bpf_args->has_filter && !args->force) {
		pr_err("--perfetto-events requires --uid, --pid, a packet filter, or --force\n");
		goto err;
	}
	if (bpf_args->perfetto && bpf_args->uid_enabled && !bpf_args->uid &&
	    !bpf_args->pid && !trace_has_pkt_filter() && !args->force) {
		pr_err("--uid 0 is too broad for Perfetto capture; add --pid, a packet filter, or --force\n");
		goto err;
	}

	trace_enable_perfetto_output();
	trace_parse_traces(args->trace_exclude, 4);
	if (args->trace_matcher) {
		if (!(trace_ctx.mode_mask & TRACE_MODE_BPF_CTX_MASK)) {
			pr_err("--trace-matcher not supported in this mode\n");
			goto err;
		}
		trace_parse_traces(args->trace_matcher, 3);
		bpf_args->match_mode = true;
	}

	if (args->trace_free) {
		if (!(trace_ctx.mode_mask & TRACE_MODE_BPF_CTX_MASK)) {
			pr_err("--trace_free not supported in this mode\n");
			goto err;
		}
		trace_parse_traces(args->trace_free, 5);
	}

	if (args->latency_show && !mode_has_context()) {
		pr_err("--latency-show not supported in this mode\n");
		goto err;
	}

	if (args->min_latency) {
		if (!(trace_ctx.mode_mask & TRACE_MODE_BPF_CTX_MASK)) {
			pr_err("--min-latency is not supported in this mode\n");
			goto err;
		}
		args->latency_show = true;
		bpf_args->latency_min = args->min_latency;
	}

	/* enable tcp_ack_update_rtt as monitor if rtt set */
	if (bpf_args->first_rtt || bpf_args->last_rtt) {
		bpf_args->first_rtt *= 1000;
		bpf_args->last_rtt *= 1000;
		trace_tcp_ack_update_rtt.monitor = 2;
	}

	if (trace_prepare_mode(args))
		goto err;

	if (!fix_trace)
		trace_check_sock_skb();

	if (args->netns_current) {
		bpf_args->netns = file_inode("/proc/self/ns/net");
		pr_debug("current netns inode is: %u\n", bpf_args->netns);
	}

	bpf_args->trace_mode = 1 << trace_ctx.mode;
	trace_ctx.detail = bpf_args->detail;
	/* In a combined traffic capture, --count limits traffic reports. */
	bpf_args->max_event = args->traffic ? 0 : args->count;
	trace_ctx.skip_last = !bpf_args->latency_free;

	if (args->pkt_len) {
		u32 len_1, len_2;
		char buf[32];

		if (sscanf(args->pkt_len, "%u-%u%s", &len_1, &len_2,
			buf) == 2) {
			bpf_args->pkt.pkt_len_1 = len_1;
			bpf_args->pkt.pkt_len_2 = len_2;
		} else if (sscanf(args->pkt_len, "%u%s", &len_1,
			buf) == 1) {
			bpf_args->pkt.pkt_len_1 = len_1;
			bpf_args->pkt.pkt_len_2 = len_1;
		} else {
			pr_err("--pkt_len: invalid format. valid format: "
			       "10 or 10-20\n");
			goto err;
		}
	}

	if (args->tcp_flags) {
		err = parse_tcp_flasg(args->tcp_flags);
		if (err < 0) {
			pr_err("--tcp-flags: invalid char, valid chars "
			       "are: SAPR\n");
			goto err;
		}
		bpf_args->pkt.tcp_flags = err;
	}

	if (trace_check_force()) {
		pr_err("\tdon't allow to trace 'all' without any filter condition,\n"
		       "\tas it will cause performance problem.\n\n"
		       "\t** You can use '--force' to skip this check **\n");
		goto err;
	}

	return 0;
err:
	return -1;
}

static void trace_exec_cond()
{
	struct utsname kernel;
	const char *release = uname(&kernel) ? "" : kernel.release;
	trace_t *trace;

	trace_for_each(trace) {
		if (trace->kernel_before &&
		    !kernel_release_before(release, trace->kernel_before))
			trace_set_invalid_reason(trace, "cond");
	}
}

static void trace_prepare_status()
{
	u32 mode = trace_ctx.mode_mask;
	trace_t *trace;

	trace_for_each(trace) {
		if (TRACE_HAS_ANALYZER(trace, free) || TRACE_HAS_ANALYZER(trace, drop))
			trace_set_status(trace->index, FUNC_STATUS_FREE);

		/* in the monitor mode, perfer to trace skb, then sk */
		if (!trace->skb || (mode & (TRACE_MODE_SOCK_MASK | TRACE_MODE_RTT_MASK))) {
			if (trace->sk)
				trace_set_status(trace->index, FUNC_STATUS_SK);
		}
	}
}

static int trace_resolve_symbol(trace_t *trace)
{
	char resolved[sizeof(trace->name)], pattern[sizeof(trace->name) + 2];
	int kind;

	kind = sym_search_unique(trace->name, resolved, sizeof(resolved), false);
	if (kind == SYM_NOT_EXIST) {
		snprintf(pattern, sizeof(pattern), "%s.", trace->name);
		kind = sym_search_unique(pattern, resolved, sizeof(resolved), true);
		if (kind == SYM_KERNEL || kind == SYM_MODULE)
			trace->status |= TRACE_ATTACH_MANUAL;
	}
	if (kind == SYM_AMBIGUOUS) {
		trace->status |= TRACE_SYMBOL_AMBIGUOUS;
		trace_set_invalid_reason(trace, "ambiguous symbol");
		if (trace->status & TRACE_EXPLICIT) {
			pr_err("requested probe %s unavailable: ambiguous symbol\n", trace->name);
			return -EADDRNOTAVAIL;
		}
		pr_warn("probe coverage degraded: %s unavailable (ambiguous symbol)\n",
			trace->name);
		return 0;
	}
	if (kind == SYM_NOT_EXIST) {
		trace_set_invalid_reason(trace, "not found");
		if (trace->status & TRACE_EXPLICIT) {
			pr_err("requested probe %s unavailable: symbol not found\n", trace->name);
			return -ENOENT;
		}
		pr_verb("kernel function %s not found, skipped\n", trace->name);
		return 0;
	}
	strcpy(trace->name, resolved);
	return 0;
}

static int trace_prepare_traces()
{
	const char *tracing_path = get_tracing_path();
	const char *functions[TRACE_MAX];
	size_t count = 0;
	char name[256];
	trace_t *trace;
	int err;

	if (!tracing_path)
		return -ENOENT;

	if (((1 << trace_ctx.mode) & TRACE_MODE_BPF_CTX_MASK) &&
	    !(trace_ctx.bpf_args.perfetto && trace_ctx.args.trace_tags))
		trace_group_enable("life", 1);

	trace_exec_cond();
	trace_startup_mark("symbols_begin");
	pr_debug("begin to resolve kernel symbol...\n");
	trace_for_each(trace) {
		if (trace_is_enable(trace) && !trace_is_invalid(trace) && trace_is_func(trace))
			functions[count++] = trace->name;
	}
	sym_prepare_name_index(functions, count);

	trace_startup_mark("symbols_query_begin");
	/* make the programs that target kernel function can't be found
	 * load manually.
	 */
	trace_for_each(trace) {
		if (trace_is_invalid(trace) || !trace_is_enable(trace))
			continue;

		if (!trace_is_func(trace)) {
			/* For tracepoint, check the exist of the path */
			snprintf(name, sizeof(name), "%s/events/%s",
				 tracing_path, trace->tp);
			if (!file_exist(name))
				trace_set_invalid_reason(trace, "tp not found");
			continue;
		}

		err = trace_resolve_symbol(trace);
		if (err)
			return err;
	}

	trace_startup_mark("symbols_query_end");
	trace_startup_mark("symbols_end");
	pr_debug("finished to resolve kernel symbol\n");
	trace_prepare_status();

	if (trace_ctx.ops->prepare_traces)
		trace_ctx.ops->prepare_traces();

	return 0;
}

static void trace_prepare_backup()
{
	trace_t *trace, *next;

	trace_for_each(trace) {
		bool hitted = false;

		/* find a enabled leader of a backup chain */
		if (trace->is_backup || !trace->backup ||
		    !trace_is_enable(trace))
			continue;

		next = trace;
		while (next) {
			/* keep the first valid trace and make the others
			 * invalid.
			 */
			if (hitted) {
				trace_set_invalid_reason(next, "backup");
				goto next_bk;
			}
			if (!trace_is_invalid(next)) {
				pr_debug("backup: valid prog for %s is %s\n",
					 next->name, next->prog);
				hitted = true;
			}
next_bk:
			next = next->backup;
		}
	}
}

static void trace_print_enabled()
{
	trace_t *trace;
	char *fmt;

	pr_verb("following traces are enabled and valid:\n");
	trace_for_each(trace) {
		if (!trace_is_usable(trace))
			continue;

		if (trace_is_func(trace)) {
			if (trace_is_ret(trace))
				fmt = "kprobe/kretprobe";
			else
				fmt = "kprobe";
		} else {
			fmt = "tracepoint";
		}
		pr_verb("\t%s: %s, prog: %s, status: 0x%x\n", fmt, trace->name,
			trace->prog, trace_get_status(trace->index));
	}
}

static int trace_validate_connect_required()
{
	trace_t *trace;

	if (!trace_ctx.args.connect_diagnostics)
		return 0;
	trace_for_each(trace) {
		if (!trace->connect_required)
			continue;
		if (trace_is_usable(trace))
			continue;
		pr_err("required connect diagnostic trace is unavailable: %s\n",
		       trace->name);
		return -ENOTSUP;
	}
	return 0;
}

static int trace_validate_wakeup_required(void)
{
	trace_t *required[] = {
		&trace_network_sched_waking, &trace_network_sched_wakeup,
		&trace_network_sched_switch, &trace_network_sys_enter,
		&trace_network_sys_exit,
	};
	size_t i;

	if (!trace_ctx.bpf_args.wakeup_chain)
		return 0;
	for (i = 0; i < ARRAY_SIZE(required); i++) {
		if (trace_is_usable(required[i]))
			continue;
		pr_err("required wakeup-chain trace is unavailable: %s\n", required[i]->name);
		return -ENOTSUP;
	}
	return 0;
}

static bool sym_deferred;
static const char *sym_deferred_functions[TRACE_MAX];
static size_t sym_deferred_count;

static bool trace_has_feat_probe(void)
{
	trace_t *trace;

	trace_for_each(trace) {
		if (trace->probe && trace_is_usable(trace))
			return true;
	}
	return false;
}

static int trace_defer_symbols(void)
{
	const char *tracing_path = get_tracing_path();
	char name[256];
	trace_t *trace;

	if (!tracing_path)
		return -ENOENT;

	if (((1 << trace_ctx.mode) & TRACE_MODE_BPF_CTX_MASK) &&
	    !(trace_ctx.bpf_args.perfetto && trace_ctx.args.trace_tags))
		trace_group_enable("life", 1);

	trace_exec_cond();
	trace_for_each(trace) {
		if (trace_is_invalid(trace) || !trace_is_enable(trace) ||
		    trace_is_func(trace))
			continue;
		snprintf(name, sizeof(name), "%s/events/%s",
			 tracing_path, trace->tp);
		if (!file_exist(name))
			trace_set_invalid_reason(trace, "tp not found");
	}

	trace_prepare_status();
	if (trace_ctx.ops->prepare_traces)
		trace_ctx.ops->prepare_traces();

	sym_deferred_count = 0;
	trace_for_each(trace) {
		if (trace_is_enable(trace) && !trace_is_invalid(trace) &&
		    trace_is_func(trace))
			sym_deferred_functions[sym_deferred_count++] = trace->name;
	}

	sym_deferred = true;
	return 0;
}

int trace_finalize_symbols(void)
{
	trace_t *trace;
	int err = 0;

	if (!sym_deferred)
		return 0;

	trace_startup_mark("symbols_begin");
	pr_debug("begin to resolve kernel symbol...\n");
	if (sym_deferred_count)
		sym_prepare_name_index(sym_deferred_functions, sym_deferred_count);

	trace_startup_mark("symbols_query_begin");
	trace_for_each(trace) {
		if (trace_is_invalid(trace) || !trace_is_enable(trace) ||
		    !trace_is_func(trace))
			continue;
		err = trace_resolve_symbol(trace);
		if (err)
			break;
	}
	sym_release_name_index();
	trace_startup_mark("symbols_query_end");
	trace_startup_mark("symbols_end");
	sym_deferred = false;
	if (err)
		return err;

	pr_debug("finished to resolve kernel symbol\n");
	trace_prepare_backup();
	if (trace_validate_connect_required() || trace_validate_wakeup_required())
		return -ENOTSUP;
	trace_print_enabled();
	return 0;
}

void trace_cancel_async_symbols(void)
{
	if (sym_deferred) {
		sym_release_name_index();
		sym_deferred = false;
	}
}

int trace_prepare()
{
	int err, i = 0;

	trace_startup_mark("prepare_begin");
#ifndef NO_BTF
	if (!file_exist("/sys/kernel/btf/vmlinux") && !trace_ctx.args.btf_path) {
		pr_err("BTF is not support by your kernel, please compile"
		       "this tool with \"NO_BTF=1\"\n");
		err = -ENOTSUP;
		goto err;
	}
	if (!kernel_has_btf_modules()) {
		pr_warn("DEBUG_INFO_BTF_MODULES not enabled, some information, "
			"such as nf_tables, maybe incorrect\n");
	}
#else
	if (strcmp(kernel_version_str(), macro_to_str(__KERN_VER)) != 0) {
		pr_warn("running kernel version(%s) is not compatible with the compile version(%s), "
			"result maybe incorrect!\n",
			kernel_version_str(), macro_to_str(__KERN_VER));
	}
#endif

	err = trace_prepare_args();
	if (err)
		goto err;

	for (; i < ARRAY_SIZE(trace_ops_all); i++) {
		if (trace_ops_all[i]->trace_supported()) {
			set_trace_ops(trace_ops_all[i]);
			break;
		}
	}

	if (i == ARRAY_SIZE(trace_ops_all)) {
		pr_err("no ops found!\n");
		err = -EINVAL;
		goto err;
	}

	if (trace_ctx.ops == &probe_ops && !trace_ctx.args.show_traces &&
	    geteuid() == 0 && !trace_has_feat_probe()) {
		err = trace_defer_symbols();
		if (err)
			goto err;
		trace_startup_mark("prepare_end");
		return 0;
	}

	err = trace_prepare_traces();
	sym_release_name_index();
	if (err)
		goto err;

	if (geteuid() != 0) {
		pr_err("Please run as root!\n");
		err = -EPERM;
		goto err;
	}

	if (trace_ctx.ops->trace_feat_probe) {
		pr_debug("kernel feature probe begin\n");
		trace_ctx.ops->trace_feat_probe();
		pr_debug("kernel feature probe end\n");
	}

	trace_prepare_backup();
	if (trace_validate_connect_required() || trace_validate_wakeup_required()) {
		err = -ENOTSUP;
		goto err;
	}
	if (trace_ctx.args.show_traces) {
		trace_show(&root_group);
		exit(0);
	}
	trace_print_enabled();
	trace_startup_mark("prepare_end");

	return 0;
err:
	return err;
}

int trace_pre_load()
{
	struct bpf_program *prog;
	char kret_name[128];
	trace_t *trace;
	bool autoload;

	/* disable all programs that is not enabled or invalid */
	trace_for_each(trace) {
		autoload = !trace_is_invalid(trace) &&
			   trace_is_enable(trace);

		if (autoload && !trace_is_retonly(trace))
			goto check_ret;

		prog = bpf_pbn(trace_ctx.obj, trace->prog);
		if (!prog) {
			pr_verb("prog: %s not founded\n", trace->prog);
			continue;
		}
		bpf_program__set_autoload(prog, false);
		pr_debug("prog: %s is made no-autoload\n", trace->prog);

check_ret:
		if (!trace_is_func(trace) || (trace_is_ret(trace) &&
		    autoload))
			continue;

		sprintf(kret_name, "ret%s", trace->prog);
		prog = bpf_pbn(trace_ctx.obj, kret_name);
		if (!prog) {
			pr_verb("prog: %s not founded\n", kret_name);
			continue;
		}
		bpf_program__set_autoload(prog, false);
		pr_debug("ret prog: %s is made no-autoload\n", trace->prog);
	}

	return 0;
}

static int trace_bpf_load()
{
	/* skel is already opened */
	if (trace_ctx.obj)
		return 0;

	if (liberate_l())
		pr_warn("failed to set rlimit\n");

	return trace_ctx.ops->trace_load();
}

static void capture_poll_handler(void *ctx, int cpu, void *data, u32 size)
{
	/* poll_handler_wrap() has already exported this event to Perfetto.
	 * Direct capture intentionally skips terminal packet analysis; --trace
	 * remains a standalone diagnostic mode.
	 */
	(void)ctx;
	(void)cpu;
	(void)data;
	(void)size;
}

static void trace_prepare_ops()
{
	if (trace_ctx.bpf_args.perfetto) {
		trace_ctx.ops->trace_poll = trace_ctx.args.capture_trace ?
			capture_poll_handler : perfetto_poll_handler;
		return;
	}
	if (trace_ctx.bpf_args.func_stats) {
		trace_ctx.ops->raw_poll = func_stats_poll_handler;
		return;
	}

	switch (trace_ctx.mode) {
	case TRACE_MODE_BASIC:
	case TRACE_MODE_DROP:
	case TRACE_MODE_MONITOR:
		trace_ctx.ops->trace_poll = basic_poll_handler;
		break;
	case TRACE_MODE_SOCK:
		trace_ctx.ops->trace_poll = async_poll_handler;
		break;
	case TRACE_MODE_DIAG:
	case TRACE_MODE_TIMELINE:
		trace_ctx.ops->trace_poll = ctx_poll_handler;
		break;
	case TRACE_MODE_LATENCY:
		if (trace_ctx.bpf_args.latency_summary)
			trace_ctx.ops->raw_poll = stats_poll_handler;
		else
			trace_ctx.ops->trace_poll = latency_poll_handler;
		break;
	case TRACE_MODE_RTT:
		trace_ctx.ops->raw_poll = stats_poll_handler;
	default:
		break;
	}
}

struct bpf_load_async_state {
	int load_err;
	int tp_err;
};

static void *bpf_load_async_worker(void *arg)
{
	struct bpf_load_async_state *state = arg;

	trace_startup_mark("load_begin");
	state->load_err = trace_bpf_load();
	if (!state->load_err) {
		trace_startup_mark("load_end");
		state->tp_err = probe_attach_tracepoints();
	}
	return NULL;
}

int trace_bpf_load_and_attach()
{
	/* Overlap BPF load + tracepoint attach (background thread) with the
	 * heavier /proc/kallsyms scan (main thread on fast core), strictly
	 * after any fork() in trace_capture_start(). */
	if (sym_deferred && trace_ctx.ops == &probe_ops &&
	    probe_supports_shared_kprobe()) {
		struct bpf_load_async_state state = {};
		pthread_t load_thread;
		bool threaded;
		int sym_err;

		threaded = pthread_create(&load_thread, NULL,
					  bpf_load_async_worker, &state) == 0;
		sym_err = trace_finalize_symbols();
		if (threaded)
			pthread_join(load_thread, NULL);
		else
			bpf_load_async_worker(&state);
		if (state.load_err)
			goto err;
		if (state.tp_err || sym_err) {
			trace_ctx.ops->trace_close();
			goto err;
		}
		pr_debug("begin to attach eBPF program...\n");
		if (trace_ctx.ops->trace_attach()) {
			trace_ctx.ops->trace_close();
			goto err;
		}
		trace_startup_mark("attach_end");
		pr_debug("eBPF program attached successfully\n");
		trace_prepare_ops();
		return 0;
	}

	if (sym_deferred && trace_finalize_symbols())
		goto err;

	trace_startup_mark("load_begin");
	if (trace_bpf_load()) {
		trace_cancel_async_symbols();
		goto err;
	}
	trace_startup_mark("load_end");

	pr_debug("begin to attach eBPF program...\n");
	if (trace_ctx.ops->trace_attach()) {
		trace_ctx.ops->trace_close();
		goto err;
	}
	trace_startup_mark("attach_end");
	pr_debug("eBPF program attached successfully\n");

	trace_prepare_ops();

	return 0;
err:
	return -1;
}

static bool capture_async;

static void trace_on_lost(void *ctx, int cpu, __u64 cnt)
{
	if (capture_async) {
		capture_queue_lost(cpu, cnt);
		return;
	}
	perfetto_export_lost(cpu, cnt);
	if (trace_ctx.args.capture_trace || trace_ctx.args.perfetto_events) {
		pr_warn("lost %llu events on CPU %d; continuing Perfetto capture. "
			"Consider UID, protocol, or port filters to reduce event loss.\n",
			(unsigned long long)cnt, cpu);
		return;
	}
	pr_err("event losting happened, this can happen when the packets"
	       "we trace are too many.\n"
	       "Please add some filter argument (such as ip or port) to "
	       "prevent this happens.\n");
	trace_stop();
}

static inline void poll_handler_wrap(void *ctx, int cpu, void *data,
				     u32 size)
{
	if (startup_wait_sample) {
		startup_wait_sample = false;
		trace_startup_mark("first_sample");
	}
	if (capture_async) {
		capture_queue_event(data, cpu, size);
		return;
	}
	perfetto_export_event(data, cpu, size);
	/* A stop signal ends terminal reporting, but already accepted JSONL
	 * samples still belong to this capture and must reach the exporter. */
	if (trace_stopped())
		return;
	/* Unknown RX metadata stays inside the bounded exporter gate. It must
	 * not leak to terminal output while awaiting direct socket evidence. */
	if (size >= sizeof(detail_event_t) &&
	    (((event_t *)data)->meta == FUNC_TYPE_FUNC ||
	     ((event_t *)data)->meta == FUNC_TYPE_TRACING_RET) &&
	    ((detail_event_t *)data)->owner_pending)
		return;
	trace_ctx.ops->trace_poll(ctx, cpu, data, size);
}

static u8 bpf_args_buf[CONFIG_MAP_SIZE];
bpf_args_t *get_bpf_args()
{
	bpf_args_t *args = (void *)bpf_args_buf;
	int map_fd, key = 0;
	struct bpf_map *map;

	map = bpf_object__find_map_by_name(trace_ctx.obj, "m_config");
	map_fd = bpf_map__fd(map);
	bpf_map_lookup_elem(map_fd, &key, bpf_args_buf);
	return args;
}

static u64 poll_deadline_ns;

static int poll_timeout(int err)
{
	struct timespec now;

	if (trace_ctx.stop)
		return 1;
	if (trace_ctx.args.duration && !trace_ctx.args.ring_buffer &&
	    poll_deadline_ns) {
		if (!clock_gettime(CLOCK_MONOTONIC, &now) &&
			   (u64)now.tv_sec * 1000000000ULL + now.tv_nsec >=
			   poll_deadline_ns) {
			return 1;
		}
	}
	if (trace_ctx.args.traffic && traffic_poll())
		return 1;

	if (err == 0 && trace_ctx.args.count && !trace_ctx.args.traffic) {
		if (trace_ctx.args.count <= get_bpf_args()->event_count) {
			usleep(200000);
			return 1;
		}

		return 0;
	}
	return 0;
}

static size_t trace_perf_buffer_pages(void)
{
	if (trace_ctx.args.perf_buffer_pages)
		return trace_ctx.args.perf_buffer_pages;
	if (trace_ctx.args.capture_trace || trace_ctx.args.perfetto_events)
		return (16U * 1024 * 1024) / (size_t)sysconf(_SC_PAGESIZE);
	return 1024;
}

static size_t trace_capture_queue_bytes(void)
{
	if (trace_ctx.args.capture_queue_mib)
		return (size_t)trace_ctx.args.capture_queue_mib * 1024 * 1024;
	/* Full unfiltered stage capture produces many records per packet. */
	if (trace_ctx.args.force && trace_ctx.args.trace_detail &&
	    !trace_ctx.bpf_args.has_filter)
		return 256U * 1024 * 1024;
	return CAPTURE_QUEUE_BYTES;
}

static int trace_disable_capture(void)
{
	int fd = bpf_object__find_map_fd_by_name(trace_ctx.obj, "m_config");
	int key = 0;

	if (fd < 0)
		return fd;
	if (bpf_map_lookup_elem(fd, &key, bpf_args_buf))
		return -errno;
	((bpf_args_t *)bpf_args_buf)->ready = false;
	if (bpf_map_update_elem(fd, &key, bpf_args_buf, BPF_ANY))
		return -errno;
	return 0;
}

int trace_poll()
{
	struct perf_buffer *pb;
	struct timespec now;
	int err, map_fd;
	int poll_ms = trace_ctx.args.perfetto_events ? 500 : 1000;
	size_t pages = trace_perf_buffer_pages();
	size_t queue_bytes = trace_capture_queue_bytes();

	if (trace_ctx.ops->raw_poll) {
		trace_ctx.ops->trace_ready();
		trace_startup_mark("ready");
		pr_info("begin trace...\n");
		return trace_ctx.ops->raw_poll();
	}

	map_fd = bpf_object__find_map_fd_by_name(trace_ctx.obj, "m_event");
	if (map_fd < 0)
		return map_fd;

	trace_startup_mark("perf_buffer_begin");
	for (;;) {
#if defined(LIBBPF_MAJOR_VERSION) && (LIBBPF_MAJOR_VERSION >= 1)
		pb = perf_buffer__new(map_fd, pages, poll_handler_wrap,
				      trace_on_lost, NULL, NULL);
#else
		struct perf_buffer_opts pb_opts = {
			.sample_cb = poll_handler_wrap,
			.lost_cb = trace_on_lost,
		};

		pb = perf_buffer__new(map_fd, pages, &pb_opts);
#endif
		err = libbpf_get_error(pb);
		if (!err)
			break;
		if (err != -ENOMEM || pages <= 64 || trace_ctx.args.perf_buffer_pages ||
		    !(trace_ctx.args.capture_trace || trace_ctx.args.perfetto_events)) {
			pr_err("failed to set up BPF perf buffer (%zu pages/CPU): %s\n",
			       pages, strerror(-err));
			return err;
		}
		/* libbpf releases partially initialized buffers before returning. */
		pr_warn("insufficient memory for BPF perf buffer (%zu pages/CPU); "
			"retrying with %zu pages/CPU\n", pages, pages / 2);
		pages /= 2;
	}
	trace_startup_mark("perf_buffer_end");
	if (trace_ctx.args.capture_trace) {
		trace_startup_mark("export_queue_begin");
		err = capture_queue_start(queue_bytes);
		if (err) {
			pr_err("failed to start capture exporter: %s\n", strerror(-err));
			perf_buffer__free(pb);
			return err;
		}
		capture_async = true;
		trace_startup_mark("export_queue_end");
	}
	pr_info("BPF perf buffer: %zu pages/CPU (%zu KiB/CPU); export queue: %u MiB\n",
		pages, pages * (size_t)sysconf(_SC_PAGESIZE) / 1024,
		capture_async ? (unsigned)(queue_bytes / (1024 * 1024)) : 0);

	poll_deadline_ns = 0;
	if (trace_ctx.args.duration && !trace_ctx.args.ring_buffer &&
	    !clock_gettime(CLOCK_MONOTONIC, &now))
		poll_deadline_ns = (u64)now.tv_sec * 1000000000ULL + now.tv_nsec +
			(u64)trace_ctx.args.duration * 1000000000ULL;
	trace_ctx.ops->trace_ready();
	trace_startup_mark("ready");
	startup_wait_sample = log_level >= 2;
	pr_info("begin trace...\n");
	while ((err = perf_buffer__poll(pb, trace_ctx.args.traffic_ui ? 100 : poll_ms)) >= 0) {
		if (capture_async)
			capture_queue_tick();
		else
			perfetto_export_tick();
		if (tcpdump_failed() || poll_timeout(err))
			break;
	}
	if (capture_async || trace_ctx.args.perfetto_events) {
		/* Stop producers before consuming the final kernel backlog. Accepted
		 * samples still export after SIGINT; trace_stopped must not discard them. */
		int drain_err, disable_err = trace_disable_capture();
		if (disable_err) {
			pr_warn("failed to disable BPF producer before final drain: %s\n", strerror(-disable_err));
			if (err >= 0 || err == -EINTR)
				err = disable_err;
		}
		/* Draining can take time. Anchor both windows at producer shutdown
		 * so the backlog cannot push earlier samples out of the window. */
		perfetto_export_mark_capture_end();
		if (capture_async)
			trace_capture_stop();
		drain_err = perf_buffer__consume(pb);
		if (drain_err < 0 && (err >= 0 || err == -EINTR))
			err = drain_err;
		if (capture_async) {
			capture_queue_stop();
			capture_async = false;
		}
	}
	perf_buffer__free(pb);
	return err < 0 && err != -EINTR ? err : 0;
}
