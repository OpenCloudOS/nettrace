#!/usr/bin/env bash
# SPDX-License-Identifier: MulanPSL-2.0

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

sh -n "$ROOT/tests/android-bpf-load-smoke.sh"
sh -n "$ROOT/tests/xfrm-smoke.sh"

require_text() {
	local text="$1"
	local path="$2"

	if ! grep -Fq -- "$text" "$ROOT/$path"; then
		echo "missing source contract in $path: $text" >&2
		exit 1
	fi
}

require_text '.set = &bpf_args->uid_enabled' src/anettrace.c
require_text 'bpf_args->uid_enabled' src/trace.c
require_text 'pid_tgid = bpf_get_current_pid_tgid();' src/progs/core.c
require_text 'u32 uid = (u32)bpf_get_current_uid_gid();' src/progs/core.c
require_text 'e->tid = tid;' src/progs/core.c
require_text 'args->uid_enabled && args->uid != uid' src/progs/core.c
require_text '.tid = (u32)bpf_get_current_pid_tgid()' src/progs/kprobe.c
require_text 'e->event.tid' src/trace_probe.c
require_text 'ANETTRACE_ANDROID_TARGET=1' common.mk
require_text 'BUILD_COMMIT="${GITHUB_SHA}"' \
	.github/workflows/build-android-arm64.yml
require_text 'runs-on: ubuntu-24.04-arm' \
	.github/workflows/build-android-arm64.yml
require_text 'packet mark must remain the final field' src/progs/skb_shared.h
require_text $'\t\t} ipv4;\n#ifndef NT_DISABLE_IPV6\n\t\tstruct {' \
	src/progs/skb_shared.h
require_text 'pkt->mark = _C(skb, mark);' src/progs/skb_parse.h
require_text 'pkt->l3.ipv4.id = bpf_ntohs(_C(ipv4, id));' src/progs/skb_parse.h
require_text $'u16\tdns_transaction_id;' src/progs/skb_shared.h
require_text $'u8\tdns_transaction_id_valid;' src/progs/skb_shared.h
require_text $'u8 ip_id_valid;' src/progs/skb_shared.h
require_text 'pkt->l4.udp.dns_transaction_id_valid = true;' src/progs/skb_parse.h
require_text '_LC(&e->table, table, name);' src/progs/core.c
require_text '#define _L(dst, src) bpf_probe_read_kernel(dst, sizeof(*dst), src)' \
	src/progs/skb_parse.h
require_text 'size_t count;' utils/parse_sym.c
require_text '*cur = '\''\0'\'';' utils/parse_sym.c
require_text 'fclose(f);' utils/parse_sym.c
require_text 'if (sym_init_data())' utils/parse_sym.c
require_text 'else if (bpf_core_field_exists(icsk->icsk_retransmit_timer))' \
	src/progs/skb_parse.h
require_text 'ske->timer_out = 0;' src/progs/skb_parse.h
require_text 'printf("\n%s\n", config->desc);' utils/arg_parse.c
require_text '--date and --timestamp cannot be used together' src/anettrace.c
require_text 'OPTION_GROUP' utils/arg_parse.h
require_text 'Packet and owner filters' src/anettrace.c
require_text 'Trace capture and export' src/anettrace.c
require_text 'Advanced trace controls' src/anettrace.c
require_text 'TIME_MODE_MONOTONIC' src/output.c
require_text '"/system/bin/date"' src/output.c
require_text 'id:0x%x' src/output.c
require_text 'mark:0x%x' src/output.c
require_text 'bpf_program__attach_kprobe' src/trace_probe.c
require_text 'progs/kprobe' src/Makefile
require_text '.lname = "traffic"' src/anettrace.c
require_text '.lname = "interval"' src/anettrace.c
require_text '--traffic cannot be combined with --perfetto-events' src/anettrace.c
require_text 'trace_ctx.args.traffic && !trace_ctx.args.capture_trace' \
	src/anettrace.c
require_text 'traffic_start(&trace_ctx.args, &trace_ctx.bpf_args)' src/anettrace.c
require_text 'traffic_stop(true)' src/anettrace.c
require_text 'progs/traffic' src/Makefile
require_text 'SEC("kprobe/tcp_sendmsg")' src/progs/traffic.c
require_text 'SEC("kretprobe/tcp_recvmsg")' src/progs/traffic.c
require_text 'SEC("kprobe/udp_sendmsg")' src/progs/traffic.c
require_text 'SEC("kprobe/udpv6_recvmsg")' src/progs/traffic.c
require_text 'BPF_MAP_TYPE_LRU_HASH' src/progs/traffic.c
require_text '(s32)PT_REGS_RC(ctx)' src/progs/traffic.c
require_text 'APP_TX_KB' src/traffic.c
require_text 'APP_RX_KB' src/traffic.c
require_text 'cumulative application payload per flow' src/traffic.c
require_text 'session->reports >= session->args->count' src/traffic.c
require_text 'bool traffic_poll(void)' src/traffic.c
require_text 'trace_ctx.args.traffic && traffic_poll()' src/trace.c
require_text 'args->traffic ? 0 : args->count' src/trace.c
require_text 'LADDR:PORT' src/traffic.c
require_text 'traffic_print_snapshot' src/traffic.c
require_text '.lname = "perfetto-events"' src/anettrace.c
require_text 'bool perfetto;' src/progs/shared.h
require_text 'bool connect_diagnostics;' src/progs/shared.h
require_text 'u64 key;' src/progs/shared.h
require_text 'u32 key_generation;' src/progs/shared.h
require_text 'owner_socket_key' src/progs/shared.h
require_text 'PACKET_DIRECTION_RX' src/progs/shared.h
require_text 'FUNC_STATUS_RX' src/progs/shared.h
require_text 'FUNC_STATUS_TX' src/progs/shared.h
require_text 'm_perfetto_socket_owner' src/progs/core.c
require_text 'm_perfetto_socket_generation_counter' src/progs/core.c
require_text 'm_perfetto_flow_owner' src/progs/core.c
require_text 'm_perfetto_scratch' src/progs/core.c
require_text 'connect_event_t connect_event' src/progs/core.c
require_text 'detail_socket_create_event_t socket_create_event' src/progs/core.c
require_text 'm_drop_scratch' src/progs/core.c
require_text 'bpf_map_lookup_elem(&m_drop_scratch' src/progs/core.c
require_text 'Anettrace exited before capture completed' \
	tools/capture_android_trace.py
require_text 'pkt->l4.min.sport == bpf_htons(53)' src/progs/core.c
require_text 'pkt->l4.min.dport == bpf_htons(53)' src/progs/core.c
require_text 'SEC("kprobe/sk_alloc")' src/progs/core.c
require_text 'SEC("tp/raw_syscalls/sys_enter")' src/progs/core.c
require_text 'SEC("tp/raw_syscalls/sys_exit")' src/progs/core.c
require_text 'SEC("kprobe/inet_stream_connect")' src/progs/core.c
require_text 'SEC("tp/tcp/tcp_retransmit_skb")' src/progs/core.c
require_text 'SEC("kprobe/tcp_close")' src/progs/core.c
require_text 'CONNECT_EVENT_CANCEL' src/progs/shared.h
require_text 'connect_required' src/trace.h
require_text 'required connect diagnostic trace is unavailable' src/trace.c
require_text 'bpf_program__attach_tracepoint' src/trace_probe.c
require_text 'connect_diagnostics_metrics.sql' tools/diagnose_android_connect.py
require_text 'perfetto --query-raw | base64' tools/diagnose_android_connect.py
require_text 'toybox timeout 1 true >/dev/null 2>&1' \
	tools/diagnose_android_connect.py
require_text 'perfetto_no_active_sessions' tools/diagnose_android_connect.py
require_text 'global_trace_events_idle' tools/diagnose_android_connect.py
require_text 'trace_instances_idle' tools/diagnose_android_connect.py
require_text 'tcp_tx_kprobe_allowed' tools/diagnose_android_connect.py
require_text 'tcp_v4_rx_kprobe_allowed' tools/diagnose_android_connect.py
require_text 'tcp_v6_rx_kprobe_allowed' tools/diagnose_android_connect.py
require_text 'process_exit_ns' tools/perfetto_sql/connect_diagnostics_metrics.sql
require_text 'DEFINE_TP_SK(inet_sock_set_state' src/progs/core.c
require_text 'perfetto_export_event(data, cpu, size);' src/trace.c
require_text '\"type\":\"packet_event\"' src/perfetto_export.c
require_text '\"drop_reason\"' src/perfetto_export.c
require_text 'NATIVE_TRACK_CONNECT' src/perfetto_export.c
require_text 'native_connect_track' src/perfetto_export.c
require_text 'format_packet_flow_label(flow_id, pkt, flow_tag, sizeof(flow_tag));' \
	src/perfetto_export.c
require_text 'flow->display_index = ++tcp_flow_count;' src/perfetto_export.c
require_text 'flow->display_index = ++dns_flow_count;' src/perfetto_export.c
require_text 'flow->display_index = ++udp_flow_count;' src/perfetto_export.c
require_text 'native_annotation_string(&track_event, "stage", stage);' \
	src/perfetto_export.c
require_text 'native_event_correlation(&track_event, flow_id);' \
	src/perfetto_export.c
require_text 'native_event_flow(&track_event, id, terminal);' \
	src/perfetto_export.c
require_text 'socket_flow_link' src/perfetto_export.c
require_text 'native_thread_net_track' src/perfetto_export.c
require_text 'native_emit_interned_data' src/perfetto_export.c
require_text 'FUNC_TYPE_RX_HANDOFF' src/analysis.c
require_text 'native_event_flow(&event, flow->id, true);' \
	src/perfetto_export.c
require_text '\"flow_anchor\"' src/perfetto_export.c
require_text '"rx_read_start"' src/perfetto_export.c
require_text '"rx_read_end"' src/perfetto_export.c
require_text '"tx_write_start"' src/perfetto_export.c
require_text '"tx_write_end"' src/perfetto_export.c
require_text '"anettrace.rx.read"' src/perfetto_export.c
require_text '"anettrace.flow"' src/perfetto_export.c
require_text '\"byte_scope\":\"application_payload\"' src/perfetto_export.c
require_text 'flow->owner_valid ? flow->owner_tgid : 0' \
	src/perfetto_export.c
require_text '"idle_timeout"' src/perfetto_export.c
require_text 'flow->tx_bytes += bytes;' src/perfetto_export.c
require_text 'flow->rx_bytes += bytes;' src/perfetto_export.c
require_text 'static struct flow_state *flow_create' src/perfetto_export.c
require_text 'flow->closed = !incomplete && !strcmp(reason, "socket_destroy");' \
	src/perfetto_export.c
require_text 'ipv6_is_v4_mapped' src/perfetto_export.c
require_text 'pending_io_find_logical' src/perfetto_export.c
require_text '!strcmp(trace->name, "ip_output")' src/perfetto_export.c
require_text 'sock->proto_l3 != ETH_P_IP && sock->proto_l3 != ETH_P_IPV6' src/perfetto_export.c
require_text 'if ((args->pid || args->uid_enabled) && (icmp || !current_matches)' \
	src/progs/core.c
require_text '\"skb_id\":' src/perfetto_export.c
require_text 'native_annotation_string(&track_event, "ip_id",' src/perfetto_export.c
require_text 'native_annotation_string(&track_event, "dns_id",' \
	src/perfetto_export.c
require_text '",\"ip_id\":%u,\"ip_id_hex\":\"0x%04x\""' \
	src/perfetto_export.c
require_text '",\"dns_transaction_id\":%u,"' src/perfetto_export.c
require_text '\"ip_id_hex\":\"0x%04x\"' src/perfetto_export.c
require_text '\"dns_transaction_id_hex\":\"0x%04x\"' src/perfetto_export.c
require_text 'CLOCK_SNAPSHOT_INTERVAL_NS' src/perfetto_export.c
require_text 'perfetto_export_tick();' src/trace.c
require_text '.lname = "capture-trace"' src/anettrace.c
require_text '.lname = "ring-buffer"' src/anettrace.c
require_text '--ring-buffer requires --capture-trace' src/anettrace.c
require_text '--capture-trace and --trace are standalone; run them separately' \
	src/anettrace.c
require_text '.lname = "trace-detail"' src/anettrace.c
require_text '.lname = "connect-diagnostics"' src/anettrace.c
require_text '--trace-detail requires --capture-trace or --perfetto-events' \
	src/anettrace.c
require_text '--duration requires --capture-trace or --perfetto-events' \
	src/anettrace.c
require_text '.lname = "trace-profile"' src/anettrace.c
require_text 'trace_args->trace_profile = "oplus"' src/anettrace.c
require_text 'oplus_perfetto_config' src/trace_capture.c
require_text '/proc/oplus_scheduler/sched_assist/debug_enabled' src/trace_capture.c
require_text '/proc/oplus_scheduler/sched_assist/debug_enabled' \
	tools/capture_android_trace.py
require_text '.lname = "perfetto-config"' src/anettrace.c
require_text '--perfetto-config requires --capture-trace' src/anettrace.c
require_text '--perfetto-config and --trace-profile are mutually exclusive' \
	src/anettrace.c
require_text 'cannot read Perfetto config %s: %s' src/anettrace.c
require_text 'perfetto_config_write_custom' src/trace_capture.c
require_text '"system-trace-only"' src/anettrace.c
require_text 'trace_capture_wait_system(&system_capture_stop)' src/anettrace.c
require_text '"--system-trace-only"' tests/test_system_trace_only.py
require_text '.lname = "duration"' src/anettrace.c
require_text '.lname = "output"' src/anettrace.c
require_text 'perfetto_export_native_open' src/anettrace.c
require_text 'perfetto_export_native_open_ring' src/anettrace.c
require_text 'NATIVE_RING_MAX_BYTES' src/perfetto_export.c
require_text 'perfetto_window_save' src/trace_capture.c
require_text 'perfetto_copy_checked' src/trace_capture.c
require_text 'write_into_file: true' src/perfetto_config.h
require_text 'Trace.packet' src/perfetto_export.c
require_text 'trace_capture_finish' src/anettrace.c
require_text 'sched/sched_switch' src/trace_capture.c
require_text 'atrace_apps: \"*\"' src/trace_capture.c
require_text 'atrace_categories: \"binder_driver\"' src/trace_capture.c
require_text 'atrace_categories: \"ftrace_print\"' src/trace_capture.c
require_text 'ftrace_events: \"ftrace/print\"' src/trace_capture.c
require_text 'android.surfaceflinger.frametimeline' src/trace_capture.c
require_text 'android.statsd' src/trace_capture.c
require_text 'tcp_rcv_established' src/trace.c
require_text 'udp_recvmsg,udpv6_recvmsg' src/trace.c
require_text 'perfetto_compact_traces' src/trace.c
require_text 'perfetto_detailed_traces' src/trace.c
require_text 'trace_event_visible' src/perfetto_export.c
require_text 'event->pkt.proto_l4 == IPPROTO_UDP' src/trace.c
require_text 'event->pkt.proto_l4 == IPPROTO_TCP ||' src/trace.c
require_text 'return trace_ctx.args.connect_diagnostics;' src/trace.c
require_text 'perfetto_tags_traces' src/trace.c
require_text 'dev_hard_start_xmit' src/trace.c
require_text '"APP-RX"' src/trace.c
require_text 'args->trace_detail ? perfetto_detailed_traces' src/trace.c
require_text 'udp_send_skb:0' src/trace.yaml
require_text 'udp_v6_send_skb:0' src/trace.yaml
require_text 'tcp_sendmsg/0' src/trace.yaml
require_text 'udp_sendmsg/0' src/trace.yaml
require_text 'udpv6_sendmsg/0' src/trace.yaml
require_text 'Direct capture intentionally skips terminal packet analysis' \
	src/trace.c
require_text 'trace && trace_using_sk(trace)' src/analysis.c
require_text 'packet.timestamp_clock_id = CLOCK_MONOTONIC' \
	tools/anettrace_to_perfetto.py
require_text 'packet_record = self.chain_record(record)' \
	tools/anettrace_to_perfetto.py
require_text 'self.process_track(*owner) if owner else 0' \
	tools/anettrace_to_perfetto.py
require_text 'def thread_net_track' tools/anettrace_to_perfetto.py
require_text 'track_event.correlation_id = correlation_id' \
	tools/anettrace_to_perfetto.py
require_text 'track_event.flow_ids.append(linked_flow_id)' \
	tools/anettrace_to_perfetto.py
require_text 'def packet_flow_anchor' tools/anettrace_to_perfetto.py
require_text '--uid 0 is too broad for Perfetto capture' src/trace.c
require_text '--uid 0 alone is too broad; add --tid' \
	tools/capture_android_trace.py
require_text 'sched/sched_switch' tools/capture_android_trace.py
require_text 'sched/sched_waking' tools/capture_android_trace.py
require_text 'android.surfaceflinger.frametimeline' tools/capture_android_trace.py
require_text 'simpleperf' tools/capture_android_trace.py
require_text 'session-manifest.json' tools/capture_android_trace.py
require_text '/proc/{process.pid}/cmdline' tools/capture_android_trace.py
require_text 'ANETTRACE_READY_MARKER = "begin trace..."' \
	tools/capture_android_trace.py
require_text 'wait_remote_ready(' tools/capture_android_trace.py
require_text 'processes_verified' tools/capture_android_trace.py
require_text 'remote process or artifact cleanup could not be verified' \
	tools/capture_android_trace.py
require_text 'merge_trace_with_anettrace.py' tools/capture_android_trace.py
require_text 'clock_sync_failure_no_path' \
	tools/perfetto_sql/anettrace_integrity.sql
require_text 'raw_native_tracepacket_concat' \
	tools/merge_trace_with_anettrace.py
require_text 'capture_android_trace.py' tools/capture_android_perfetto.sh
require_text 'perfetto==0.57.2' tools/requirements-perfetto.txt
require_text 'jsonschema==4.23.0' tools/requirements-perfetto.txt
require_text 'anettrace-${{ steps.product.outputs.version }}-android-arm64-dual' \
	.github/workflows/build-android-arm64.yml
require_text 'anettrace.connect-diagnostics.v1' \
	schemas/connect-diagnostics-v1.schema.json
require_text 'connect_attempt_start' tools/connect_diagnostics.py
require_text 'runtime download is disabled' tools/diagnose_android_connect.py
require_text 'SOURCE_COMMIT' tools/diagnose_android_connect.py
require_text 'commit and rebuild first' tools/diagnose_android_connect.py
require_text 'SOURCE_COMMIT' script/package-connect-diagnostics-release.sh
require_text 'release packaging requires a clean tracked checkout' \
	script/package-connect-diagnostics-release.sh
require_text '--root-command' tools/diagnose_android_connect.py
require_text 'wrap_device_shell' tools/capture_android_trace.py
require_text '--recover-session' tools/diagnose_android_connect.py
require_text '--external-command' tools/diagnose_android_connect.py
require_text 'TCP_USER_TIMEOUT' tests/android/connect_workload.c
require_text 'timeout_no_response' tools/validate_android_connect.py
require_text 'default="2001:db8::1"' tools/validate_android_connect.py
require_text 'timeout_address = "2001:db8::1"' \
	tests/android/connect_workload.c
require_text 'release soak duration must be at least 1800 seconds' \
	tools/soak_android_connect.py
require_text 'stop_remote_workload' tools/validate_android_connect.py
require_text 'workload_cleanup_verified' tools/soak_android_connect.py
require_text 'traced_workload' tools/soak_android_connect.py
require_text 'workload completion count' tools/soak_android_connect.py
require_text 'resource_sampling' tools/capture_android_trace.py
require_text 'connect_diagnostics.sql' docs/connect-diagnostics.md
require_text 'CycloneDX' tools/generate_release_sbom.py
require_text 'commit must be a full lowercase Git object ID' \
	tools/generate_release_sbom.py
require_text 'commit ${expected_commit}' \
	script/verify-connect-diagnostics-release.sh
require_text 'gh release create "${GITHUB_REF_NAME}"' \
	.github/workflows/release.yml
require_text 'resuming immutable Draft Release' \
	.github/workflows/release.yml
require_text 'gh release download "${GITHUB_REF_NAME}"' \
	.github/workflows/release.yml
require_text 'gh release edit "${GITHUB_REF_NAME}"' \
	.github/workflows/release.yml
require_text '--draft=false' .github/workflows/release.yml
require_text '--latest' .github/workflows/release.yml
require_text 'uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683' \
	.github/workflows/release.yml

if [[ "${ANETTRACE_STATIC_ONLY:-0}" != 1 ]]; then
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_network_syscalls.py'
	python3 -m unittest tests.test_perfetto_order
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_flow_identity.py'
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_rx_capture.py'
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_icmp_capture.py'
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_trace_duration.py'
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_tcpdump.py'
	python3 -m unittest tests.test_capture_queue tests.test_capture_buffer
	python3 -m unittest tests.test_native_encoding
	python3 -m unittest tests.test_perfetto_stop_wait
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_wakeup_capture.py'
	python3 -m unittest discover -s "$ROOT/tests" -p 'test_rx_context.py'
fi

echo "source contracts: ok"
