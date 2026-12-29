"""Decode real native exporter helpers; no BPF or Android build is required."""
from pathlib import Path
import json
import importlib.util
import sys
import re
import struct
import subprocess
import tempfile
import unittest

from perfetto.protos.perfetto.trace.perfetto_trace_pb2 import Trace, TrackEvent

ROOT = Path(__file__).resolve().parents[1]


def function(source, name):
    match = re.search(r"^(?:static )?[^\n]*\b" + name + r"\([^;]*?\n\{", source, re.M)
    if not match:
        raise AssertionError("Missing source function: " + name)
    end = source.index("{", match.start()) + 1
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def declaration(source, name):
    start = source.index(name + " {")
    return source[start:source.index("\n};", start) + 3] + "\n"


class NativeGraphTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / "src/perfetto_export.c").read_text()
        cls.tmp = tempfile.TemporaryDirectory(prefix="anettrace-native-graph-")
        base = Path(cls.tmp.name)
        prelude = r'''
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned long long u64;
typedef long long s64;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint16_t u16;
typedef uint8_t u8;
typedef uint64_t __u64;
/* Linux netinet/tcp.h declares these as enum values, not macros. */
#ifndef __linux__
enum { TCP_ESTABLISHED=1, TCP_SYN_SENT, TCP_SYN_RECV, TCP_FIN_WAIT1,
    TCP_FIN_WAIT2, TCP_TIME_WAIT, TCP_CLOSE, TCP_CLOSE_WAIT, TCP_LAST_ACK,
    TCP_LISTEN, TCP_CLOSING };
#endif
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define PERFETTO_SCHEMA "anettrace.perfetto.v1"
#define TRACE_CFREE 1
#define TRACE_HAS_ANALYZER(t, a) 0
#include "src/progs/shared.h"
typedef struct { const char *name; unsigned status; } trace_t;
static FILE *native_file, *export_file;
static u64 export_salt = 123;
static struct { struct { bool trace_detail, trace_tags, socket_overview, connect_diagnostics; } args; } trace_ctx;
static char *get_drop_reason(int index) { (void)index; return NULL; }
'''
        structures = "".join(declaration(source, name) for name in (
            "enum native_track_kind", "struct native_track", "struct proto_buffer",
            "struct pending_io", "struct flow_state"))
        intern_start = source.index("static const char *const native_interned_categories[] = {")
        intern_end = source.index("static void native_emit_interned_data(void)\n{")
        structures += source[intern_start:intern_end]
        protos = source[source.index("static void proto_free("):
                        source.index("static void native_packet_queue_free(")]
        primitives = "".join(function(source, name) for name in (
            "hash_bytes", "object_id", "native_uuid", "socket_instance_id",
            "packet_id", "direction_name", "json_escape", "ipv6_is_v4_mapped",
            "packet_addresses", "socket_addresses", "format_tcp_flags",
            "format_endpoint", "format_errno_short", "format_drop_reason",
            "native_event_start", "native_event_flow", "native_event_correlation"))
        annotations = source[source.index("static void native_annotation_string("):
                             source.index("static void native_event_write(")]
        stubs = r'''
static struct native_track thread_track = {.uuid=100};
static struct native_track socket_track = {.uuid=200};
static struct flow_state flow = {.id=500, .active=true, .protocol=IPPROTO_TCP,
    .display_index=1, .owner_tid=7, .owner_tgid=6};
static struct pending_io pending_ios[1];
static size_t pending_io_count;
static struct { network_syscall_event_t event; u64 flow_id; bool active; }
    pending_syscalls[1];
static size_t pending_syscall_count;
static u64 native_ring_window_ns, native_ring_latest_ns;
static trace_t receive = {.name="tcp_recvmsg"};
static struct native_track *native_global_track(void) {
    static struct native_track metadata = {.uuid=300};
    return &metadata;
}
static struct native_track *native_thread_track(u32 p,u32 t,const char *s) { return &thread_track; }
static struct native_track *native_thread_net_track(u32 p,u32 t,const char *s) { return &thread_track; }
static struct native_track *native_socket_track(u64 id,u32 p,const char *s) { return &socket_track; }
static struct native_track *native_find_track(u64 id) { return &thread_track; }
static struct native_track *native_add_track(u64 a,u64 b,enum native_track_kind k) { return &thread_track; }
static void native_descriptor(u64 a,const char *s,u64 b,enum native_track_kind k,u32 p,u32 t) {}
static struct flow_state *flow_find_any(u64 id) { return id == flow.id ? &flow : NULL; }
static struct flow_state *flow_find(u64 id) { return flow_find_any(id); }
static struct flow_state *flow_find_by_socket(u64 id,u8 p) { return id == flow.socket_id ? &flow : NULL; }
static u64 detail_flow_id(const detail_event_t *d,bool s) {
    return d->pkt.proto_l4 == IPPROTO_ICMP || d->pkt.proto_l4 == IPPROTO_ICMPV6 ? 0 : flow.id;
}
static const char *trace_event_name(const trace_t *t,const void *e) { return t->name; }
static trace_t *get_trace(u16 index) { return &receive; }
static void native_event_write(u64 ts, struct proto_buffer *e) {
    u32 size = (u32)e->size;
    fwrite(&size, sizeof(size), 1, native_file);
    fwrite(&ts, sizeof(ts), 1, native_file);
    fwrite(e->data, e->size, 1, native_file);
}
/* This harness isolates packet/link formatting; bounded overview buffering
 * and its real TracePacket output are exercised in test_socket_overview_native. */
static void native_packet_overview_observe(const detail_event_t *detail) {}
static void native_packet_overview_queue(const detail_event_t *detail, u64 flow_id,
    u64 thread_uuid, const char *name, struct proto_buffer *event,
    size_t annotation_offset, size_t annotation_size) {
    native_event_write(detail->pkt.ts, event);
}
'''
        helpers = "".join(function(source, name) for name in (
            "packet_is_icmp", "packet_is_icmp_echo",
            "flow_label_prefix", "format_flow_label", "format_known_flow_label",
            "format_packet_flow_label", "flow_protocol_name", "packet_submission_ids",
            "flow_packet_anchor", "packet_trace_terminal", "trace_is_rx_copy",
            "flow_link_socket", "pending_io_emit_start",
            "pending_io_finish", "export_packet_io_link", "native_export_ingress",
            "native_export_packet_event",
            "export_packet_event", "export_rx_handoff", "tcp_state_name",
            "socket_trace_terminal", "native_slice", "native_close_socket_state",
            "native_close_socket", "native_socket_snapshot", "export_socket_snapshot",
            "native_export_socket_state", "native_export_socket_event",
            "native_export_socket_create", "export_socket_event", "network_wakeup_status",
            "network_waking_context", "export_syscall_wakeup", "native_syscall_wakeup",
            "export_network_syscall"))
        body = r'''
int main(int argc, char **argv) {
    native_file=fopen(argv[1],"wb"); export_file=fopen(argv[2],"w");
    if (!native_file || !export_file) return 1;
    if (argc > 3 && !strcmp(argv[3], "tags")) {
        trace_ctx.args.trace_tags=true;
        detail_event_t created={.key=90,.key_generation=1,.tgid=6,.tid=7};
        created.ske.ts=95;
        native_export_socket_create(&created,90,0);
    } else {
        trace_ctx.args.trace_detail=true;
    }
    detail_event_t packet = {.key=99,.key_generation=1,.tid=7,.tgid=6,
        .owner_socket_key=90,.owner_socket_generation=1,.owner_evidence=2,
        .io_role=1,.io_tid=7,.io_tgid=6,.io_start_ts=100,.syscall_start_ts=90,
        .direction=PACKET_DIRECTION_TX};
    packet.pkt.proto_l3=ETH_P_IP; packet.pkt.proto_l4=IPPROTO_TCP;
    packet.pkt.ts=110; packet.pkt.l4.min.sport=htons(45000); packet.pkt.l4.min.dport=htons(443);
    packet.pkt.ip_id_valid=true; packet.pkt.l3.ipv4.id=4660;
    if (argc > 3 && !strcmp(argv[3], "ingress")) {
        trace_t copy={.name="skb_copy_datagram_iter"};
        trace_ctx.args.trace_detail=false;
        packet.direction=PACKET_DIRECTION_RX;
        packet.io_role=2; packet.ingress_age_ns=30; packet.ingress_cpu=3;
        native_export_packet_event(&packet,&copy,2,sizeof(packet));
        fclose(native_file); fclose(export_file);
        return 0;
    }
    flow.socket_id=socket_instance_id(90,1);
    flow_link_socket(&flow,95);
    flow_link_socket(&flow,96); /* Repeated association is not another edge. */
    struct pending_io io = {.active=true,.tx=true,.tid=7,.tgid=6,.protocol=IPPROTO_TCP,
        .start_ts=100,.syscall_start_ts=90,.socket_id=flow.socket_id,.flow_id=500,
        .io_id=native_uuid("io-call",((u64)6<<32)|7,100),.native_track_uuid=100};
    /* Early submission has no usable tuple. It must not poison the later
     * real packet association, while two real destinations remain ambiguous. */
    FILE *saved_native=native_file, *saved_json=export_file;
    native_file=NULL; export_file=NULL;
    pending_ios[0]=io; pending_ios[0].flow_id=0; pending_io_count=1;
    export_packet_io_link(&packet,NULL);
    export_packet_io_link(&packet,&flow);
    assert(pending_ios[0].flow_id==flow.id && !pending_ios[0].flow_ambiguous);
    struct flow_state second=flow; second.id=501;
    export_packet_io_link(&packet,&second);
    assert(!pending_ios[0].flow_id && pending_ios[0].flow_ambiguous);
    pending_io_count=0; native_file=saved_native; export_file=saved_json;
    trace_t send = {.name="tcp_sendmsg"}, stage = {.name="ip_output"};
    pending_io_emit_start(&io,&send,&flow);
    export_packet_io_link(&packet,&flow);
    native_export_packet_event(&packet,&stage,0,sizeof(packet)); export_packet_event(&packet,&stage,0,sizeof(packet));
    pending_io_finish(&io,120,64,false);
    /* The original call has returned. BPF carries only observed submission
     * provenance for the same skb generation; no second call link is emitted. */
    packet.io_role=4; packet.tid=77; packet.tgid=77; packet.pkt.ts=150;
    stage.name="dev_hard_start_xmit";
    export_packet_io_link(&packet,&flow);
    native_export_packet_event(&packet,&stage,0,sizeof(packet)); export_packet_event(&packet,&stage,0,sizeof(packet));
    /* A different skb in the same connection must not share packet arrows. */
    packet.key=100; packet.io_role=0; packet.io_start_ts=0; packet.syscall_start_ts=0;
    packet.io_multiple=1; packet.pkt.ts=160;
    native_export_packet_event(&packet,&stage,0,sizeof(packet)); export_packet_event(&packet,&stage,0,sizeof(packet));
    rx_handoff_event_t ready={.kind=RX_HANDOFF_READY,.ts=170,.socket_key=90,
        .socket_generation=1,.tid=77,.tgid=77};
    export_rx_handoff(&ready,0);
    /* ICMP packets carry header metadata and skb identity without a transport flow. */
    for (int v6=0; v6<2; v6++) {
        detail_event_t icmp = {.key=200+v6*10,.key_generation=1,.tid=77,.tgid=77,
            .direction=PACKET_DIRECTION_TX};
        icmp.pkt.proto_l3=v6 ? ETH_P_IPV6 : ETH_P_IP;
        icmp.pkt.proto_l4=v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
        icmp.pkt.ts=200+v6*100;
        icmp.pkt.l4.icmp.type=v6 ? 128 : 8;
        icmp.pkt.l4.icmp.id=htons(1234); icmp.pkt.l4.icmp.seq=htons(7);
        stage.name=v6 ? "ip6_output" : "ip_output";
        native_export_packet_event(&icmp,&stage,0,sizeof(icmp)); export_packet_event(&icmp,&stage,0,sizeof(icmp));
        icmp.pkt.ts++; stage.name="dev_hard_start_xmit";
        native_export_packet_event(&icmp,&stage,0,sizeof(icmp)); export_packet_event(&icmp,&stage,0,sizeof(icmp));
        icmp.key++; icmp.pkt.ts++; icmp.direction=PACKET_DIRECTION_RX;
        icmp.pkt.l4.icmp.type=v6 ? 129 : 0;
        stage.name=v6 ? "icmpv6_rcv" : "icmp_rcv";
        native_export_packet_event(&icmp,&stage,0,sizeof(icmp)); export_packet_event(&icmp,&stage,0,sizeof(icmp));
        /* Error headers reuse the bytes that echo uses for id/sequence. */
        icmp.key++; icmp.pkt.ts++; icmp.pkt.l4.icmp.type=v6 ? 1 : 3;
        icmp.pkt.l4.icmp.code=1;
        native_export_packet_event(&icmp,&stage,0,sizeof(icmp)); export_packet_event(&icmp,&stage,0,sizeof(icmp));
    }
    for (int udp=0; udp<2; udp++) {
        detail_event_t socket = {.key=300+udp,.key_generation=1,.tid=7,.tgid=6};
        socket.ske.proto_l4=udp ? IPPROTO_UDP : IPPROTO_TCP;
        socket.ske.ts=400+udp; socket.ske.state=1;
        socket.ske.wqlen=0; socket.ske.rqlen=3;
        /* Deliberately poison the union: UDP must never export TCP-only fields. */
        socket.ske.l4.tcp.packets_out=5; socket.ske.l4.tcp.retrans_out=2;
        socket.ske.l4.tcp.snd_una=4294967290U;
        trace_t trace={.name=udp ? "udp_lib_get_port" : "tcp_ack"};
        native_export_socket_event(&socket,&trace,2,sizeof(socket)); export_socket_event(&socket,&trace,2,sizeof(socket));
    }
    for (int valid=0; valid<3; valid++) {
        detail_qdisc_event_t qdisc={};
        qdisc.event.key=400+valid; qdisc.event.key_generation=1;
        qdisc.event.pkt.ts=500+valid; qdisc.event.pkt.proto_l4=IPPROTO_UDP;
        qdisc.qlen=0; qdisc.state=2; qdisc.flags=8; qdisc.last_update=17;
        qdisc.last_update_valid=valid == 1;
        trace_t trace={.name="qdisc_enqueue"};
        u32 size=valid == 2 ? sizeof(detail_event_t) : sizeof(qdisc);
        native_export_packet_event(&qdisc.event,&trace,2,size); export_packet_event(&qdisc.event,&trace,2,size);
    }
    for (int status=0; status<6; status++) {
        network_syscall_event_t call={.kind=NETWORK_SYS_SENDTO,.start_ts=600+status*100,
            .ts=610+status*100,.tid=7,.tgid=6,.wakeup_status=status>3 ? 2 : status,
            .waking_ts=500,.wakeup_ts=510,.run_start_ts=520,.run_cpu=3,.waking_cpu=2,
            .waker_tid=10,.waker_tgid=9,.waker_start_time=123,
            .waking_context=status==5 ? 0 : status==4 ? 3 : 1,
            .waking_preempt_count=status==4 ? 256 : 2};
        strcpy(call.waker_task,"worker");
        export_network_syscall(&call,0,false);
    }
    if (trace_ctx.args.trace_tags) {
        detail_event_t rx = {.key=990,.key_generation=1,.io_tid=7,.io_tgid=6,
            .io_start_ts=1500,.syscall_start_ts=1400,.io_role=2,.direction=PACKET_DIRECTION_RX};
        rx.pkt.proto_l4=IPPROTO_UDP; rx.pkt.ts=2000;
        export_packet_io_link(&rx,NULL);    /* peek copy */
        rx.io_start_ts++; rx.syscall_start_ts++; rx.pkt.ts+=2000000000ULL;
        rx.io_role=3; export_packet_io_link(&rx,NULL);  /* later receive on the same skb */
        rx.pkt.proto_l4=IPPROTO_TCP; export_packet_io_link(&rx,NULL);
        rx.pkt.proto_l4=IPPROTO_UDP; rx.key_generation=0; export_packet_io_link(&rx,NULL);
        rx.key_generation=1; rx.syscall_start_ts=0; export_packet_io_link(&rx,NULL);
        rx.syscall_start_ts=1400; rx.io_multiple=1; export_packet_io_link(&rx,NULL);
    }
    fclose(native_file); fclose(export_file);
    return 0;
}
'''
        cfile, binary = base / "graph.c", base / "graph"
        cfile.write_text(prelude + structures + protos + primitives + annotations + stubs + helpers + body)
        result = subprocess.run(["cc", "-std=gnu11", "-Wall", "-Werror",
                                 "-Wno-unused-function", "-Wno-unused-variable",
                                 "-I", str(ROOT), str(cfile), "-o", str(binary)],
                                text=True, capture_output=True)
        if result.returncode:
            raise AssertionError(result.stderr)
        native, jsonl = base / "native.bin", base / "events.jsonl"
        cls.base, cls.binary = base, binary
        subprocess.run([str(binary), str(native), str(jsonl)], check=True)
        cls.records = [json.loads(line) for line in jsonl.read_text().splitlines()]
        raw = native.read_bytes()
        cls.events = []
        while raw:
            length, timestamp = struct.unpack_from("=IQ", raw)
            event = TrackEvent()
            event.ParseFromString(raw[12:12 + length])
            cls.events.append((timestamp, event))
            raw = raw[12 + length:]

        cls.cat_names = re.findall(r'"([^"]+)"', source[
            source.index("native_interned_categories[] = {"):
            source.index("};", source.index("native_interned_categories[] = {"))])
        cls.ann_names = re.findall(r'"([^"]+)"', source[
            source.index("native_interned_annotations[] = {"):
            source.index("};", source.index("native_interned_annotations[] = {"))])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def cats(cls, event):
        return list(event.categories) + [cls.cat_names[i - 1] for i in event.category_iids if 0 < i <= len(cls.cat_names)]

    @classmethod
    def args(cls, event):
        return {(a.name or cls.ann_names[a.name_iid - 1]): a.string_value for a in event.debug_annotations}

    def events_in(self, category, protocol=None):
        result = []
        for ts, event in self.events:
            if category not in self.cats(event):
                continue
            if protocol is not None:
                a = self.args(event)
                if protocol == 6 and "seq" not in a:
                    continue
                if protocol == 1 and a.get("flow") != "icmp":
                    continue
                if protocol == 58 and a.get("flow") != "icmpv6":
                    continue
            result.append((ts, event))
        return result

    def test_ingress_retains_kernel_timestamp_and_cpu_without_borrowing_the_reader(self):
        native, jsonl = self.base / "ingress.bin", self.base / "ingress.jsonl"
        subprocess.run([str(self.binary), str(native), str(jsonl), "ingress"], check=True)
        raw = native.read_bytes()
        length, ts = struct.unpack_from("=IQ", raw)
        ingress = TrackEvent.FromString(raw[12:12 + length])
        raw = raw[12 + length:]
        size, app_ts = struct.unpack_from("=IQ", raw)
        app = TrackEvent.FromString(raw[12:])
        self.assertEqual(len(raw), 12 + size)
        self.assertEqual((ts, app_ts), (80, 110))
        self.assertEqual(ingress.track_uuid, 300)
        self.assertNotEqual(ingress.track_uuid, app.track_uuid)
        self.assertIn("netif_receive_skb", ingress.name)
        self.assertEqual(self.args(ingress)["stage"], "netif_receive_skb")
        self.assertEqual(self.args(ingress)["pkt"], self.args(app)["pkt"])
        self.assertFalse({"sock", "tid", "call", "task", "owner_tid"} & self.args(ingress).keys())
        self.assertEqual(self.args(ingress)["cpu"], "3")

    def test_native_tags_emit_compact_packets_without_arrows_or_glue(self):
        native, jsonl = self.base / "tags.bin", self.base / "tags.jsonl"
        subprocess.run([str(self.binary), str(native), str(jsonl), "tags"], check=True)
        events, raw = [], native.read_bytes()
        while raw:
            length, timestamp = struct.unpack_from("=IQ", raw)
            event = TrackEvent()
            event.ParseFromString(raw[12:12 + length])
            events.append((timestamp, event))
            raw = raw[12 + length:]
        self.assertTrue(all(not e.flow_ids and not e.terminating_flow_ids for _, e in events))
        self.assertTrue(all(c in ("anettrace.packet", "anettrace.syscall")
                            for _, e in events for c in self.cats(e)))
        self.assertFalse([e for _, e in events if "anettrace.io.link" in self.cats(e)])
        self.assertFalse([e for _, e in events if "anettrace.socket" in self.cats(e)])
        packet = next(e for _, e in events if "anettrace.packet" in self.cats(e))
        expected = self.args(self.events_in("anettrace.packet", protocol=6)[0][1])
        actual = self.args(packet)
        for key in ("pkt", "sock", "flow", "call", "ip_id", "seq", "ack", "flags", "src", "dst"):
            self.assertEqual(actual[key], expected[key], key)
        for verbose_key in ("skb_id", "flow_id", "io_id", "owner_valid", "netns", "mark"):
            self.assertNotIn(verbose_key, actual)

    def test_socket_snapshots_preserve_zeros_and_omit_inapplicable_tcp_fields(self):
        records = [r for r in self.records if r["type"] == "socket_event"]
        events = [self.args(e) for _, e in self.events_in("anettrace.socket")
                  if e.type == TrackEvent.TYPE_INSTANT]
        self.assertEqual(len(records), 2)
        for record, args, protocol in zip(records, events, (6, 17)):
            expected = {"proto_l4": protocol, "state": 1, "wqlen": 0, "rqlen": 3}
            if protocol == 6:
                expected.update(packets_out=5, retrans_out=2, snd_una=4294967290)
                self.assertEqual(record["state_name"], "ESTABLISHED")
            else:
                for field in ("packets_out", "retrans_out", "snd_una", "state_name"):
                    self.assertNotIn(field, record)
                    self.assertNotIn(field, args)
            for field, value in expected.items():
                self.assertEqual(record[field], value)
                self.assertEqual(args[field], str(value))
            for field in ("ca_state", "timer_out", "timer_pending"):
                self.assertNotIn(field, record)
                self.assertNotIn(field, args)

    def test_qdisc_snapshots_preserve_queue_and_device_state(self):
        records = [r for r in self.records if r.get("stage") == "qdisc_enqueue"]
        events = [self.args(e) for _, e in self.events_in("anettrace.packet")
                  if self.args(e).get("stage") == "qdisc_enqueue"]
        self.assertEqual(len(records), 3)
        for record, args in zip(records[:2], events[:2]):
            for field, value in (("qdisc_qlen", 0), ("netdev_queue_state", 2), ("qdisc_flags", 8)):
                self.assertEqual(record[field], value)
                self.assertEqual(args[field], str(value))
        self.assertNotIn("qdisc_last_update_jiffies", records[0])
        self.assertNotIn("qdisc_last_update_jiffies", events[0])
        self.assertEqual(records[1]["qdisc_last_update_jiffies"], 17)
        self.assertEqual(events[1]["qdisc_last_update_jiffies"], "17")
        for field in ("qdisc_qlen", "netdev_queue_state", "qdisc_flags", "qdisc_last_update_jiffies"):
            self.assertNotIn(field, records[2])
            self.assertNotIn(field, events[2])
        for record in self.records:
            if record.get("stage") != "qdisc_enqueue":
                self.assertNotIn("qdisc_qlen", record)

    def test_converter_keeps_the_same_socket_and_queue_snapshot_values(self):
        spec = importlib.util.spec_from_file_location("snapshot_converter", ROOT / "tools/anettrace_to_perfetto.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        trace = Trace()
        records = [dict(type="clock_snapshot", monotonic_ns=1, boottime_ns=1, realtime_ns=1, trace_mode="detail")] + self.records
        trace.ParseFromString(module.PerfettoExporter(records, trace_detail=True).serialize())
        converted = {(packet.timestamp, packet.track_event.categories[0]): {a.name: a.string_value for a in packet.track_event.debug_annotations}
                     for packet in trace.packet if packet.HasField("track_event")
                     and packet.track_event.type == TrackEvent.TYPE_INSTANT}
        for ts, event in self.events:
            args = self.args(event)
            if "wqlen" not in args and "qdisc_qlen" not in args:
                continue
            with self.subTest(timestamp=ts):
                actual = converted[(ts, self.cats(event)[0])]
                for field in ("proto_l4", "state", "state_name", "wqlen", "rqlen", "packets_out",
                              "retrans_out", "snd_una", "netdev_queue_state", "qdisc_flags",
                              "qdisc_last_update_jiffies"):
                    self.assertEqual(actual.get(field), args.get(field), field)

    def test_syscall_wakeup_metadata_is_explicit_about_missing_and_irq_context(self):
        records = [r for r in self.records if r["type"] == "network_syscall"]
        events = [self.args(e) for _, e in self.events_in("anettrace.syscall")
                  if e.type == TrackEvent.TYPE_SLICE_BEGIN]
        self.assertEqual(len(records), 6)
        for index, (record, args) in enumerate(zip(records, events)):
            expected = (None, "unknown", "observed", "run_without_observed_wake", "observed", "observed")[index]
            self.assertEqual(record.get("wakeup_status"), expected)
            self.assertEqual(args.get("wakeup_status"), expected)
            for field in ("waking_ts_ns", "wakeup_ts_ns", "run_start_ts_ns", "waking_cpu", "run_cpu",
                          "waker_tid", "waker_tgid", "waker_task", "waker_start_time_ns", "waking_context", "waking_preempt_count"):
                if field in record:
                    self.assertEqual(args[field], str(record[field]))
                else:
                    self.assertNotIn(field, args)

    def test_packet_chains_have_readable_names_and_never_join_different_skbs(self):
        packets = self.events_in("anettrace.packet", protocol=6)
        self.assertEqual(len(packets), 3)
        first, later, other = [event for _, event in packets]
        self.assertTrue(first.name.startswith("tcp-1 · ip_output"))
        self.assertTrue(later.name.startswith("tcp-1 · dev_hard_start_xmit"))
        self.assertEqual(list(first.flow_ids), list(later.flow_ids))
        self.assertNotEqual(list(first.flow_ids), list(other.flow_ids))
        for _, event in packets:
            args = self.args(event)
            self.assertEqual(event.correlation_id, 500)
            self.assertNotIn(500, event.flow_ids)
            self.assertEqual(args["flow"], "tcp-1")
            self.assertIn("sock", args)

    def test_async_transmit_keeps_observed_call_without_glue_triangles(self):
        packets = [self.args(e) for _, e in self.events_in("anettrace.packet", protocol=6)]
        self.assertEqual(packets[0]["call"], packets[1]["call"])
        self.assertNotEqual(packets[1]["call"], "0000000000000000")
        self.assertEqual(len(self.events_in("anettrace.io.link")), 0)
        self.assertEqual(len(self.events_in("anettrace.socket.flow")), 0)
        self.assertEqual(len(self.events_in("anettrace.socket.io")), 0)
        self.assertEqual(len(self.events_in("anettrace.io.complete")), 0)
        self.assertEqual(len(self.events_in("anettrace.syscall.complete")), 0)
        self.assertNotIn("call", packets[2])

    def test_readiness_is_compact_and_does_not_claim_a_packet_or_wake_target(self):
        ready = self.events_in("anettrace.rx.handoff")[0][1]
        args = self.args(ready)
        self.assertEqual(ready.name, "RDY tcp-1")
        self.assertNotIn("pkt", args)
        self.assertNotIn("wake_tid", args)
        self.assertIn("sock", args)

    def test_native_json_identity_and_final_association_agree(self):
        json_packets = [r for r in self.records if r["type"] == "packet_event"]
        native_packets = [self.args(e) for _, e in self.events_in("anettrace.packet")]
        for record, args in zip(json_packets, native_packets):
            self.assertEqual(record["packet_id"], args["pkt"])
            self.assertEqual(record["flow_tag"], args["flow"])
            if record["socket_id"].strip("0"):
                self.assertEqual(record["socket_id"], args["sock"])
            if record["call_id"].strip("0"):
                self.assertEqual(record["call_id"], args["call"])

    def test_icmp_native_and_json_metadata_do_not_invent_ports_or_connections(self):
        for protocol, label, request, reply, error in (
                (1, "icmp", 8, 0, 3), (58, "icmpv6", 128, 129, 1)):
            with self.subTest(protocol=protocol):
                native = self.events_in("anettrace.packet", protocol=protocol)
                records = [r for r in self.records if r.get("proto_l4") == protocol]
                self.assertEqual(len(native), 4)
                self.assertEqual(len(records), 4)
                for (_, event), record, kind in zip(native, records, (request, request, reply, error)):
                    args = self.args(event)
                    self.assertEqual(args["flow"], label)
                    self.assertFalse(event.correlation_id)
                    self.assertEqual(record["flow_id"], "0000000000000000")
                    self.assertFalse(record["flow_anchor"])
                    for key in ("seq", "flags", "dns_id"):
                        self.assertNotIn(key, args)
                    self.assertEqual(record["icmp_type"], kind)
                    self.assertEqual(record["icmp_code"], 1 if kind == error else 0)
                    self.assertIn(f"type={kind}", args["icmp"])
                    if kind == error:
                        self.assertNotIn("id=", args["icmp"])
                        self.assertNotIn("icmp_id", record)
                    else:
                        self.assertEqual(record["icmp_id"], 1234)
                        self.assertEqual(record["icmp_seq"], 7)
                        self.assertIn("id=1234 seq=7", args["icmp"])
                self.assertEqual(list(native[0][1].flow_ids), list(native[1][1].flow_ids))
                self.assertNotEqual(list(native[0][1].flow_ids), list(native[2][1].flow_ids))


if __name__ == "__main__":
    unittest.main()
