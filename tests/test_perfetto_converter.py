#!/usr/bin/env python3
"""Contract test for Anettrace JSONL to Perfetto conversion."""

from __future__ import annotations

import copy
import importlib.util
import sys
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from perfetto.protos.perfetto.trace.perfetto_trace_pb2 import Trace, TrackEvent
from perfetto.trace_processor import TraceProcessor

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "anettrace_to_perfetto.py"
SPEC = importlib.util.spec_from_file_location("anettrace_to_perfetto", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class PerfettoConverterTest(unittest.TestCase):
    def test_standalone_cpu_frequencies_survive_all_network_modes(self) -> None:
        clock = self.chain_records()[0]
        sample = dict(type="cpu_frequency", ts_ns=1_000_001_000,
                      cpufreq_khz=[500000, 1200000, 2100000])
        for options in ({}, {"trace_tags": True}, {"trace_detail": True}):
            with self.subTest(options=options):
                trace = Trace.FromString(MODULE.PerfettoExporter([clock, sample], **options).serialize())
                packet, = [p for p in trace.packet if p.HasField("sys_stats")]
                self.assertEqual(packet.timestamp_clock_id, MODULE.CLOCK_MONOTONIC)
                self.assertEqual(packet.timestamp, sample["ts_ns"])
                self.assertEqual(list(packet.sys_stats.cpufreq_khz), sample["cpufreq_khz"])

    def test_trace_tags_keeps_packet_details_and_socket_creation_without_arrows(self) -> None:
        records = self.chain_records()
        records[0]["trace_tags"] = True
        packet = next(r for r in records if r["type"] == "packet_event")
        packet.update(ip_id=4660, ip_id_hex="0x1234", skb_id="7001", io_id="5001",
                      call_id="6001", saddr="10.0.0.1", daddr="10.0.0.2",
                      sport=443, dport=40000, ifindex=3, netns=42, mark=7)
        # Detailed intermediate stages remain in the source JSONL, but do not
        # become visible tags. Direct socket evidence can arrive later.
        records.insert(-1, dict(packet, ts_ns=packet["ts_ns"] + 1,
                                stage="ip_rcv", flow_anchor=False))
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records).serialize())
        events = [p.track_event for p in trace.packet if p.HasField("track_event")]
        self.assertTrue(all(not e.flow_ids and not e.terminating_flow_ids for e in events))
        categories = {c for e in events for c in e.categories}
        self.assertLessEqual(categories, {"anettrace.packet", "anettrace.syscall",
                                          "anettrace.metadata"})
        self.assertNotIn("sock alloc", {e.name for e in events})
        self.assertNotIn("socket lifetime", {e.name for e in events})
        packets = [e for e in events if "anettrace.packet" in e.categories]
        self.assertEqual(len(packets), 4)
        args = {a.name: a.string_value for a in packets[0].debug_annotations}
        self.assertEqual(args["pkt"], str(packet["packet_id"]))
        self.assertEqual(args["call"], "6001")
        self.assertEqual(args["ip_id"], "0x1234")
        self.assertEqual(args["src"], "10.0.0.1:443")
        self.assertEqual(args["dst"], "10.0.0.2:40000")
        self.assertEqual(args["sock"], "0000000000001001")
        self.assertIn("anettrace.syscall", categories)

    def test_trace_tags_udp_read_evidence_is_per_observation(self) -> None:
        records = self.chain_records()
        # Glue packet_io_link events do not emit separate triangles; APP-RX
        # packet events carry packet->call linkage directly without arrows.
        trace = Trace.FromString(MODULE.PerfettoExporter(records, trace_tags=True).serialize())
        links = [p.track_event for p in trace.packet if "anettrace.io.link" in p.track_event.categories]
        self.assertEqual(links, [])
        app_rx = [p.track_event for p in trace.packet
                  if p.HasField("track_event") and p.track_event.name.startswith("APP-RX")]
        self.assertEqual(len(app_rx), 1)
        args = {a.name: a.string_value for a in app_rx[0].debug_annotations}
        self.assertEqual((args["pkt"], args["call"], args["copy"]), ("3001", "6001", "512"))
        self.assertFalse(app_rx[0].flow_ids or app_rx[0].terminating_flow_ids)

    def socket_overview_records(self) -> list[dict]:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        packets = [
            dict(packet_id="3001", flow_id="2001", stage="ip_rcv", direction="rx"),
            dict(packet_id="3001", flow_id="2001", stage="tcp_v4_rcv", direction="rx"),
            dict(packet_id="3002", flow_id="0", stage="ip_output", direction="tx", tid=70, tgid=60),
            dict(packet_id="3003", flow_id="0", stage="kfree_skb", direction="unknown",
                 owner_socket_id="1001", dropped=True, terminal=True),
            dict(packet_id="3004", flow_id="2001", stage="ip_output", direction="tx",
                 socket_id="1002"),
        ]
        records = [clock]
        for index, packet in enumerate(packets):
            records.append(dict(dict(type="packet_event", ts_ns=start + index,
                                     tid=0, tgid=0, task="swapper/0", proto_l4=6), **packet))
        # Ownership and relationship evidence can arrive after an early packet.
        records += [
            dict(type="socket_create", ts_ns=start + 10, start_ts_ns=start - 10,
                 socket_id="0000000000001001", tid=70, tgid=60, task="app"),
            dict(type="socket_create", ts_ns=start + 11, start_ts_ns=start - 10,
                 socket_id="1002", tid=90, tgid=90, task="other-app"),
            dict(type="socket_flow_link", ts_ns=start + 12, socket_id="1001",
                 flow_id="2001", flow_tag="tcp-1"),
            dict(type="packet_io_link", ts_ns=start + 13, socket_id="1001",
                 packet_id="3002", flow_id="0", io_id="0", call_id="0", direction="tx"),
        ]
        return records

    def test_socket_overview_preserves_sources_and_uses_only_explicit_id_evidence(self) -> None:
        records = self.socket_overview_records()
        # The last direct observation takes precedence for its event, but does
        # not allow that ambiguous flow to assign the first two packets.
        records[5]["flow_id"] = "0"
        # Mirror tracks are OFF by default.
        default_trace = Trace()
        default_trace.ParseFromString(MODULE.PerfettoExporter(records).serialize())
        self.assertFalse([p for p in default_trace.packet if p.HasField("track_event")
                          and "anettrace.socket.packet" in p.track_event.categories])

        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, socket_overview=True).serialize())
        originals = [p for p in trace.packet if p.HasField("track_event")
                     and any(c in p.track_event.categories
                             for c in ("anettrace.packet", "anettrace.packet.drop"))]
        mirrors = [p for p in trace.packet if p.HasField("track_event")
                   and "anettrace.socket.packet" in p.track_event.categories]
        self.assertEqual(len(originals), 5)
        self.assertEqual(len(mirrors), 5)
        descriptors = {p.track_descriptor.uuid: p.track_descriptor for p in trace.packet
                       if p.HasField("track_descriptor")}
        navigation_ids = set()
        for source, mirror, record in zip(originals, mirrors, records[1:6]):
            original, event = source.track_event, mirror.track_event
            args = {a.name: a.string_value for a in event.debug_annotations}
            self.assertEqual(mirror.timestamp, source.timestamp)
            self.assertEqual(event.name, original.name)
            self.assertEqual(event.type, TrackEvent.TYPE_INSTANT)
            self.assertFalse(event.flow_ids)
            self.assertEqual(len(event.terminating_flow_ids), 1)
            navigation_id = event.terminating_flow_ids[0]
            self.assertIn(navigation_id, original.flow_ids)
            self.assertNotEqual(navigation_id, MODULE.id_value(record["packet_id"]))
            navigation_ids.add(navigation_id)
            for key, value in (("source_tid", record["tid"]), ("source_tgid", record["tgid"]),
                               ("source_ts_ns", record["ts_ns"]),
                               ("source_track_uuid", f"{original.track_uuid:016x}")):
                self.assertEqual(args[key], str(value))
            overview_track = descriptors[event.track_uuid]
            expected_name = {"rx": "RX packets", "tx": "TX packets"}.get(
                record["direction"], "Unknown direction packets")
            self.assertEqual(overview_track.name, expected_name)
            socket_track = descriptors[overview_track.parent_uuid]
            owner = descriptors[socket_track.parent_uuid]
            self.assertEqual(owner.process.pid, 90 if record["packet_id"] == "3004" else 60)
            self.assertNotIn("swapper", owner.name)
        self.assertEqual(len(navigation_ids), 5)

    def test_socket_overview_ambiguous_relations_do_not_guess(self) -> None:
        records = self.socket_overview_records()
        start = records[1]["ts_ns"]
        records += [
            dict(type="packet_event", ts_ns=start + 20, packet_id="5001", flow_id="0",
                 stage="ip_rcv", direction="rx", proto_l4=6),
            dict(type="packet_io_link", ts_ns=start + 21, packet_id="5001", socket_id="1001", direction="rx"),
            dict(type="packet_io_link", ts_ns=start + 22, packet_id="5001", socket_id="1002", direction="rx"),
            dict(type="packet_event", ts_ns=start + 23, packet_id="5002", flow_id="0",
                 stage="ip_rcv", direction="rx", proto_l4=6),
        ]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, socket_overview=True).serialize())
        mirrors = [p.track_event for p in trace.packet if p.HasField("track_event")
                   and "anettrace.socket.packet" in p.track_event.categories]
        args = [{a.name: a.string_value for a in event.debug_annotations} for event in mirrors]
        self.assertEqual({a["pkt"] for a in args}, {"3002", "3003", "3004"})
        direct = next(a for a in args if a["pkt"] == "3004")
        self.assertEqual(int(direct["sock"], 16), 0x1002)

    def test_socket_overview_exact_packet_evidence_wins_over_ambiguous_flow(self) -> None:
        records = self.socket_overview_records()
        records.append(dict(type="packet_io_link", ts_ns=records[1]["ts_ns"] + 30,
                            packet_id="3001", socket_id="1001", direction="rx"))
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, socket_overview=True).serialize())
        args = [{a.name: a.string_value for a in p.track_event.debug_annotations}
                for p in trace.packet if p.HasField("track_event")
                and "anettrace.socket.packet" in p.track_event.categories]
        exact = [a for a in args if a["pkt"] == "3001"]
        self.assertEqual(len(exact), 2)
        self.assertEqual({int(a["sock"], 16) for a in exact}, {0x1001})

    def test_socket_overview_loopback_packet_evidence_is_scoped_to_direction(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        records = [clock]
        for index, (direction, socket, stage) in enumerate((
            ("tx", "0", "ip_output"), ("rx", "0", "ip_rcv"),
            ("tx", "1001", "dev_hard_start_xmit"), ("rx", "1002", "tcp_v4_rcv"),
            ("unknown", "0", "consume_skb"),
        )):
            records.append(dict(type="packet_event", ts_ns=start + index,
                                packet_id="3001", flow_id="0", socket_id=socket,
                                direction=direction, stage=stage, proto_l4=6))
        # A TX-only observation must not assign an unassociated RX or unknown stage.
        records += [dict(record, packet_id="3002", ts_ns=record["ts_ns"] + 10)
                    for record in records[1:] if record["socket_id"] != "1002"]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, socket_overview=True).serialize())
        args = [{a.name: a.string_value for a in p.track_event.debug_annotations}
                for p in trace.packet if p.HasField("track_event")
                and "anettrace.socket.packet" in p.track_event.categories]
        self.assertEqual(len(args), 6)
        for arg in args:
            self.assertIn(arg["dir"], ("tx", "rx"))
            expected = 0x1001 if arg["dir"] == "tx" else 0x1002
            self.assertEqual(int(arg["sock"], 16), expected)
        second = [a for a in args if a["pkt"] == "3002"]
        self.assertEqual({a["dir"] for a in second}, {"tx"})

    def test_socket_overview_flow_fallback_checks_the_local_endpoint(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        for flow_addr, packet_addr in (
            ("127.0.0.1", "127.0.0.1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ):
            with self.subTest(address=flow_addr):
                records = [clock, dict(type="flow_start", ts_ns=start - 1,
                                      flow_id="2001", socket_id="1001", protocol="tcp",
                                      local_addr=flow_addr, local_port=40000,
                                      remote_addr=flow_addr, remote_port=443)]
                for index, (packet, direction, socket, sport, dport) in enumerate((
                    ("3001", "tx", "1001", 40000, 443),
                    ("3001", "rx", "0", 40000, 443),  # same skb reaching the other local socket
                    ("3002", "rx", "0", 40000, 443),  # a cloned skb has the same endpoint mismatch
                    ("3003", "tx", "0", 40000, 443),
                    ("3004", "rx", "0", 443, 40000),  # reply belongs to the original local endpoint
                    ("3005", "unknown", "0", 40000, 443),
                )):
                    records.append(dict(type="packet_event", ts_ns=start + index,
                                        packet_id=packet, flow_id="2001", socket_id=socket,
                                        direction=direction, stage="packet_stage", proto_l4=6,
                                        saddr=packet_addr, sport=sport, daddr=packet_addr, dport=dport))
                trace = Trace()
                trace.ParseFromString(MODULE.PerfettoExporter(records, socket_overview=True).serialize())
                args = [{a.name: a.string_value for a in p.track_event.debug_annotations}
                        for p in trace.packet if p.HasField("track_event")
                        and "anettrace.socket.packet" in p.track_event.categories]
                self.assertEqual({(a["pkt"], a["dir"]) for a in args},
                                 {("3001", "tx"), ("3003", "tx"), ("3004", "rx")})

    def test_socket_overview_packet_evidence_precedes_flow_endpoint_fallback(self) -> None:
        records = self.socket_overview_records()
        start = records[1]["ts_ns"]
        records.append(dict(type="flow_start", ts_ns=start - 1, flow_id="2001", socket_id="1002",
                            protocol="tcp", local_addr="10.0.0.1", local_port=40000))
        records[1].update(saddr="10.0.0.1", sport=40000, daddr="10.0.0.2", dport=443)
        records.append(dict(type="packet_io_link", ts_ns=start + 30, packet_id="3001",
                            socket_id="1001", direction="rx"))
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, trace_detail=True, socket_overview=True).serialize())
        args = [{a.name: a.string_value for a in p.track_event.debug_annotations}
                for p in trace.packet if p.HasField("track_event")
                and "anettrace.socket.packet" in p.track_event.categories]
        early = next(a for a in args if a["pkt"] == "3001" and a["stage"] == "ip_rcv")
        self.assertEqual(int(early["sock"], 16), 0x1001)

    def test_socket_overview_navigation_imports_one_same_timestamp_edge_per_stage(self) -> None:
        records = self.socket_overview_records()
        records[5]["flow_id"] = "0"
        encoded = MODULE.PerfettoExporter(records, socket_overview=True).serialize()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "overview.pftrace"
            path.write_bytes(encoded)
            with TraceProcessor(trace=str(path)) as processor:
                rows = list(processor.query("""
                    SELECT source.id AS source_id, mirror.id AS mirror_id,
                           source.ts AS source_ts, mirror.ts AS mirror_ts,
                           source.category AS source_category,
                           extract_arg(source.arg_set_id, 'debug.pkt') AS source_packet,
                           extract_arg(mirror.arg_set_id, 'debug.pkt') AS mirror_packet
                    FROM flow f JOIN slice source ON source.id = f.slice_out
                    JOIN slice mirror ON mirror.id = f.slice_in
                    WHERE mirror.category = 'anettrace.socket.packet'
                """))
                self.assertEqual(len(rows), 5)
                self.assertEqual(len({r.source_id for r in rows}), 5)
                self.assertEqual(len({r.mirror_id for r in rows}), 5)
                for row in rows:
                    self.assertEqual(row.source_ts, row.mirror_ts)
                    self.assertEqual(row.source_packet, row.mirror_packet)
                    self.assertIn(row.source_category, ("anettrace.packet", "anettrace.packet.drop"))
                outgoing = list(processor.query("""
                    SELECT f.id FROM flow f JOIN slice source ON source.id = f.slice_out
                    WHERE source.category = 'anettrace.socket.packet'
                """))
                self.assertEqual(outgoing, [])

    def test_socket_overview_does_not_parent_a_socket_to_the_receive_task(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        for owner in (None, 60):
            with self.subTest(owner=owner):
                record = dict(type="packet_event", ts_ns=int(clock["monotonic_ns"]) + 1,
                              packet_id="3001", socket_id="1001", proto_l4=6,
                              stage="tcp_v4_rcv", direction="rx", tid=8, tgid=8, task="ksoftirqd/0")
                if owner:
                    record.update(owner_valid=True, owner_tgid=owner, owner_tid=70)
                trace = Trace()
                trace.ParseFromString(MODULE.PerfettoExporter([clock, record], socket_overview=True).serialize())
                descriptors = {p.track_descriptor.uuid: p.track_descriptor for p in trace.packet
                               if p.HasField("track_descriptor")}
                mirror = next(p.track_event for p in trace.packet if p.HasField("track_event")
                              and "anettrace.socket.packet" in p.track_event.categories)
                socket_track = descriptors[descriptors[mirror.track_uuid].parent_uuid]
                if owner:
                    process = descriptors[socket_track.parent_uuid]
                    self.assertEqual(process.process.pid, owner)
                    self.assertEqual(process.name, "pid 60")
                else:
                    self.assertFalse(socket_track.parent_uuid)

    def chain_records(self) -> list[dict]:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        records = [clock]

        def add(record_type, ts_offset, **values):
            records.append(dict(schema=MODULE.SCHEMA, type=record_type,
                                ts_ns=start + ts_offset, tid=70, tgid=60,
                                task="app", **values))

        add("socket_create", 10, start_ts_ns=start, socket_id="0000000000001001")
        for offset, flow_id, tag in ((20, "2001", "udp-1"), (30, "2002", "udp-2")):
            add("flow_start", offset, socket_id="0000000000001001",
                flow_id=flow_id, flow_tag=tag, protocol="udp")
            add("socket_flow_link", offset + 1, socket_id="0000000000001001",
                flow_id=flow_id, flow_tag=tag, evidence="socket_instance")
        for offset, packet_id, flow_id in ((40, "3001", "2001"),
                                          (45, "3002", "2001"),
                                          (50, "3003", "2002")):
            add("packet_event", offset, packet_id=packet_id, flow_id=flow_id,
                stage="udp_rcv",
                direction="rx", proto_l4=17, flow_anchor=True)
        add("rx_handoff", 55, kind="data_ready", handoff_id="4001",
            packet_id="0000000000000000", flow_id="2001", socket_id="0000000000001001",
            stage="sock_def_readable", evidence="socket_readable_callback",
            packet_association="unassociated")
        add("rx_read_start", 65, io_id="5001", call_id="6001", flow_id="2001",
            socket_id="0000000000001001", stage="udp_recvmsg", protocol="udp")
        add("packet_event", 70, packet_id="3001", flow_id="2001",
            socket_id="0000000000001001", io_id="5001", call_id="6001",
            stage="skb_copy_datagram_iter", direction="rx", proto_l4=17,
            copy_bytes=512, flow_anchor=False)
        add("packet_io_link", 70, io_id="5001", call_id="6001", packet_id="3001",
            flow_id="2001", socket_id="0000000000001001", direction="rx",
            evidence="copy_attempt", offset=0, copy_bytes=512)
        add("rx_read_end", 75, io_id="5001", call_id="6001", flow_id="2001",
            socket_id="0000000000001001", stage="udp_recvmsg", result=512, bytes=512)
        add("io_complete", 75, io_id="5001", call_id="6001", flow_id="2001",
            socket_id="0000000000001001", direction="rx", result=512, bytes=512,
            error=0, incomplete=False, association="socket")
        add("network_syscall", 80, start_ts_ns=start + 35, syscall="recvfrom",
            call_id="6001", socket_id="0000000000001001", flow_id="2001",
            flow_tag="udp-1", fd=3, result=512, bytes=512, error=0, incomplete=False)
        # No packet evidence: do not fabricate a packet edge (especially ID 1).
        add("rx_handoff", 85, kind="data_ready", handoff_id="4002",
            packet_id="0", flow_id="2002", socket_id="0000000000001001",
            stage="sock_def_readable", evidence="socket_readable_callback",
            packet_association="unassociated")
        add("trace_end", 100)
        return records

    def test_chain_labels_bridges_and_packet_arrows_preserve_evidence(self) -> None:
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(self.chain_records()).serialize())
        events = [p.track_event for p in trace.packet if p.HasField("track_event")]
        packets = [e for e in events if "anettrace.packet" in e.categories]
        self.assertEqual([e.name for e in packets],
                         ["RX udp-1", "RX udp-1", "RX udp-2", "APP-RX udp-1 (512B)"])
        # Compact mode emits no glue triangles and no default overview arrows.
        self.assertFalse([e for e in events if e.categories[0] in (
            "anettrace.socket.flow", "anettrace.io.complete",
            "anettrace.syscall.complete", "anettrace.socket.io",
            "anettrace.io.link", "anettrace.socket.packet")])
        handoffs = [e for e in events if "anettrace.rx.handoff" in e.categories]
        self.assertEqual([e.name for e in handoffs], ["RDY udp-1", "RDY udp-2"])

    def test_chain_query_limits_packet_seed_and_resolves_syscall_thread(self) -> None:
        encoded = MODULE.PerfettoExporter(self.chain_records(), trace_detail=True).serialize()
        sql = (ROOT / "tools/perfetto_sql/network_chain.sql").read_text()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "chain.pftrace"
            path.write_bytes(encoded)
            with TraceProcessor(trace=str(path)) as processor:
                def query(key, value):
                    return list(processor.query(sql.replace(
                        "SELECT '' AS seed_kind, '' AS seed_id",
                        f"SELECT '{key}' AS seed_kind, '{value}' AS seed_id")))

                packet_rows = query("packet_id", "3001")
                self.assertEqual({r.packet_id for r in packet_rows if r.packet_id}, {"3001"})
                self.assertTrue(any(r.name == "sock alloc" for r in packet_rows))
                self.assertEqual({r.handoff_id for r in packet_rows if r.handoff_id}, set())
                syscall = next(r for r in packet_rows if r.category == "anettrace.syscall")
                self.assertEqual((syscall.tid, syscall.bytes), (70, 512))
                self.assertEqual({r.packet_id for r in query("flow_id", "2001")
                                  if MODULE.nonzero_id(r.packet_id)},
                                 {"3001", "3002"})
                self.assertEqual({r.packet_id for r in query("socket_id", "0000000000001001")
                                  if MODULE.nonzero_id(r.packet_id)}, {"3001", "3002", "3003"})
                self.assertEqual({r.packet_id for r in query("call_id", "6001") if r.packet_id},
                                 {"3001"})
                self.assertEqual(query("packet_id", "0"), [])

    def test_unassociated_zero_ids_and_incomplete_results_are_not_fabricated(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        records = [clock, dict(type="packet_event", ts_ns=start,
                              flow_id="0", packet_id="0000000000000000",
                              stage="udp_rcv", proto_l4=17, direction="rx"),
                   dict(type="packet_io_link", ts_ns=start + 1,
                        packet_id="00", io_id="0", call_id="0000", direction="rx"),
                   dict(type="io_complete", ts_ns=start + 2,
                        io_id="1001", call_id="0", direction="rx",
                        result=0, bytes=0, error=0, incomplete=True)]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records).serialize())
        events = [p.track_event for p in trace.packet if p.HasField("track_event")]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].name, "RX udp")
        self.assertFalse(events[0].flow_ids)
        self.assertFalse(events[0].correlation_id)

    def test_supplied_flow_tags_remain_consistent_and_late_packet_keeps_call_ids(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        event = dict(type="packet_event", ts_ns=start, packet_id="3001", flow_id="2001",
                     flow_tag="tcp-7", stage="dev_hard_start_xmit", proto_l4=6,
                     direction="tx", owner_socket_id="1001", io_id="4001", call_id="5001")
        exporter = MODULE.PerfettoExporter([clock, event], trace_detail=True)
        trace = Trace()
        trace.ParseFromString(exporter.serialize())
        packet = next(p.track_event for p in trace.packet if p.HasField("track_event"))
        args = {a.name: a.string_value for a in packet.debug_annotations}
        self.assertEqual(packet.name, "tcp-7 · dev_hard_start_xmit [.] seq=0")
        self.assertEqual({key: args[key] for key in ("sock", "io_id", "call")},
                         dict(sock="0000000000001001", io_id="4001", call="5001"))
        self.assertEqual(exporter.flow_label("2002", {"proto_l4": 6}), "tcp-8")

    def test_icmp_echo_packets_preserve_metadata_timestamps_and_packet_paths(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        for protocol, label, request_type, reply_type, tx_stage, rx_stage, source, dest in (
            (1, "icmp", 8, 0, "ip_output", "icmp_rcv", "10.0.0.2", "10.0.0.1"),
            (58, "icmpv6", 128, 129, "ip6_output", "icmpv6_rcv", "2001:db8::2", "2001:db8::1"),
        ):
            with self.subTest(protocol=protocol):
                common = dict(type="packet_event", flow_id="0", proto_l4=protocol,
                              icmp_code=0, icmp_id=0x1234, icmp_seq=7,
                              tid=70, tgid=60, task="ping", sport=53, dport=1234)
                request = dict(common, ts_ns=start, packet_id="3001", stage=tx_stage,
                               direction="tx", icmp_type=request_type, saddr=source, daddr=dest)
                transmitted = dict(request, ts_ns=start + 1, stage="dev_hard_start_xmit",
                                   flow_tag=label, terminal=True)
                reply = dict(common, ts_ns=start + 2, packet_id="3002", stage=rx_stage,
                             direction="rx", icmp_type=reply_type, saddr=dest, daddr=source)
                records = [request, transmitted, reply]
                trace = Trace()
                trace.ParseFromString(MODULE.PerfettoExporter([clock] + records, trace_detail=True).serialize())
                packets = [p for p in trace.packet if p.HasField("track_event")]
                self.assertEqual(len(packets), 3)
                for packet, record in zip(packets, records):
                    event = packet.track_event
                    args = {a.name: a.string_value for a in event.debug_annotations}
                    self.assertEqual(event.name, f"{label} · {record['stage']}")
                    self.assertEqual(packet.timestamp, record["ts_ns"])
                    self.assertEqual(packet.timestamp_clock_id, MODULE.CLOCK_MONOTONIC)
                    self.assertEqual(event.type, TrackEvent.TYPE_INSTANT)
                    self.assertEqual(list(event.categories), ["anettrace.packet"])
                    self.assertFalse(event.correlation_id)
                    self.assertEqual(args["dir"], record["direction"])
                    self.assertEqual(args["src"], record["saddr"])
                    self.assertEqual(args["dst"], record["daddr"])
                    self.assertEqual(args["icmp"],
                                     f"type={record['icmp_type']} code=0 id={0x1234} seq=7")
                    self.assertTrue({"sport", "dport"}.isdisjoint(args))
                self.assertEqual(list(packets[0].track_event.flow_ids), [0x3001])
                self.assertEqual(list(packets[1].track_event.terminating_flow_ids), [0x3001])
                self.assertEqual(list(packets[2].track_event.flow_ids), [0x3002])
                for human_names in (False, True):
                    tagged = [dict(request), dict(transmitted), dict(reply)]
                    if human_names:
                        title = "ICMP" if protocol == 1 else "ICMPv6"
                        tagged[0]["stage"] = title + " packet send"
                        tagged[2]["stage"] = title + " packet receive"
                    minimal = Trace.FromString(MODULE.PerfettoExporter(
                        [clock] + tagged, trace_tags=True).serialize())
                    visible = [p.track_event for p in minimal.packet if p.HasField("track_event")]
                    self.assertEqual(len(visible), 3)
                    for event in visible:
                        attrs = {a.name: a.string_value for a in event.debug_annotations}
                        self.assertIn("id=4660 seq=7", attrs["icmp"])
                        self.assertFalse(event.flow_ids or event.terminating_flow_ids)

    def test_icmp_errors_and_neighbor_discovery_do_not_display_echo_fields(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        for protocol, label, icmp_type, icmp_code in (
            (1, "icmp", 3, 1), (1, "icmp", 11, 0),
            (58, "icmpv6", 1, 4), (58, "icmpv6", 135, 0),
        ):
            with self.subTest(protocol=protocol, icmp_type=icmp_type):
                record = dict(type="packet_event", ts_ns=start, packet_id="3001",
                              flow_id="0", proto_l4=protocol, stage="netif_receive_skb",
                              direction="rx", icmp_type=icmp_type, icmp_code=icmp_code,
                              icmp_id=0xDEAD, icmp_seq=0xBEEF, sport=53, dport=1234)
                trace = Trace()
                trace.ParseFromString(MODULE.PerfettoExporter([clock, record]).serialize())
                event = next(p.track_event for p in trace.packet if p.HasField("track_event"))
                args = {a.name: a.string_value for a in event.debug_annotations}
                self.assertEqual(event.name, f"RX {label} t={icmp_type} c={icmp_code}")
                self.assertEqual(args["icmp"], f"type={icmp_type} code={icmp_code}")
                self.assertNotIn("id=", args["icmp"])
                self.assertTrue({"sport", "dport", "icmp_id", "icmp_seq"}.isdisjoint(args))

    def test_incomplete_protocol_read_duration_has_no_success_result(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        common = dict(tid=70, tgid=60, io_id="1001", socket_id="2001", stage="tcp_recvmsg")
        records = [clock, dict(common, type="rx_read_start", ts_ns=start),
                   dict(common, type="rx_read_end", ts_ns=start + 1,
                        result=0, bytes=0, error=0, incomplete=True)]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records, trace_detail=True).serialize())
        end = next(p.track_event for p in trace.packet
                   if p.track_event.type == TrackEvent.TYPE_SLICE_END)
        args = {a.name: a.string_value for a in end.debug_annotations}
        self.assertEqual(args["incomplete"], "true")
        self.assertTrue({"result", "bytes", "error"}.isdisjoint(args))

    def test_network_syscall_duration_error_and_thread_track(self) -> None:
        records = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")
        clock = records[0]
        start = int(clock["monotonic_ns"]) + 100000
        calls = [dict(schema=MODULE.SCHEMA, type="network_syscall",
                      start_ts_ns=start, ts_ns=start + 2000,
                      syscall="recvfrom", tid=70, tgid=60, uid=10000, task="OkHttp Worker",
                      fd=9, flags=0, result=-11, error=11, bytes=0,
                      requested_bytes=4096, requested_valid=True,
                      call_id="abc", socket_id="def", flow_id="123",
                      flow_tag="tcp-1", incomplete=False)]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter([clock] + calls).serialize())
        begins = [p for p in trace.packet if p.track_event.type == TrackEvent.TYPE_SLICE_BEGIN]
        ends = [p for p in trace.packet if p.track_event.type == TrackEvent.TYPE_SLICE_END]
        self.assertEqual(len(begins), 1)
        self.assertEqual(len(ends), 1)
        self.assertEqual(begins[0].track_event.name, "RX recvfrom tcp-1 (EAGAIN)")
        self.assertEqual(ends[0].timestamp - begins[0].timestamp, 2000)
        args = {a.name: a.string_value for a in begins[0].track_event.debug_annotations}
        self.assertEqual(args["error"], "EAGAIN")
        self.assertEqual(args["req"], "4096")
        descriptors = {p.track_descriptor.uuid: p.track_descriptor for p in trace.packet
                       if p.HasField("track_descriptor")}
        track = descriptors[begins[0].track_event.track_uuid]
        self.assertEqual(track.name, "OkHttp Worker-network")
        self.assertEqual(descriptors[track.parent_uuid].thread.tid, 70)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "syscall.pftrace"
            path.write_bytes(trace.SerializeToString())
            with TraceProcessor(trace=str(path)) as processor:
                slices = list(processor.query(
                    "SELECT s.dur, t.name FROM slice s JOIN track t ON t.id = s.track_id "
                    "WHERE s.category = 'anettrace.syscall'"))
                self.assertEqual([(row.dur, row.name) for row in slices],
                                 [(2000, "OkHttp Worker-network")])

    def test_legacy_syscall_uses_name_from_same_thread_only(self) -> None:
        clock = self.chain_records()[0]
        start = int(clock["monotonic_ns"]) + 100000
        call = dict(type="network_syscall", syscall="sendto", start_ts_ns=start,
                    ts_ns=start + 10, tid=70, tgid=60, fd=9, bytes=42)
        packet = dict(type="packet_event", ts_ns=start + 20, packet_id="3001",
                      direction="tx", proto_l4=17, stage="ip_output", tid=70, tgid=60,
                      task="网络线程", owner_tid=71, owner_tgid=60)
        records = [clock, call, dict(call, tid=71), packet, dict(packet, tid=72)]
        for options in ({}, {"trace_tags": True}, {"trace_detail": True}):
            with self.subTest(options=options):
                trace = Trace.FromString(MODULE.PerfettoExporter(records, **options).serialize())
                tracks = {p.track_descriptor.uuid: p.track_descriptor for p in trace.packet
                          if p.HasField("track_descriptor")}
                names = [(tracks[t.parent_uuid].thread.tid, t.name) for t in tracks.values()
                         if t.name.endswith("-network")]
                self.assertCountEqual(names, [(70, "网络线程-network"), (71, "tid 71-network"),
                                              (72, "网络线程-network")])

    def test_packet_io_links_preserve_ids_and_searchable_evidence(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        records = [dict(schema=MODULE.SCHEMA, type="packet_io_link", ts_ns=start,
                        io_id="0000000000001001", call_id="0000000000002001",
                        packet_id="0000000000003001", flow_id="0000000000004001",
                        tid=70, tgid=60, direction="tx", offset=0, copy_bytes=0,
                        evidence="submission_context"),
                   dict(schema=MODULE.SCHEMA, type="packet_event", ts_ns=start + 1000,
                        io_id="0000000000001002", call_id="0000000000002002",
                        packet_id="0000000000003002", flow_id="0000000000004001",
                        tid=71, tgid=60, direction="rx", proto_l4=6,
                        stage="skb_copy_datagram_iter", copy_bytes=512)]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter([clock] + records).serialize())
        # Glue packet_io_link emits no separate triangle; APP-RX packet carries call & copy directly.
        links = [packet.track_event for packet in trace.packet
                 if packet.HasField("track_event")
                 and "anettrace.io.link" in packet.track_event.categories]
        self.assertEqual(links, [])
        pkts = [packet.track_event for packet in trace.packet
                if packet.HasField("track_event")
                and "anettrace.packet" in packet.track_event.categories]
        self.assertEqual(len(pkts), 1)
        self.assertEqual(pkts[0].name, "APP-RX tcp-1 (512B)")
        args = {arg.name: arg.string_value for arg in pkts[0].debug_annotations}
        self.assertEqual((args["pkt"], args["call"], args["copy"]),
                         ("0000000000003002", "0000000000002002", "512"))
        descriptors = {packet.track_descriptor.uuid: packet.track_descriptor
                       for packet in trace.packet if packet.HasField("track_descriptor")}
        net_track = descriptors[pkts[0].track_uuid]
        self.assertEqual(net_track.name, "tid 71-network")
        self.assertEqual(descriptors[net_track.parent_uuid].thread.tid, 71)

    def test_incomplete_syscall_does_not_claim_success(self) -> None:
        clock = MODULE.read_records(ROOT / "tests/fixtures/perfetto-events.jsonl")[0]
        start = int(clock["monotonic_ns"]) + 100000
        call = dict(schema=MODULE.SCHEMA, type="network_syscall", syscall="recvmsg",
                    start_ts_ns=start, ts_ns=start + 1000, tid=1, tgid=1, fd=3,
                    requested_valid=False, requested_bytes=0, result=0, bytes=0,
                    error=0, incomplete=True)
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter([clock, call]).serialize())
        event = next(p.track_event for p in trace.packet
                     if p.track_event.type == TrackEvent.TYPE_SLICE_BEGIN)
        args = {a.name: a.string_value for a in event.debug_annotations}
        self.assertEqual(args["incomplete"], "true")
        self.assertNotIn("result", args)
        self.assertNotIn("requested_bytes", args)

    def test_all_arguments_are_searchable_without_duplicates(self) -> None:
        exporter = MODULE.PerfettoExporter(MODULE.read_records(
            ROOT / "tests" / "fixtures" / "perfetto-events.jsonl"
        ))
        trace = Trace()
        trace.ParseFromString(exporter.serialize())
        for packet in trace.packet:
            args = {a.name: a for a in packet.track_event.debug_annotations}
            self.assertEqual(len(args), len(packet.track_event.debug_annotations))
            for key, arg in args.items():
                self.assertFalse(key.startswith("search."))
                self.assertEqual(arg.WhichOneof("value"), "string_value")

    def test_native_and_python_search_encoding_and_ui_query(self) -> None:
        # Compile the actual native protobuf/annotation helpers without BPF or
        # Android dependencies, then decode and query their output with Perfetto.
        source = (ROOT / "src" / "perfetto_export.c").read_text()
        helpers = source[source.index("static void proto_free("):
                         source.index("static void native_packet_queue_free(")]
        annotations = source[source.index("static void native_annotation_string("):
                             source.index("static void native_event_write(")]
        harness = """
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned long long u64;
typedef long long s64;
typedef uint32_t u32;
typedef uint8_t u8;
struct proto_buffer { unsigned char *data; size_t size, capacity; bool failed; };
static u64 native_annotation_iid(const char *name) { (void)name; return 0; }
""" + helpers + annotations + """
int main(void) {
    struct proto_buffer event = {};
    native_annotation_uint(&event, "dport", 443);
    native_annotation_uint(&event, "maximum", ~0ULL);
    native_annotation_int(&event, "error", (-9223372036854775807LL - 1));
    native_annotation_bool(&event, "terminal", false);
    native_annotation_bool(&event, "dropped", true);
    native_annotation_string(&event, "daddr", "2001:db8::1");
    native_annotation_string(&event, "empty", NULL);
    native_annotation_id(&event, "socket_id", 0x1234);
    char long_value[8193];
    memset(long_value, 'x', sizeof(long_value) - 1);
    long_value[sizeof(long_value) - 1] = 0;
    native_annotation_string(&event, "long", long_value);
    if (event.failed) return 1;
    size_t written = fwrite(event.data, 1, event.size, stdout);
    int result = written != event.size;
    proto_free(&event);
    return result;
}
"""
        record = dict(dport=443, maximum=2**64 - 1, error=-(2**63),
                      terminal=False, dropped=True, daddr="2001:db8::1",
                      empty="", socket_id="0000000000001234", long="x" * 8192)
        exporter = MODULE.PerfettoExporter(MODULE.read_records(
            ROOT / "tests" / "fixtures" / "perfetto-events.jsonl"
        ))
        python_event = TrackEvent()
        exporter.add_annotations(python_event, record, record.keys())
        with TemporaryDirectory(prefix="anettrace-search-") as directory:
            base = Path(directory)
            (base / "test.c").write_text(harness)
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Werror",
                            "-Wno-unused-function", str(base / "test.c"),
                            "-o", str(base / "test")], check=True)
            native_event = TrackEvent()
            native_event.ParseFromString(subprocess.check_output([str(base / "test")]))
            self.assertEqual(native_event, python_event)
            for event in (native_event, python_event):
                trace = Trace()
                trace.ParseFromString(exporter.serialize())
                descriptor = trace.packet.add()
                descriptor.trusted_packet_sequence_id = 777
                descriptor.sequence_flags = 1
                descriptor.track_descriptor.uuid = 987654
                descriptor.track_descriptor.name = "search test track"
                packet = trace.packet.add()
                packet.trusted_packet_sequence_id = 777
                packet.timestamp = 100000000000
                packet.track_event.CopyFrom(event)
                packet.track_event.type = TrackEvent.TYPE_INSTANT
                packet.track_event.track_uuid = 987654
                packet.track_event.name = "search test"
                path = base / "search.pftrace"
                path.write_bytes(trace.SerializeToString())
                with TraceProcessor(trace=str(path)) as processor:
                    for term in ("443", "false", "true", "-9223372036854775808",
                                 "2001:db8::1", "18446744073709551615", "dport"):
                        rows = list(processor.query(f"""
                            SELECT DISTINCT slice.id FROM slice JOIN args USING(arg_set_id)
                            WHERE slice.name = 'search test'
                            AND (args.string_value GLOB '*{term}*'
                                 OR args.key GLOB '*{term}*')
                        """))
                        self.assertEqual(len(rows), 1, term)

    def test_socket_packet_and_terminal_events(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "perfetto-events.jsonl"
        encoded = MODULE.PerfettoExporter(MODULE.read_records(fixture), trace_detail=True).serialize()
        trace = Trace()
        trace.ParseFromString(encoded)

        names = [
            packet.track_event.name
            for packet in trace.packet
            if packet.HasField("track_event")
        ]
        self.assertIn("sock alloc", names)
        self.assertIn("tcp-1", names)
        self.assertIn("tcp-1 · tcp_sendmsg", names)
        self.assertIn("tcp-1 · tcp_sendmsg_locked", names)
        self.assertIn("tcp-1 · tcp_recvmsg", names)
        self.assertIn("tcp-1 · tcp_close", names)
        self.assertTrue(any(name.startswith("SYN_SENT") for name in names), names)

        state_events = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and "anettrace.socket.state" in packet.track_event.categories
        ]
        self.assertEqual([e.type for e in state_events],
                         [TrackEvent.TYPE_SLICE_BEGIN, TrackEvent.TYPE_SLICE_END])

        packet_events = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and any(
                category.startswith("anettrace.packet")
                for category in packet.track_event.categories
            )
        ]
        self.assertEqual(len(packet_events), 3)
        self.assertEqual({event.correlation_id for event in packet_events}, {0x2001})
        packet_annotations = [
            {annotation.name: annotation for annotation in event.debug_annotations}
            for event in packet_events
        ]
        self.assertEqual(
            {annotations["stage"].string_value for annotations in packet_annotations},
            {"__tcp_transmit_skb", "consume_skb", "tcp_v4_rcv"},
        )
        self.assertTrue(
            all(
                annotations["flow"].string_value == "tcp-1"
                for annotations in packet_annotations
            )
        )
        packets = [
            event
            for event, annotations in zip(packet_events, packet_annotations)
            if annotations["stage"].string_value == "consume_skb"
        ]
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0].type, TrackEvent.TYPE_INSTANT)
        self.assertEqual(list(packets[0].terminating_flow_ids), [0x3001])

        tx_packets = [
            event
            for event, annotations in zip(packet_events, packet_annotations)
            if annotations["stage"].string_value == "__tcp_transmit_skb"
        ]
        self.assertEqual(len(tx_packets), 1)
        self.assertEqual(set(tx_packets[0].flow_ids), {0x3001})

        rx_packets = [
            event
            for event, annotations in zip(packet_events, packet_annotations)
            if annotations["stage"].string_value == "tcp_v4_rcv"
        ]
        self.assertEqual(len(rx_packets), 1)
        self.assertEqual(set(rx_packets[0].flow_ids), {0x3002})
        rx_annotations = {
            annotation.name: annotation
            for annotation in rx_packets[0].debug_annotations
        }
        self.assertEqual(rx_annotations["dir"].string_value, "rx")
        self.assertEqual(rx_annotations["owner_uid"].string_value, str(10000))

        recv_begins = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.name == "tcp-1 · tcp_recvmsg"
        ]
        self.assertEqual(len(recv_begins), 1)
        recv_track = recv_begins[0].track_uuid
        recv_ends = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.track_uuid == recv_track
            and packet.timestamp == 1_053_000_000
            and packet.track_event.type == TrackEvent.TYPE_SLICE_END
        ]
        self.assertEqual(len(recv_ends), 1)
        recv_annotations = {
            annotation.name: annotation for annotation in recv_ends[0].debug_annotations
        }
        self.assertEqual(recv_annotations["bytes"].string_value, str(512))

        flow_begins = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.name == "tcp-1"
            and "anettrace.flow" in packet.track_event.categories
        ]
        self.assertEqual(len(flow_begins), 1)
        self.assertEqual(list(flow_begins[0].flow_ids), [0x2001])
        flow_track = flow_begins[0].track_uuid
        flow_ends = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.track_uuid == flow_track
            and packet.track_event.type == TrackEvent.TYPE_SLICE_END
        ]
        self.assertEqual(len(flow_ends), 1)
        self.assertEqual(list(flow_ends[0].terminating_flow_ids), [0x2001])
        flow_annotations = {
            annotation.name: annotation for annotation in flow_ends[0].debug_annotations
        }
        self.assertEqual(flow_annotations["tx_bytes"].string_value, str(128))
        self.assertEqual(flow_annotations["rx_bytes"].string_value, str(512))
        self.assertEqual(flow_annotations["tx_packets"].string_value, str(1))
        self.assertEqual(flow_annotations["rx_packets"].string_value, str(1))
        self.assertEqual(flow_annotations["end_reason"].string_value, "tcp_close")
        self.assertNotIn("incomplete", flow_annotations)

        descriptors = {
            packet.track_descriptor.uuid: packet.track_descriptor
            for packet in trace.packet
            if packet.HasField("track_descriptor")
        }
        socket_parent = descriptors[flow_track].parent_uuid
        self.assertEqual(descriptors[socket_parent].name, "socket 00001001")
        self.assertNotEqual(descriptors[socket_parent].parent_uuid, 0)

        thread_descriptors = [
            packet.track_descriptor
            for packet in trace.packet
            if packet.HasField("track_descriptor")
            and packet.track_descriptor.HasField("thread")
        ]
        self.assertTrue(
            any(descriptor.thread.tid == 101 for descriptor in thread_descriptors)
        )

        snapshots = [
            packet.clock_snapshot
            for packet in trace.packet
            if packet.HasField("clock_snapshot")
        ]
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].primary_trace_clock, MODULE.CLOCK_BOOTTIME)

        event_packets = [
            packet for packet in trace.packet if packet.HasField("track_event")
        ]
        self.assertTrue(event_packets)
        self.assertTrue(
            all(
                packet.timestamp_clock_id == MODULE.CLOCK_MONOTONIC
                for packet in event_packets
            )
        )

    def test_dns_transaction_id_is_exported_as_packet_metadata(self) -> None:
        records = [
            {
                "schema": MODULE.SCHEMA,
                "type": "clock_snapshot",
                "monotonic_ns": 1_000_000_000,
                "boottime_ns": 1_100_000_000,
                "realtime_ns": 1_800_000_000_000_000_000,
            },
            {
                "schema": MODULE.SCHEMA,
                "type": "packet_event",
                "ts_ns": 1_010_000_000,
                "packet_id": "0000000000005001",
                "skb_id": "0000000000006001",
                "flow_id": "0000000000007001",
                "stage": "ip_output",
                "terminal": False,
                "dropped": False,
                "flow_anchor": True,
                "cpu": 2,
                "tid": 101,
                "tgid": 100,
                "uid": 10000,
                "task": "dns-worker",
                "ifname": "wlan0",
                "direction": "tx",
                "ifindex": 3,
                "netns": 42,
                "proto_l3": 2048,
                "proto_l4": 17,
                "saddr": "10.0.0.2",
                "sport": 40000,
                "daddr": "1.1.1.1",
                "dport": 53,
                "mark": 0,
                "ip_id": 0x2345,
                "ip_id_hex": "0x2345",
                "dns_transaction_id": 0x1201,
                "dns_transaction_id_hex": "0x1201",
            },
        ]
        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records).serialize())
        packet = next(
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and "anettrace.packet" in packet.track_event.categories
        )
        self.assertEqual(packet.name, "TX dns-1 0x1201")
        annotations = {
            annotation.name: annotation for annotation in packet.debug_annotations
        }
        self.assertEqual(annotations["ip_id"].string_value, "0x2345")
        self.assertEqual(annotations["dns_id"].string_value, "0x1201")
        self.assertEqual(annotations["src"].string_value, "10.0.0.2:40000")
        self.assertEqual(annotations["dst"].string_value, "1.1.1.1:53")

    def test_flow_labels_are_sequential_per_protocol(self) -> None:
        exporter = MODULE.PerfettoExporter([])
        self.assertEqual(exporter.flow_label("1", {"protocol": "tcp"}), "tcp-1")
        self.assertEqual(exporter.flow_label("2", {"proto_l4": 17}), "udp-1")
        self.assertEqual(
            exporter.flow_label("3", {"proto_l4": 17, "dport": 53}), "dns-1"
        )
        self.assertEqual(exporter.flow_label("4", {"protocol": "tcp"}), "tcp-2")
        self.assertEqual(exporter.flow_label("5", {"protocol": "udp"}), "udp-2")
        self.assertEqual(
            exporter.flow_label("6", {"protocol": "udp-dns"}), "dns-2"
        )
        self.assertEqual(
            exporter.flow_label("1", {"protocol": "udp"}),
            "tcp-1",
            "an existing flow_id must keep its first label",
        )

    def test_tcp_tx_anchor_inference_accepts_compact_and_detailed_stages(self) -> None:
        base = {"proto_l4": 6, "direction": "tx"}
        self.assertTrue(MODULE.packet_flow_anchor({**base, "stage": "ip_output"}))
        self.assertTrue(
            MODULE.packet_flow_anchor({**base, "stage": "__tcp_transmit_skb"})
        )

    def test_interleaved_thread_flows_keep_visuals_and_stats_distinct(self) -> None:
        owner = {
            "owner_tid": 101,
            "owner_tgid": 100,
            "owner_uid": 10000,
            "task": "net-worker",
        }
        flows = (
            {
                "flow_id": "0000000000002001",
                "protocol": "tcp",
                "socket_id": "000000000000a001",
                "local_port": 40001,
                "remote_addr": "203.0.113.1",
                "remote_port": 443,
                "start_ts": 1_010_000_000,
                "last_ts": 1_030_000_000,
                "end_ts": 1_080_000_000,
                "tx_bytes": 128,
                "rx_bytes": 512,
                "tx_packets": 2,
                "rx_packets": 3,
                "end_reason": "tcp_close",
                "incomplete": False,
            },
            {
                "flow_id": "0000000000002002",
                "protocol": "tcp",
                "socket_id": "000000000000a002",
                "local_port": 40002,
                "remote_addr": "203.0.113.2",
                "remote_port": 8443,
                "start_ts": 1_011_000_000,
                "last_ts": 1_032_000_000,
                "end_ts": 6_040_000_000,
                "tx_bytes": 256,
                "rx_bytes": 1024,
                "tx_packets": 3,
                "rx_packets": 4,
                "end_reason": "trace_end",
                "incomplete": True,
            },
            {
                "flow_id": "0000000000003001",
                "protocol": "udp-dns",
                "socket_id": "000000000000b001",
                "local_port": 40003,
                "remote_addr": "192.0.2.53",
                "remote_port": 53,
                "start_ts": 1_012_000_000,
                "last_ts": 1_031_000_000,
                "end_ts": 6_031_000_000,
                "tx_bytes": 64,
                "rx_bytes": 96,
                "tx_packets": 1,
                "rx_packets": 1,
                "end_reason": "idle_timeout",
                "incomplete": False,
            },
            {
                "flow_id": "0000000000003002",
                "protocol": "udp-dns",
                "socket_id": "000000000000b002",
                "local_port": 40004,
                "remote_addr": "192.0.2.54",
                "remote_port": 53,
                "start_ts": 1_013_000_000,
                "last_ts": 1_033_000_000,
                "end_ts": 6_040_000_000,
                "tx_bytes": 80,
                "rx_bytes": 120,
                "tx_packets": 2,
                "rx_packets": 2,
                "end_reason": "trace_end",
                "incomplete": True,
            },
        )
        expected_labels = {
            MODULE.id_value("0000000000002001"): "tcp-1",
            MODULE.id_value("0000000000002002"): "tcp-2",
            MODULE.id_value("0000000000003001"): "dns-1",
            MODULE.id_value("0000000000003002"): "dns-2",
        }
        records = [
            {
                "schema": MODULE.SCHEMA,
                "type": "clock_snapshot",
                "monotonic_ns": 1_000_000_000,
                "boottime_ns": 1_100_000_000,
                "realtime_ns": 1_800_000_000_000_000_000,
            }
        ]
        for flow in flows:
            records.append(
                {
                    "schema": MODULE.SCHEMA,
                    "type": "flow_start",
                    "ts_ns": flow["start_ts"],
                    "local_addr": "10.0.0.2",
                    **owner,
                    **{
                        key: flow[key]
                        for key in (
                            "flow_id",
                            "protocol",
                            "socket_id",
                            "local_port",
                            "remote_addr",
                            "remote_port",
                        )
                    },
                }
            )

        interleaved = (
            (1_020_000_000, flows[0], "tx"),
            (1_021_000_000, flows[2], "tx"),
            (1_022_000_000, flows[1], "tx"),
            (1_023_000_000, flows[3], "tx"),
            (1_030_000_000, flows[0], "rx"),
            (1_031_000_000, flows[2], "rx"),
            (1_032_000_000, flows[1], "rx"),
            (1_033_000_000, flows[3], "rx"),
        )
        for index, (ts_ns, flow, direction) in enumerate(interleaved, 1):
            records.append(
                {
                    "schema": MODULE.SCHEMA,
                    "type": "packet_event",
                    "ts_ns": ts_ns,
                    "packet_id": f"{0x4000 + index:016x}",
                    "flow_id": flow["flow_id"],
                    "stage": "test_tx" if direction == "tx" else "test_rx",
                    "terminal": False,
                    "dropped": False,
                    "flow_anchor": True,
                    "cpu": 0,
                    "tid": owner["owner_tid"],
                    "tgid": owner["owner_tgid"],
                    "uid": owner["owner_uid"],
                    "task": owner["task"],
                    "direction": direction,
                }
            )

        for flow in sorted(flows, key=lambda item: item["end_ts"]):
            records.append(
                {
                    "schema": MODULE.SCHEMA,
                    "type": "flow_end",
                    "ts_ns": flow["end_ts"],
                    "first_ts_ns": flow["start_ts"],
                    "last_ts_ns": flow["last_ts"],
                    "duration_ns": flow["end_ts"] - flow["start_ts"],
                    "local_addr": "10.0.0.2",
                    **owner,
                    **{
                        key: flow[key]
                        for key in (
                            "flow_id",
                            "protocol",
                            "socket_id",
                            "tx_bytes",
                            "rx_bytes",
                            "tx_packets",
                            "rx_packets",
                            "local_port",
                            "remote_addr",
                            "remote_port",
                            "end_reason",
                            "incomplete",
                        )
                    },
                }
            )
        records.append(
            {
                "schema": MODULE.SCHEMA,
                "type": "trace_end",
                "ts_ns": 6_040_000_000,
                "event_count": 0,
                "exported_events": 0,
                "lost_events": 0,
            }
        )

        encoded = MODULE.PerfettoExporter(records, trace_detail=True).serialize()
        trace = Trace()
        trace.ParseFromString(encoded)
        begins = [
            packet
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.type == TrackEvent.TYPE_SLICE_BEGIN
            and "anettrace.flow" in packet.track_event.categories
        ]
        self.assertEqual(len(begins), 4)
        self.assertEqual(len({packet.track_event.track_uuid for packet in begins}), 4)

        expected_by_id = {MODULE.id_value(flow["flow_id"]): flow for flow in flows}
        begin_by_id = {packet.track_event.correlation_id: packet for packet in begins}
        self.assertEqual(set(begin_by_id), set(expected_by_id))

        packet_events = [
            packet.track_event
            for packet in trace.packet
            if packet.HasField("track_event")
            and "anettrace.packet" in packet.track_event.categories
        ]
        expected_visual_order = [
            expected_labels[MODULE.id_value(flow["flow_id"])]
            for _, flow, _ in interleaved
        ]
        self.assertEqual([event.name.split(" · ")[0] for event in packet_events], expected_visual_order)
        self.assertEqual(len({event.track_uuid for event in packet_events}), 1)
        for event in packet_events:
            self.assertEqual(
                event.name.split(" · ")[0],
                expected_labels[event.correlation_id],
                "one flow must keep one visual tag across interleaved packets",
            )
        self.assertEqual(len(set(expected_visual_order)), 4)

        descriptors = {
            packet.track_descriptor.uuid: packet.track_descriptor
            for packet in trace.packet
            if packet.HasField("track_descriptor")
        }
        end_by_track = {
            packet.track_event.track_uuid: packet
            for packet in trace.packet
            if packet.HasField("track_event")
            and packet.track_event.type == TrackEvent.TYPE_SLICE_END
            and "anettrace.flow" in packet.track_event.categories
        }
        self.assertEqual(len(end_by_track), 4)
        flow_parents = {
            descriptors[packet.track_event.track_uuid].parent_uuid
            for packet in begins
        }
        self.assertEqual(len(flow_parents), 4)
        self.assertTrue(
            all(descriptors[parent].name.startswith("socket ") for parent in flow_parents)
        )
        self.assertEqual(
            len({descriptors[parent].parent_uuid for parent in flow_parents}), 1
        )

        for flow_id, flow in expected_by_id.items():
            begin = begin_by_id[flow_id]
            track_uuid = begin.track_event.track_uuid
            end = end_by_track[track_uuid]
            tag = expected_labels[flow_id]
            descriptor_name = descriptors[track_uuid].name
            self.assertEqual(begin.track_event.name, tag)
            self.assertIn(tag, descriptor_name)
            self.assertIn(flow["remote_addr"], descriptor_name)
            self.assertEqual(
                end.timestamp - begin.timestamp, flow["end_ts"] - flow["start_ts"]
            )

            begin_annotations = {
                annotation.name: annotation
                for annotation in begin.track_event.debug_annotations
            }
            annotations = {
                annotation.name: annotation
                for annotation in end.track_event.debug_annotations
            }
            self.assertEqual(annotations["dur_us"].string_value,
                             str((flow["end_ts"] - flow["start_ts"]) // 1000))
            for key in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets"):
                self.assertEqual(annotations[key].string_value, str(flow[key]))
            self.assertEqual(begin_annotations["src"].string_value,
                             f"10.0.0.2:{flow['local_port']}")
            self.assertEqual(begin_annotations["dst"].string_value,
                             f"{flow['remote_addr']}:{flow['remote_port']}")
            self.assertEqual(annotations["end_reason"].string_value, flow["end_reason"])
            if flow["incomplete"]:
                self.assertEqual(annotations["incomplete"].string_value, "true")
            else:
                self.assertNotIn("incomplete", annotations)

        with TemporaryDirectory(prefix="anettrace-flow-") as directory:
            trace_path = Path(directory) / "interleaved-flows.pftrace"
            trace_path.write_bytes(encoded)
            with TraceProcessor(trace=str(trace_path)) as processor:
                flow_rows = list(
                    processor.query(
                        """
                        SELECT
                          name,
                          dur,
                          track_id,
                          CAST(extract_arg(arg_set_id, 'debug.tx_bytes') AS INT) AS tx_bytes,
                          CAST(extract_arg(arg_set_id, 'debug.rx_bytes') AS INT) AS rx_bytes,
                          CAST(extract_arg(arg_set_id, 'debug.tx_packets') AS INT) AS tx_packets,
                          CAST(extract_arg(arg_set_id, 'debug.rx_packets') AS INT) AS rx_packets,
                          extract_arg(arg_set_id, 'debug.src') AS src,
                          extract_arg(arg_set_id, 'debug.dst') AS dst,
                          extract_arg(arg_set_id, 'debug.end_reason') AS end_reason,
                          COALESCE(extract_arg(arg_set_id, 'debug.incomplete') = 'true', 0) AS incomplete
                        FROM slice
                        WHERE category = 'anettrace.flow'
                        ORDER BY name
                        """
                    )
                )
                packet_rows = list(
                    processor.query(
                        """
                        SELECT name, track_id
                        FROM slice
                        WHERE category = 'anettrace.packet'
                        ORDER BY ts
                        """
                    )
                )
                flow_link_rows = list(
                    processor.query("""
                        SELECT COUNT(*) AS count FROM flow f
                        JOIN slice target ON target.id = f.slice_in
                        WHERE target.category != 'anettrace.socket.packet'
                    """)
                )

        expected_by_tag = {
            expected_labels[MODULE.id_value(flow["flow_id"])]: flow for flow in flows
        }
        self.assertEqual(len(flow_rows), 4)
        self.assertEqual(len({row.track_id for row in flow_rows}), 4)
        for row in flow_rows:
            flow = expected_by_tag[row.name]
            self.assertEqual(row.dur, flow["end_ts"] - flow["start_ts"])
            for key in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets"):
                self.assertEqual(getattr(row, key), flow[key])
            self.assertEqual(row.src, f"10.0.0.2:{flow['local_port']}")
            self.assertEqual(row.dst, f"{flow['remote_addr']}:{flow['remote_port']}")
            self.assertEqual(row.end_reason, flow["end_reason"])
            self.assertEqual(bool(row.incomplete), flow["incomplete"])

        self.assertEqual([row.name.split(" · ")[0] for row in packet_rows], expected_visual_order)
        self.assertEqual(len({row.track_id for row in packet_rows}), 1)
        # Packet events on the same connection must not create edges to each
        # other; only each flow lifetime's own begin/end edges remain here.
        self.assertEqual(flow_link_rows[0].count, 4)

    def test_multiple_clock_snapshots_cover_suspend_offset_changes(self) -> None:
        fixture = ROOT / "tests" / "fixtures" / "perfetto-events.jsonl"
        records = MODULE.read_records(fixture)
        second_snapshot = copy.deepcopy(records[0])
        second_snapshot.update(
            monotonic_ns=1_060_000_000,
            boottime_ns=6_160_000_000,
            realtime_ns=1_800_000_005_060_000_000,
        )
        records.insert(-1, second_snapshot)

        trace = Trace()
        trace.ParseFromString(MODULE.PerfettoExporter(records).serialize())

        snapshots = [
            packet.clock_snapshot
            for packet in trace.packet
            if packet.HasField("clock_snapshot")
        ]
        self.assertEqual(len(snapshots), 2)
        trace_end = next(
            packet
            for packet in trace.packet
            if packet.HasField("track_event") and packet.track_event.name == "trace_end"
        )
        self.assertEqual(trace_end.timestamp, 1_070_000_000)
        self.assertEqual(trace_end.timestamp_clock_id, MODULE.CLOCK_MONOTONIC)

    def test_connect_diagnostic_events_are_queryable(self) -> None:
        records = MODULE.read_records(
            ROOT / "tests" / "fixtures" / "connect-diagnostics-events.jsonl"
        )
        encoded = MODULE.PerfettoExporter(records, trace_detail=True).serialize()
        with TemporaryDirectory(prefix="anettrace-connect-") as directory:
            trace_path = Path(directory) / "connect.pftrace"
            trace_path.write_bytes(encoded)
            with TraceProcessor(trace=str(trace_path)) as processor:
                rows = list(
                    processor.query(
                        (ROOT / "tools" / "perfetto_sql" / "connect_diagnostics.sql")
                        .read_text(encoding="utf-8")
                    )
                )

        attempt_ids = {row.attempt_id for row in rows if row.attempt_id}
        self.assertEqual(len(attempt_ids), 8)
        self.assertTrue(any(row.name == "TCP connect attempt" for row in rows))
        self.assertTrue(any(row.name == "connect SO_ERROR" for row in rows))
        self.assertTrue(any(row.name == "connect kernel drop" for row in rows))
        success = next(
            row for row in rows
            if row.name == "TCP connect attempt"
            and row.attempt_id == "0000000000000001"
        )
        self.assertEqual(success.dur, 6_000_000)
        self.assertEqual(success.uid, 10000)
        self.assertEqual(success.tid, 101)
        self.assertEqual(success.fd, 11)
        self.assertTrue(any(row.result == -115 for row in rows))
        self.assertEqual(
            {row.async_pending for row in rows if row.async_pending is not None},
            {0, 1},
        )

        with TemporaryDirectory(prefix="anettrace-connect-metrics-") as directory:
            trace_path = Path(directory) / "connect.pftrace"
            trace_path.write_bytes(encoded)
            with TraceProcessor(trace=str(trace_path)) as processor:
                metrics = list(
                    processor.query(
                        (
                            ROOT
                            / "tools"
                            / "perfetto_sql"
                            / "connect_diagnostics_metrics.sql"
                        ).read_text(encoding="utf-8")
                    )
                )
        self.assertEqual(len(metrics), 8)
        self.assertTrue(all(row.runnable_delay_ns == 0 for row in metrics))
        self.assertTrue(all(row.process_exit_ns == 0 for row in metrics))


if __name__ == "__main__":
    unittest.main()
