#!/usr/bin/env python3
"""Convert Anettrace JSONL metadata into Perfetto TracePacket protobufs."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Iterable

try:
    from perfetto.protos.perfetto.trace.perfetto_trace_pb2 import TrackEvent
    from perfetto.trace_builder.proto_builder import TraceProtoBuilder
except ImportError as error:  # pragma: no cover - exercised by CLI users
    raise SystemExit(
        "missing Python dependency; run: "
        "uv run --with perfetto==0.57.2 tools/anettrace_to_perfetto.py ..."
    ) from error


SCHEMA = "anettrace.perfetto.v1"
CLOCK_REALTIME = 1
CLOCK_MONOTONIC = 3
CLOCK_BOOTTIME = 6


def stable_uuid(*parts: object) -> int:
    digest = hashlib.blake2b(
        "\0".join(str(part) for part in parts).encode(), digest_size=8
    ).digest()
    return int.from_bytes(digest, "little") or 1


def id_value(value: str) -> int:
    return int(value, 16)


def nonzero_id(value: Any) -> int | None:
    if not value:
        return None
    return id_value(str(value)) or None


def network_endpoint(record: dict[str, Any], address_key: str,
                     port_key: str) -> tuple[str, int] | None:
    if not record.get(address_key) or record.get(port_key) is None:
        return None
    address = ipaddress.ip_address(str(record[address_key]))
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address), int(record[port_key])


def flow_prefix(record: dict[str, Any]) -> str:
    protocol = str(record.get("protocol", "")).lower()
    proto_l4 = int(record.get("proto_l4", 0) or 0)
    if proto_l4 == 1 or protocol == "icmp":
        return "icmp"
    if proto_l4 == 58 or protocol == "icmpv6":
        return "icmpv6"
    ports = {
        int(record.get(key, 0) or 0)
        for key in ("sport", "dport", "local_port", "remote_port")
    }
    if protocol in ("dns", "udp-dns"):
        return "dns"
    if protocol == "tcp" or proto_l4 == 6:
        return "tcp"
    if protocol == "udp" or proto_l4 == 17:
        return "dns" if 53 in ports else "udp"
    return "flow"


def format_endpoint(addr: Any, port: Any) -> str:
    if not addr:
        return ""
    text = str(addr)
    p = int(port or 0)
    if not p:
        return text
    return f"[{text}]:{p}" if ":" in text else f"{text}:{p}"


def format_tcp_flags(flags: Any) -> str:
    if isinstance(flags, str) and flags:
        return flags
    val = int(flags or 0)
    out = "".join(ch for bit, ch in ((2, "S"), (1, "F"), (4, "R"), (8, "P"), (16, "A")) if val & bit)
    return out or "."


ERRNO_NAMES = {
    11: "EAGAIN", 115: "EINPROGRESS", 4: "EINTR", 111: "ECONNREFUSED",
    104: "ECONNRESET", 110: "ETIMEDOUT", 32: "EPIPE", 101: "ENETUNREACH",
    113: "EHOSTUNREACH", 107: "ENOTCONN", 103: "ECONNABORTED", 90: "EMSGSIZE",
}


def icmp_is_echo(protocol: int, icmp_type: Any) -> bool:
    if icmp_type is None:
        return False
    t = int(icmp_type)
    return (protocol == 1 and t in (0, 8)) or (protocol == 58 and t in (128, 129))


def format_errno_short(err: int) -> str:
    return ERRNO_NAMES.get(err, f"-{err}")


def packet_flow_anchor(record: dict[str, Any]) -> bool:
    if "flow_anchor" in record:
        return bool(record["flow_anchor"])
    stage = str(record.get("stage", ""))
    protocol = int(record.get("proto_l4", 0) or 0)
    direction = str(record.get("direction", ""))
    if direction == "tx":
        if protocol == 6:
            return stage in ("dev_hard_start_xmit", "ip_output", "ip6_output", "__tcp_transmit_skb")
        return stage in ("dev_hard_start_xmit", "ip_output", "ip6_output")
    if direction == "rx":
        if protocol == 6:
            return stage in ("tcp_v4_rcv", "tcp_v6_rcv")
        return stage in ("udp_rcv", "udpv6_rcv")
    return False


def read_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{line_number}: invalid JSON: {error}") from error
            if record.get("schema") != SCHEMA:
                raise ValueError(
                    f"{path}:{line_number}: unsupported schema {record.get('schema')!r}"
                )
            records.append(record)
    return records


SOCKET_SNAPSHOT_FIELDS = (
    "proto_l4", "state", "state_name", "wqlen", "rqlen",
    "packets_out", "retrans_out", "snd_una",
)


class PerfettoExporter:
    def __init__(
        self,
        records: Iterable[dict[str, Any]],
        *,
        trace_tags: bool = False,
        trace_detail: bool = False,
        socket_overview: bool = False,
    ) -> None:
        self.records = list(records)
        snap_modes = [r.get("trace_mode") for r in self.records if r.get("type") == "clock_snapshot" and r.get("trace_mode")]
        self.trace_tags = trace_tags or any(
            r.get("type") == "clock_snapshot" and (r.get("trace_tags") is True or r.get("trace_mode") == "tags")
            for r in self.records
        )
        self.trace_detail = (not self.trace_tags) and (
            trace_detail or ("detail" in snap_modes)
        )
        self.socket_overview = (not self.trace_tags) and (
            socket_overview or any(
                r.get("type") == "clock_snapshot" and r.get("socket_overview") is True
                for r in self.records
            )
        )
        self.builder = TraceProtoBuilder()
        self.descriptors: set[int] = set()
        self.process_tracks: dict[int, int] = {}
        self.thread_tracks: dict[tuple[int, int], int] = {}
        self.thread_names: dict[tuple[int, int], str] = {}
        self.thread_net_tracks: dict[tuple[int, int], int] = {}
        self.socket_tracks: dict[str, int] = {}
        self.socket_lifetimes: set[str] = set()
        self.socket_state_active: set[str] = set()
        self.closed_sockets: set[str] = set()
        self.flow_tracks: dict[str, int] = {}
        self.flow_labels: dict[str, str] = {}
        self.flow_label_counts = {"tcp": 0, "udp": 0, "dns": 0,
                                  "icmp": 0, "icmpv6": 0, "flow": 0}
        self.active_flows: set[str] = set()
        self.pending_io: dict[tuple[str, str, int], int] = {}
        self.connect_tracks: dict[str, int] = {}
        self.connect_sockets: dict[str, str] = {}
        self.active_connects: set[str] = set()
        self.global_track = stable_uuid("anettrace", "global")
        self.capture_start_monotonic_ns = 0
        self.clock_monotonic_ns: list[int] = []
        self.sequence_started = False
        self.packet_navigation_serial = 0
        self.flow_sockets: dict[int, set[int]] = {}
        self.packet_sockets: dict[tuple[int, str], set[int]] = {}
        self.packet_flows: dict[tuple[int, str], set[int]] = {}
        self.flow_endpoints: dict[int, set[tuple[str, int]]] = {}
        self.socket_owners: dict[int, tuple[int, str]] = {}
        # Older JSONL links carry neither a protocol nor an skb identity kind.
        # A matching UDP ingress at a different timestamp establishes a shared
        # instance: untracked packet IDs include the observation timestamp.
        self.udp_rx_anchors: dict[int, int] = {}
        self.rx_io_calls: set[tuple[int, int]] = set()
        self.index_thread_and_socket_evidence()

    def index_thread_and_socket_evidence(self) -> None:
        owner_candidates: dict[int, list[tuple[int, int, str]]] = {}
        for record in self.records:
            # Older syscall records omit task. Use only the executing thread's
            # own name, never the socket owner's or a waker's name.
            if record.get("task") and record.get("tgid") and record.get("tid"):
                key = (int(record["tgid"]), int(record["tid"]))
                self.thread_names.setdefault(key, str(record["task"]))
            socket = nonzero_id(record.get("socket_id")) or nonzero_id(record.get("owner_socket_id"))
            flow = nonzero_id(record.get("flow_id"))
            packet = nonzero_id(record.get("packet_id"))
            direction = str(record.get("direction", "unknown"))
            packet_key = (packet, direction if direction in ("tx", "rx") else "unknown")
            if self.trace_tags and record.get("type") == "rx_read_start":
                io = nonzero_id(record.get("io_id"))
                call = nonzero_id(record.get("call_id"))
                if io and call:
                    self.rx_io_calls.add((io, call))
            if (self.trace_tags and packet and record.get("type") == "packet_event"
                    and direction == "rx" and int(record.get("proto_l4", 0) or 0) == 17
                    and packet_flow_anchor(record)):
                self.udp_rx_anchors.setdefault(packet, int(record["ts_ns"]))
            if packet and flow:
                self.packet_flows.setdefault(packet_key, set()).add(flow)
            if flow and record.get("type") in ("flow_start", "flow_end"):
                endpoint = network_endpoint(record, "local_addr", "local_port")
                if endpoint:
                    self.flow_endpoints.setdefault(flow, set()).add(endpoint)
            if not socket:
                continue
            if flow:
                self.flow_sockets.setdefault(flow, set()).add(socket)
            if packet:
                self.packet_sockets.setdefault(packet_key, set()).add(socket)
            # Creation identifies the owning process even if a receive packet
            # first appears on a softirq thread. Other records need explicit
            # owner evidence; their current task alone is not ownership.
            tgid = int(record.get("owner_tgid", 0) or 0)
            priority = 1
            if record.get("type") == "socket_create":
                tgid = int(record.get("tgid", 0) or 0)
                priority = 2
            elif record.get("owner_valid") is False:
                tgid = 0
            if tgid:
                task = str(record.get("task", "")) if (
                    priority == 2 or tgid == int(record.get("tgid", 0) or 0)
                ) else ""
                owner_candidates.setdefault(socket, []).append((priority, tgid, task))
        for socket, candidates in owner_candidates.items():
            priority = max(item[0] for item in candidates)
            owners = {item[1] for item in candidates if item[0] == priority}
            if len(owners) == 1:
                tgid = owners.pop()
                task = next((item[2] for item in candidates
                             if item[0] == priority and item[2]), "")
                self.socket_owners[socket] = (tgid, task)

    def packet_socket_id(self, record: dict[str, Any]) -> int | None:
        direct = nonzero_id(record.get("socket_id")) or nonzero_id(record.get("owner_socket_id"))
        if direct:
            return direct
        packet = nonzero_id(record.get("packet_id"))
        direction = str(record.get("direction", "unknown"))
        packet_key = (packet, direction if direction in ("tx", "rx") else "unknown")
        sockets = self.packet_sockets.get(packet_key, set())
        if sockets:
            return next(iter(sockets)) if len(sockets) == 1 else None
        flows = self.packet_flows.get(packet_key, set()).copy()
        flow = nonzero_id(record.get("flow_id"))
        if flow:
            flows.add(flow)
        sockets = set()
        for flow in flows:
            endpoints = self.flow_endpoints.get(flow, set())
            if endpoints:
                # A bidirectional tuple can match the sending socket while a
                # loopback skb is arriving at a different local socket.
                if direction not in ("tx", "rx") or len(endpoints) != 1:
                    continue
                endpoint = network_endpoint(record, "saddr", "sport") if direction == "tx" else (
                    network_endpoint(record, "daddr", "dport"))
                if endpoint and endpoint not in endpoints:
                    continue
            sockets.update(self.flow_sockets.get(flow, ()))
        return next(iter(sockets)) if len(sockets) == 1 else None

    def sequence_packet(self):
        packet = self.builder.add_packet()
        packet.trusted_packet_sequence_id = 1
        if not self.sequence_started:
            packet.sequence_flags = packet.SEQ_INCREMENTAL_STATE_CLEARED
            self.sequence_started = True
        return packet

    def add_clock_snapshot(self, record: dict[str, Any]) -> None:
        packet = self.builder.add_packet()
        snapshot = packet.clock_snapshot
        for clock_id, key in (
            (CLOCK_REALTIME, "realtime_ns"),
            (CLOCK_MONOTONIC, "monotonic_ns"),
            (CLOCK_BOOTTIME, "boottime_ns"),
        ):
            clock = snapshot.clocks.add()
            clock.clock_id = clock_id
            clock.timestamp = int(record[key])
        snapshot.primary_trace_clock = CLOCK_BOOTTIME
        monotonic_ns = int(record["monotonic_ns"])
        if not self.clock_monotonic_ns:
            self.capture_start_monotonic_ns = monotonic_ns
        self.clock_monotonic_ns.append(monotonic_ns)

    def descriptor(self, uuid: int, name: str, parent_uuid: int = 0):
        if uuid in self.descriptors:
            return None
        packet = self.sequence_packet()
        descriptor = packet.track_descriptor
        descriptor.uuid = uuid
        descriptor.name = name
        if parent_uuid:
            descriptor.parent_uuid = parent_uuid
        self.descriptors.add(uuid)
        return descriptor

    def process_track(self, tgid: int, task: str) -> int:
        uuid = self.process_tracks.get(tgid)
        if uuid is not None:
            return uuid
        uuid = stable_uuid("process", tgid)
        descriptor = self.descriptor(uuid, task or f"pid {tgid}")
        assert descriptor is not None
        descriptor.process.pid = tgid
        descriptor.process.process_name = task or f"pid {tgid}"
        self.process_tracks[tgid] = uuid
        return uuid

    def thread_track(self, record: dict[str, Any]) -> int:
        tgid = int(record.get("tgid", 0))
        tid = int(record.get("tid", 0))
        key = (tgid, tid)
        uuid = self.thread_tracks.get(key)
        if uuid is not None:
            return uuid
        task = str(record.get("task") or "")
        name = task or self.thread_names.get(key) or f"tid {tid}"
        process_uuid = self.process_track(tgid, task)
        uuid = stable_uuid("thread", tgid, tid)
        descriptor = self.descriptor(uuid, name, process_uuid)
        assert descriptor is not None
        descriptor.thread.pid = tgid
        descriptor.thread.tid = tid
        descriptor.thread.thread_name = name
        self.thread_names[key] = name
        self.thread_tracks[key] = uuid
        return uuid

    def thread_net_track(self, record: dict[str, Any]) -> int:
        tgid = int(record.get("tgid", 0))
        tid = int(record.get("tid", 0))
        key = (tgid, tid)
        uuid = self.thread_net_tracks.get(key)
        if uuid is not None:
            return uuid
        parent_uuid = self.thread_track(record)
        uuid = stable_uuid("net-thread", tgid, tid)
        self.descriptor(uuid, f"{self.thread_names[key]}-network", parent_uuid)
        self.thread_net_tracks[key] = uuid
        return uuid

    def socket_track(self, socket_id: str, record: dict[str, Any]) -> int:
        uuid = self.socket_tracks.get(socket_id)
        if uuid is not None:
            return uuid
        socket = id_value(socket_id)
        owner = self.socket_owners.get(socket)
        parent_uuid = self.process_track(*owner) if owner else 0
        uuid = stable_uuid("socket", socket)
        self.descriptor(uuid, f"socket {socket_id[-8:]}", parent_uuid)
        self.socket_tracks[socket_id] = uuid
        return uuid

    def socket_packet_track(self, socket: int, record: dict[str, Any]) -> int:
        direction = str(record.get("direction", "unknown"))
        if direction not in ("tx", "rx"):
            direction = "unknown"
        parent = self.socket_track(f"{socket:016x}", record)
        uuid = stable_uuid("socket-packets", socket, direction)
        name = {"tx": "TX packets", "rx": "RX packets"}.get(direction, "Unknown direction packets")
        self.descriptor(uuid, name, parent)
        return uuid

    def flow_track(self, flow_id: str, record: dict[str, Any]) -> int:
        uuid = self.flow_tracks.get(flow_id)
        if uuid is not None:
            return uuid
        owner_tgid = int(record.get("owner_tgid", record.get("tgid", 0)))
        task = str(record.get("task", ""))
        socket_id = str(record.get("socket_id", ""))
        parent_uuid = (
            self.socket_track(socket_id, record)
            if socket_id and int(socket_id, 16)
            else self.process_track(owner_tgid, task)
        )
        uuid = stable_uuid("flow", flow_id)
        name = (
            f"{self.flow_label(flow_id, record)} "
            f"{record.get('protocol', 'tcp')} "
            f"{record.get('local_addr', '')}:{record.get('local_port', 0)} -> "
            f"{record.get('remote_addr', '')}:{record.get('remote_port', 0)}"
        )
        self.descriptor(uuid, name, parent_uuid)
        self.flow_tracks[flow_id] = uuid
        return uuid

    def flow_label(self, flow_id: str, record: dict[str, Any]) -> str:
        if not nonzero_id(flow_id):
            return flow_prefix(record)
        label = self.flow_labels.get(flow_id)
        if label is not None:
            return label
        prefix = flow_prefix(record)
        label = str(record.get("flow_tag", ""))
        if label:
            tag_prefix, _, sequence = label.rpartition("-")
            if tag_prefix in self.flow_label_counts and sequence.isdigit():
                self.flow_label_counts[tag_prefix] = max(
                    self.flow_label_counts[tag_prefix], int(sequence))
        else:
            self.flow_label_counts[prefix] += 1
            label = f"{prefix}-{self.flow_label_counts[prefix]}"
        self.flow_labels[flow_id] = label
        return label

    def chain_record(self, record: dict[str, Any]) -> dict[str, Any]:
        result = dict(record)
        flow_id = str(record.get("flow_id", ""))
        if nonzero_id(flow_id):
            result["flow_tag"] = self.flow_label(flow_id, record)
        if not nonzero_id(result.get("socket_id")) and nonzero_id(record.get("owner_socket_id")):
            result["socket_id"] = record["owner_socket_id"]
        return result

    def chain_name(self, record: dict[str, Any], name: str) -> str:
        tag = record.get("flow_tag")
        return f"{tag} · {name}" if tag else name

    def connect_track(self, attempt_id: str, record: dict[str, Any]) -> int:
        uuid = self.connect_tracks.get(attempt_id)
        if uuid is not None:
            return uuid
        parent_uuid = self.thread_track(record)
        uuid = stable_uuid("connect", attempt_id)
        self.descriptor(uuid, f"connect {attempt_id[-8:]}", parent_uuid)
        self.connect_tracks[attempt_id] = uuid
        return uuid

    def connect_attempt_id(self, record: dict[str, Any]) -> str:
        attempt_id = str(record.get("attempt_id", ""))
        if attempt_id:
            return attempt_id
        socket_id = str(
            record.get("socket_instance_id")
            or record.get("socket_id")
            or record.get("owner_socket_id")
            or ""
        )
        return self.connect_sockets.get(socket_id, "")

    def timestamp(self, monotonic_ns: int) -> int:
        if not self.clock_monotonic_ns:
            raise ValueError("cannot emit an event without a clock snapshot")
        if monotonic_ns < self.clock_monotonic_ns[0]:
            raise ValueError("event timestamp precedes the first clock snapshot")
        return monotonic_ns

    def add_annotations(self, event, record: dict[str, Any], keys: Iterable[str]) -> None:
        for key in keys:
            if key not in record:
                continue
            value = record[key]
            annotation = event.debug_annotations.add()
            annotation.name = key
            # Searchable values with one field per argument in the details UI.
            annotation.string_value = (
                str(value).lower() if isinstance(value, bool) else str(value)
            )

    def event(
        self,
        ts_ns: int,
        track_uuid: int,
        event_type: int,
        name: str = "",
        category: str = "anettrace",
        flow_id: int | None = None,
        terminating_flow: bool = False,
        linked_flow_ids: Iterable[int] = (),
        correlation_id: int | None = None,
        annotations: tuple[dict[str, Any], Iterable[str]] | None = None,
    ) -> None:
        packet = self.sequence_packet()
        packet.timestamp = self.timestamp(ts_ns)
        packet.timestamp_clock_id = CLOCK_MONOTONIC
        track_event = packet.track_event
        track_event.type = event_type
        track_event.track_uuid = track_uuid
        if name:
            track_event.name = name
        track_event.categories.append(category)
        if flow_id and not self.trace_tags:
            if terminating_flow:
                track_event.terminating_flow_ids.append(flow_id)
            else:
                track_event.flow_ids.append(flow_id)
        for linked_flow_id in linked_flow_ids:
            if not self.trace_tags and linked_flow_id and linked_flow_id not in track_event.flow_ids:
                track_event.flow_ids.append(linked_flow_id)
        if correlation_id:
            track_event.correlation_id = correlation_id
        if annotations:
            self.add_annotations(track_event, annotations[0], annotations[1])

    def export_socket_create(self, record: dict[str, Any]) -> None:
        if self.trace_tags:
            return
        net_track = self.thread_net_track(record)
        socket_id = str(record["socket_id"])
        args = {"sock": socket_id}
        if self.trace_detail:
            args["cpu"] = record.get("cpu")
            args["uid"] = record.get("uid")
        self.event(
            int(record["start_ts_ns"]),
            net_track,
            TrackEvent.TYPE_SLICE_BEGIN,
            "sock alloc",
            "anettrace.socket",
            annotations=(args, tuple(k for k, v in args.items() if v is not None)),
        )
        self.event(
            int(record["ts_ns"]),
            net_track,
            TrackEvent.TYPE_SLICE_END,
            category="anettrace.socket",
        )

    def _close_socket_state(self, socket_id: str, ts_ns: int) -> None:
        if socket_id in self.socket_state_active and socket_id in self.socket_tracks:
            self.event(
                ts_ns,
                self.socket_tracks[socket_id],
                TrackEvent.TYPE_SLICE_END,
                category="anettrace.socket.state",
            )
            self.socket_state_active.discard(socket_id)

    def export_socket_state(self, record: dict[str, Any]) -> None:
        if self.trace_tags:
            return
        record = self.chain_record(record)
        socket_id = str(record["socket_id"])
        socket_track = self.socket_track(socket_id, record)
        ts_ns = int(record["ts_ns"])
        self._close_socket_state(socket_id, ts_ns)
        if record.get("terminal"):
            self.closed_sockets.add(socket_id)
            return
        src = format_endpoint(record.get("saddr"), record.get("sport"))
        dst = format_endpoint(record.get("daddr"), record.get("dport"))
        tag = str(record.get("flow_tag", ""))
        new_state = str(record.get("new_state_name", "UNKNOWN"))
        parts = [new_state]
        if tag:
            parts.append(tag)
        if dst:
            parts.append(dst)
        args: dict[str, Any] = {"sock": socket_id}
        if tag:
            args["flow"] = tag
        if src:
            args["src"] = src
        if dst:
            args["dst"] = dst
        if self.trace_detail:
            for k in ("cpu", "uid", *SOCKET_SNAPSHOT_FIELDS):
                if k in record:
                    args[k] = record[k]
        self.event(
            ts_ns,
            socket_track,
            TrackEvent.TYPE_SLICE_BEGIN,
            " · ".join(parts),
            "anettrace.socket.state",
            annotations=(args, tuple(args.keys())),
        )
        self.socket_state_active.add(socket_id)

    def export_socket_event(self, record: dict[str, Any]) -> None:
        if self.trace_tags:
            return
        record = self.chain_record(record)
        socket_id = str(record["socket_id"])
        ts_ns = int(record["ts_ns"])
        if record.get("terminal"):
            self._close_socket_state(socket_id, ts_ns)
            self.closed_sockets.add(socket_id)
            if not self.trace_detail:
                return
        src = format_endpoint(record.get("saddr"), record.get("sport"))
        dst = format_endpoint(record.get("daddr"), record.get("dport"))
        tag = str(record.get("flow_tag", ""))
        stage = str(record["stage"])
        if not self.trace_detail:
            label = {"TCP socket close": "CLOSE", "tcp_close": "CLOSE",
                     "tcp_retransmit_skb": "RETRANS"}.get(stage, stage)
            if "reset" in stage.lower():
                label = "RST"
            name = f"{label} {tag}" if tag else label
        else:
            name = self.chain_name(record, stage)
        args: dict[str, Any] = {"sock": socket_id}
        if tag:
            args["flow"] = tag
        if src:
            args["src"] = src
        if dst:
            args["dst"] = dst
        if self.trace_detail:
            for k in ("cpu", "uid", *SOCKET_SNAPSHOT_FIELDS):
                if k in record:
                    args[k] = record[k]
        for k in ("reset_reason", "first_rtt_us", "last_rtt_us"):
            if k in record:
                args[k] = record[k]
        self.event(
            ts_ns,
            self.thread_net_track(record),
            TrackEvent.TYPE_INSTANT,
            name,
            "anettrace.socket",
            annotations=(args, tuple(args.keys())),
        )

    def export_packet_event(self, record: dict[str, Any]) -> None:
        stage_raw = str(record.get("stage", ""))
        rx_copy = stage_raw in (
            "APP-RX", "socket data copy to application",
            "UDP receive buffer release", "skb_consume_udp",
            "skb_copy_datagram_iter", "skb_copy_and_csum_datagram_msg",
        )
        if self.trace_tags and not (
            packet_flow_anchor(record)
            or rx_copy
            or (int(record.get("proto_l4", 0)) in (1, 58)
                and stage_raw.split(".")[0] in (
                    "dev_hard_start_xmit", "ip_output", "ip6_output",
                    "icmp_rcv", "icmpv6_rcv", "ICMP TX", "ICMP RX",
                    "ICMPv6 TX", "ICMPv6 RX", "ICMP packet send",
                    "ICMP packet receive", "ICMPv6 packet send", "ICMPv6 packet receive"))
        ):
            return
        packet_id = str(record["packet_id"])
        flow_id = str(record.get("flow_id", "0"))
        packet_record = self.chain_record(record)
        tag = packet_record.get("flow_tag") or flow_prefix(record)
        protocol = int(record.get("proto_l4", 0) or 0)
        direction = str(record.get("direction", "unknown"))
        dir_tag = {"tx": "TX", "rx": "RX"}.get(direction, "PKT")
        dropped = bool(record.get("dropped"))
        pkt_len = int(record.get("pkt_len", 0) or 0)
        copy_bytes = int(record.get("copy_bytes", 0) or 0)
        flags_str = str(record.get("tcp_flags_str") or (format_tcp_flags(record.get("tcp_flags")) if protocol == 6 else ""))
        ip_id_hex = str(record.get("ip_id_hex", ""))
        if not ip_id_hex and record.get("ip_id") is not None and int(record.get("proto_l3", 0) or 0) == 0x0800:
            ip_id_hex = f"0x{int(record['ip_id']):04x}"
        dns_id_hex = str(record.get("dns_transaction_id_hex", ""))
        if not dns_id_hex and record.get("dns_transaction_id") is not None:
            dns_id_hex = f"0x{int(record['dns_transaction_id']):04x}"

        if dropped:
            dname = str(record.get("drop_reason_name", ""))
            name = f"DROP {tag} {dname}".strip()
        elif rx_copy and not self.trace_detail:
            sz = copy_bytes or pkt_len
            name = f"APP-RX {tag} ({sz}B)" if sz else f"APP-RX {tag}"
        elif self.trace_detail:
            if protocol == 6:
                name = f"{tag} · {stage_raw} [{flags_str}] seq={record.get('tcp_seq', 0)}"
            elif dns_id_hex:
                name = f"{tag} · {stage_raw} {dns_id_hex}"
            else:
                name = f"{tag} · {stage_raw}"
        elif protocol == 6:
            tail = f"id={ip_id_hex}" if ip_id_hex else (f"{pkt_len}B" if pkt_len else "")
            name = f"{dir_tag} {tag} [{flags_str}] seq={record.get('tcp_seq', 0)}" + (f" {tail}" if tail else "")
        elif dns_id_hex:
            name = f"{dir_tag} {tag} {dns_id_hex}"
        elif protocol == 17:
            tail = f"id={ip_id_hex}" if ip_id_hex else ""
            sz = f"{pkt_len}B" if pkt_len else ""
            extra = " ".join(p for p in (sz, tail) if p)
            name = f"{dir_tag} {tag}" + (f" {extra}" if extra else "")
        elif protocol in (1, 58):
            if icmp_is_echo(protocol, record.get("icmp_type")) and record.get("icmp_id") is not None:
                name = f"{dir_tag} {tag} t={record.get('icmp_type')} id={record.get('icmp_id')} seq={record.get('icmp_seq')}"
            else:
                name = f"{dir_tag} {tag} t={record.get('icmp_type')} c={record.get('icmp_code')}"
        else:
            name = f"{tag} · {stage_raw}"

        source_track = self.thread_net_track(record)
        socket = self.packet_socket_id(record)
        call_val = nonzero_id(record.get("call_id"))
        args: dict[str, Any] = {"pkt": packet_id}
        if tag:
            args["flow"] = tag
        if socket:
            args["sock"] = f"{socket:016x}"
        if call_val:
            args["call"] = str(record["call_id"])
        args["dir"] = direction
        if record.get("ifname"):
            args["dev"] = str(record["ifname"])
        src = str(record.get("saddr", "")) if protocol in (1, 58) else format_endpoint(record.get("saddr"), record.get("sport"))
        dst = str(record.get("daddr", "")) if protocol in (1, 58) else format_endpoint(record.get("daddr"), record.get("dport"))
        if src:
            args["src"] = src
        if dst:
            args["dst"] = dst
        if pkt_len:
            args["len"] = pkt_len
        if rx_copy and copy_bytes:
            args["copy"] = copy_bytes
        if ip_id_hex:
            args["ip_id"] = ip_id_hex
        if protocol == 6:
            if record.get("tcp_seq") is not None:
                args["seq"] = record["tcp_seq"]
            if record.get("tcp_ack") is not None:
                args["ack"] = record["tcp_ack"]
            args["flags"] = flags_str
        elif dns_id_hex:
            args["dns_id"] = dns_id_hex
        elif protocol in (1, 58):
            if icmp_is_echo(protocol, record.get("icmp_type")) and record.get("icmp_id") is not None:
                args["icmp"] = f"type={record.get('icmp_type')} code={record.get('icmp_code')} id={record.get('icmp_id')} seq={record.get('icmp_seq')}"
            else:
                args["icmp"] = f"type={record.get('icmp_type')} code={record.get('icmp_code')}"
        if dropped and record.get("drop_reason") is not None:
            dname = str(record.get("drop_reason_name") or "unknown")
            args["drop_reason"] = f"{dname}({record['drop_reason']})"
            if self.trace_detail and record.get("drop_location_id"):
                args["drop_location_id"] = record["drop_location_id"]
        if self.trace_detail:
            args["stage"] = stage_raw
            if record.get("skb_id"):
                args["skb_id"] = record["skb_id"]
            if nonzero_id(flow_id):
                args["flow_id"] = flow_id
            if nonzero_id(record.get("io_id")):
                args["io_id"] = record["io_id"]
            for k in ("cpu", "uid", "owner_tid", "owner_tgid", "owner_uid",
                      "netns", "mark", "qdisc_qlen", "netdev_queue_state",
                      "qdisc_flags", "qdisc_last_update_jiffies"):
                if record.get(k) not in (None, 0, ""):
                    args[k] = record[k]

        navigation_id = None
        if socket and self.socket_overview:
            self.packet_navigation_serial += 1
            navigation_id = stable_uuid("socket-packet-navigation", self.packet_navigation_serial)
            args["navigation_id"] = f"{navigation_id:016x}"
        self.event(
            int(record["ts_ns"]),
            source_track,
            TrackEvent.TYPE_INSTANT,
            name,
            "anettrace.packet.drop" if dropped else "anettrace.packet",
            id_value(packet_id) if self.trace_detail else None,
            bool(record.get("terminal")),
            correlation_id=id_value(flow_id),
            linked_flow_ids=(navigation_id,) if navigation_id else (),
            annotations=(args, tuple(args.keys())),
        )
        if socket and self.socket_overview:
            overview = dict(args, sock=f"{socket:016x}",
                            source_tid=int(record.get("tid", 0)),
                            source_tgid=int(record.get("tgid", 0)),
                            source_ts_ns=int(record["ts_ns"]), source_track_uuid=f"{source_track:016x}")
            self.event(
                int(record["ts_ns"]), self.socket_packet_track(socket, record),
                TrackEvent.TYPE_INSTANT, name,
                "anettrace.socket.packet", flow_id=navigation_id, terminating_flow=True,
                annotations=(overview, tuple(overview.keys())),
            )

    def export_packet_io_link(self, record: dict[str, Any]) -> None:
        # Packet and APP-RX events already carry call_id directly; avoid duplicate glue triangles.
        return

    def export_socket_flow_link(self, record: dict[str, Any]) -> None:
        return

    def export_io_complete(self, record: dict[str, Any]) -> None:
        return

    def export_rx_handoff(self, record: dict[str, Any]) -> None:
        if self.trace_tags:
            return
        record = self.chain_record(record)
        tag = str(record.get("flow_tag", ""))
        src = format_endpoint(record.get("saddr"), record.get("sport"))
        dst = format_endpoint(record.get("daddr"), record.get("dport"))
        args: dict[str, Any] = {}
        if nonzero_id(record.get("socket_id")):
            args["sock"] = record["socket_id"]
        if tag:
            args["flow"] = tag
        if src:
            args["src"] = src
        if dst:
            args["dst"] = dst
        self.event(
            int(record["ts_ns"]), self.thread_net_track(record), TrackEvent.TYPE_INSTANT,
            f"RDY {tag or 'sock'}", "anettrace.rx.handoff",
            annotations=(args, tuple(args.keys())),
        )

    def export_connect_event(self, record: dict[str, Any]) -> None:
        record_type = str(record["type"])
        attempt_id = self.connect_attempt_id(record)
        if not attempt_id:
            return
        track = self.connect_track(attempt_id, record)
        event_record = dict(record)
        event_record["attempt_id"] = attempt_id
        annotation_keys = tuple(
            key
            for key in event_record
            if key not in ("schema", "type", "task", "ts_ns")
        )
        ts_ns = int(record["ts_ns"])
        flow_id = id_value(attempt_id)

        if record_type == "connect_attempt_start":
            self.event(
                ts_ns,
                track,
                TrackEvent.TYPE_SLICE_BEGIN,
                "TCP connect attempt",
                "anettrace.connect",
                flow_id=flow_id,
                correlation_id=flow_id,
                annotations=(event_record, annotation_keys),
            )
            self.active_connects.add(attempt_id)
            return

        if record_type == "connect_socket":
            socket_id = str(record["socket_instance_id"])
            self.connect_sockets[socket_id] = attempt_id

        should_close = (
            (
                record_type == "connect_so_error"
                and int(record.get("error", 0)) not in (114, 115)
            )
            or record_type == "connect_cancel"
            or (
                record_type == "connect_attempt_end"
                and not bool(record.get("async_pending", False))
            )
        )
        name = {
            "connect_socket": "connect socket associated",
            "connect_attempt_end": "connect syscall returned",
            "connect_so_error": "connect SO_ERROR",
            "connect_reset": "connect reset",
            "connect_drop": "connect kernel drop",
            "connect_retransmit": "connect retransmit",
            "connect_rtt": "connect RTT",
            "connect_sched_delay": "connect scheduler delay",
            "connect_cancel": "connect cancelled",
        }.get(record_type, record_type)
        self.event(
            ts_ns,
            track,
            TrackEvent.TYPE_INSTANT,
            name,
            "anettrace.connect",
            flow_id=flow_id,
            correlation_id=flow_id,
            annotations=(event_record, annotation_keys),
        )
        if should_close and attempt_id in self.active_connects:
            self.event(
                ts_ns,
                track,
                TrackEvent.TYPE_SLICE_END,
                category="anettrace.connect",
                flow_id=flow_id,
                terminating_flow=True,
            )
            self.active_connects.remove(attempt_id)

    def export_connect_socket_state(self, record: dict[str, Any]) -> None:
        attempt_id = self.connect_attempt_id(record)
        if not attempt_id:
            return
        event_record = dict(record)
        event_record["attempt_id"] = attempt_id
        self.event(
            int(record["ts_ns"]),
            self.connect_track(attempt_id, event_record),
            TrackEvent.TYPE_INSTANT,
            f"connect state {record.get('new_state_name', 'UNKNOWN')}",
            "anettrace.connect",
            flow_id=id_value(attempt_id),
            correlation_id=id_value(attempt_id),
            annotations=(
                event_record,
                (
                    "attempt_id",
                    "socket_id",
                    "old_state",
                    "old_state_name",
                    "new_state",
                    "new_state_name",
                ),
            ),
        )

    def export_flow_start(self, record: dict[str, Any]) -> None:
        if not self.trace_detail:
            return
        flow_id = str(record["flow_id"])
        flow_record = dict(record)
        flow_record["flow_tag"] = self.flow_label(flow_id, record)
        args: dict[str, Any] = {
            "flow": flow_record["flow_tag"],
            "flow_id": flow_id,
            "src": format_endpoint(record.get("local_addr"), record.get("local_port")),
            "dst": format_endpoint(record.get("remote_addr"), record.get("remote_port")),
        }
        if nonzero_id(record.get("socket_id")):
            args["sock"] = record["socket_id"]
        self.event(
            int(record["ts_ns"]),
            self.flow_track(flow_id, flow_record),
            TrackEvent.TYPE_SLICE_BEGIN,
            flow_record["flow_tag"],
            "anettrace.flow",
            flow_id=id_value(flow_id),
            correlation_id=id_value(flow_id),
            annotations=(args, tuple(k for k, v in args.items() if v)),
        )
        self.active_flows.add(flow_id)

    def export_flow_end(self, record: dict[str, Any]) -> None:
        if not self.trace_detail:
            return
        flow_id = str(record["flow_id"])
        track = self.flow_tracks.get(flow_id)
        if track is None:
            return
        args: dict[str, Any] = {"dur_us": int(record.get("duration_ns", 0)) // 1000}
        for key in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets", "end_reason"):
            if record.get(key) not in (None, 0, ""):
                args[key] = record[key]
        if record.get("incomplete"):
            args["incomplete"] = True
        self.event(
            int(record["ts_ns"]),
            track,
            TrackEvent.TYPE_SLICE_END,
            category="anettrace.flow",
            flow_id=id_value(flow_id),
            terminating_flow=True,
            annotations=(args, tuple(args.keys())),
        )
        self.active_flows.discard(flow_id)

    def export_io_start(self, record: dict[str, Any], direction: str) -> None:
        if not self.trace_detail:
            return
        record = self.chain_record(record)
        key = (direction, str(record.get("io_id") or record["stage"]), int(record["tid"]))
        track = self.thread_net_track(record)
        category = f"anettrace.{direction}.{'write' if direction == 'tx' else 'read'}"
        if key in self.pending_io:
            self.event(int(record["ts_ns"]), self.pending_io[key], TrackEvent.TYPE_SLICE_END, category=category)
        args: dict[str, Any] = {}
        if nonzero_id(record.get("io_id")):
            args["io_id"] = record["io_id"]
        if nonzero_id(record.get("call_id")):
            args["call"] = record["call_id"]
        if nonzero_id(record.get("socket_id")):
            args["sock"] = record["socket_id"]
        if record.get("flow_tag"):
            args["flow"] = record["flow_tag"]
        self.event(
            int(record["ts_ns"]),
            track,
            TrackEvent.TYPE_SLICE_BEGIN,
            self.chain_name(record, str(record["stage"])),
            category,
            flow_id=id_value(str(record["io_id"])) if record.get("io_id") else None,
            linked_flow_ids=(nonzero_id(record.get("call_id")) or 0,),
            annotations=(args, tuple(args.keys())),
        )
        self.pending_io[key] = track

    def export_io_end(self, record: dict[str, Any], direction: str) -> None:
        if not self.trace_detail:
            return
        record = self.chain_record(record)
        key = (direction, str(record.get("io_id") or record["stage"]), int(record["tid"]))
        track = self.pending_io.pop(key, None)
        if track is None:
            return
        category = f"anettrace.{direction}.{'write' if direction == 'tx' else 'read'}"
        args: dict[str, Any] = {}
        if record.get("incomplete"):
            args["incomplete"] = True
        else:
            if record.get("bytes"):
                args["bytes"] = record["bytes"]
            if record.get("error"):
                args["error"] = format_errno_short(int(record["error"]))
        self.event(
            int(record["ts_ns"]),
            track,
            TrackEvent.TYPE_SLICE_END,
            category=category,
            annotations=(args, tuple(args.keys())) if args else None,
        )

    def export_network_syscall(self, record: dict[str, Any]) -> None:
        record = self.chain_record(record)
        start = int(record["start_ts_ns"])
        end = int(record["ts_ns"])
        if end < start:
            raise ValueError("network syscall ends before it starts")
        track = self.thread_net_track(record)
        syscall = str(record["syscall"])
        dir_tag = "TX" if syscall.startswith(("send", "write")) else "RX"
        tag = str(record.get("flow_tag", ""))
        incomplete = bool(record.get("incomplete"))
        error = int(record.get("error", 0) or 0)
        batch = record.get("result_unit") == "messages"
        if incomplete:
            outcome = "incomplete"
        elif error:
            outcome = format_errno_short(error)
        elif batch:
            outcome = f"{record.get('result', 0)}msg"
        else:
            outcome = f"{int(record.get('bytes', 0) or 0)}B"
        name = f"{dir_tag} {syscall} {tag} ({outcome})" if tag else f"{dir_tag} {syscall} fd={record.get('fd', -1)} ({outcome})"
        args: dict[str, Any] = {}
        if nonzero_id(record.get("call_id")):
            args["call"] = record["call_id"]
        if nonzero_id(record.get("socket_id")):
            args["sock"] = record["socket_id"]
        if tag:
            args["flow"] = tag
        if record.get("fd") is not None:
            args["fd"] = record["fd"]
        if record.get("requested_valid"):
            args["req"] = record.get("requested_bytes")
        if incomplete:
            args["incomplete"] = True
        elif error:
            args["error"] = format_errno_short(error)
        elif batch:
            args["result"] = record.get("result")
        else:
            args["bytes"] = int(record.get("bytes", 0) or 0)
        args["dur_us"] = (end - start) // 1000
        for wk in ("wakeup_status", "waking_ts_ns", "wakeup_ts_ns", "run_start_ts_ns",
                   "waking_cpu", "run_cpu", "waking_context", "waker_tid", "waker_tgid", "waker_task"):
            if record.get(wk) not in (None, "", 0):
                args[wk] = record[wk]
        self.event(
            start, track, TrackEvent.TYPE_SLICE_BEGIN, name,
            "anettrace.syscall",
            flow_id=id_value(str(record["call_id"])) if (self.trace_detail and record.get("call_id")) else None,
            annotations=(args, tuple(args.keys())),
        )
        self.event(end, track, TrackEvent.TYPE_SLICE_END, category="anettrace.syscall")

    def export_meta_event(self, record: dict[str, Any]) -> None:
        self.descriptor(self.global_track, "Anettrace metadata")
        self.event(
            int(record.get("ts_ns", self.capture_start_monotonic_ns)),
            self.global_track,
            TrackEvent.TYPE_INSTANT,
            str(record["type"]),
            "anettrace.metadata",
            annotations=(record, tuple(key for key in record if key != "schema")),
        )

    def serialize(self) -> bytes:
        clocks = [record for record in self.records if record.get("type") == "clock_snapshot"]
        if not clocks:
            raise ValueError("input has no clock_snapshot record")
        previous_monotonic = -1
        for record in clocks:
            monotonic_ns = int(record["monotonic_ns"])
            if monotonic_ns <= previous_monotonic:
                raise ValueError("clock snapshots must be strictly monotonic")
            self.add_clock_snapshot(record)
            previous_monotonic = monotonic_ns
        for record in self.records:
            record_type = record.get("type")
            if record_type == "clock_snapshot":
                continue
            if record_type == "cpu_frequency":
                # Match linux.sys_stats. The index in cpufreq_khz is the CPU ID.
                packet = self.builder.add_packet()
                packet.timestamp = int(record["ts_ns"])
                packet.timestamp_clock_id = CLOCK_MONOTONIC
                packet.sys_stats.cpufreq_khz.extend(record["cpufreq_khz"])
                continue
            if self.trace_tags and record_type not in (
                "socket_create", "packet_event", "packet_io_link", "network_syscall",
                "lost_events", "trace_end", "rx_context", "probe_status",
            ):
                continue
            if record_type == "socket_create":
                self.export_socket_create(record)
            elif record_type == "socket_state":
                self.export_socket_state(record)
                self.export_connect_socket_state(record)
            elif record_type == "socket_event":
                self.export_socket_event(record)
            elif record_type == "packet_event":
                self.export_packet_event(record)
            elif record_type == "packet_io_link":
                self.export_packet_io_link(record)
            elif record_type == "socket_flow_link":
                self.export_socket_flow_link(record)
            elif record_type == "io_complete":
                self.export_io_complete(record)
            elif record_type == "rx_handoff":
                self.export_rx_handoff(record)
            elif record_type == "flow_start":
                self.export_flow_start(record)
            elif record_type == "flow_end":
                self.export_flow_end(record)
            elif record_type == "rx_read_start":
                self.export_io_start(record, "rx")
            elif record_type == "rx_read_end":
                self.export_io_end(record, "rx")
            elif record_type == "tx_write_start":
                self.export_io_start(record, "tx")
            elif record_type == "tx_write_end":
                self.export_io_end(record, "tx")
            elif record_type == "network_syscall":
                self.export_network_syscall(record)
            elif record_type.startswith("connect_"):
                self.export_connect_event(record)
            elif record_type in ("lost_events", "trace_end", "rx_context", "probe_status"):
                if record_type == "trace_end" and record.get("ts_ns"):
                    for socket_id in tuple(self.socket_state_active):
                        self._close_socket_state(socket_id, int(record["ts_ns"]))
                    for socket_id in tuple(self.socket_lifetimes):
                        self.event(
                            int(record["ts_ns"]),
                            self.socket_tracks[socket_id],
                            TrackEvent.TYPE_SLICE_END,
                            category="anettrace.socket",
                            flow_id=id_value(socket_id),
                            terminating_flow=True,
                        )
                        self.socket_lifetimes.remove(socket_id)
                    for track in tuple(self.pending_io.values()):
                        self.event(
                            int(record["ts_ns"]),
                            track,
                            TrackEvent.TYPE_SLICE_END,
                            category="anettrace.io",
                        )
                    self.pending_io.clear()
                    for attempt_id in tuple(self.active_connects):
                        self.event(
                            int(record["ts_ns"]),
                            self.connect_tracks[attempt_id],
                            TrackEvent.TYPE_SLICE_END,
                            category="anettrace.connect",
                            flow_id=id_value(attempt_id),
                            terminating_flow=True,
                        )
                        self.active_connects.remove(attempt_id)
                self.export_meta_event(record)
        return self.builder.serialize()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Anettrace JSONL event file")
    parser.add_argument("output", type=Path, help="output Perfetto .pftrace file")
    parser.add_argument("--trace-tags", action="store_true",
                        help="minimal network tags without arrows or extra tracks")
    parser.add_argument("--trace-detail", action="store_true",
                        help="detailed network stages and kernel metadata")
    parser.add_argument("--socket-overview", action="store_true",
                        help="emit per-socket TX/RX mirror tracks")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        records = read_records(args.input)
        encoded = PerfettoExporter(
            records,
            trace_tags=args.trace_tags,
            trace_detail=args.trace_detail,
            socket_overview=args.socket_overview,
        ).serialize()
        args.output.write_bytes(encoded)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"wrote {args.output} ({len(encoded)} bytes, {len(records)} records)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
