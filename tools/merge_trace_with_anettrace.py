#!/usr/bin/env python3
# SPDX-License-Identifier: MulanPSL-2.0
"""Strictly merge a system trace with Anettrace JSONL or Perfetto data."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

try:
    from google.protobuf import proto
    from google.protobuf.message import DecodeError
    from perfetto.protos.perfetto.trace.perfetto_trace_pb2 import TracePacket
    from perfetto.trace_processor import TraceProcessor, TraceProcessorConfig
except ImportError as error:  # pragma: no cover - exercised by CLI users
    raise SystemExit(
        "missing Python dependency; run: uv run --with perfetto==0.57.2 "
        "python tools/merge_trace_with_anettrace.py ..."
    ) from error

from anettrace_to_perfetto import PerfettoExporter, read_records


ROOT = Path(__file__).resolve().parents[1]
INTEGRITY_SQL = ROOT / "tools" / "perfetto_sql" / "anettrace_integrity.sql"
REPORT_SCHEMA = "anettrace.merge.v1"
ERROR_STATS = (
    "clock_sync_unrelatable_clock_domains",
    "clock_sync_failure_no_path",
    "trace_sorter_negative_timestamp_dropped",
    "sorter_push_event_out_of_order",
)
LOSS_STATS = ("overwritten_bytes", "lost_buffer_chunks", "lost_ftrace_events",
              "missing_sched_switch", "network_lost_events", "data_loss_total")


class MergeError(RuntimeError):
    """A merge or integrity failure that should be shown to the user."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {
        "path": str(path.resolve()),
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def run(command: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(list(command), text=True, capture_output=True)
    except OSError as error:
        raise MergeError(f"failed to run {command[0]}: {error}") from error
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise MergeError(
            f"command failed ({result.returncode}): {' '.join(command)}"
            + (f": {detail}" if detail else "")
        )
    return result


def validate_native_trace(path: Path, read_markers: list[tuple[int, int]] | None = None) -> int:
    if not path.is_file() or path.stat().st_size == 0:
        raise MergeError(f"trace is missing or empty: {path}")
    # Trace is a stream of length-delimited field 1 records. Parsing it as
    # one protobuf exhausts memory and fails once a capture reaches 2 GiB.
    count = 0
    sequences: set[tuple[int, int]] = set()
    try:
        with path.open("rb") as source:
            while tag := source.read(1):
                start = source.tell() - 1
                packet = proto.parse_length_prefixed(TracePacket, source) if tag == b"\x0a" else None
                if packet is None:
                    raise ValueError("invalid Trace.packet framing")
                # The first packet can carry the loss flag even on legacy
                # producers with no explicit first_packet_on_sequence field.
                sequence = packet.machine_id, packet.trusted_packet_sequence_id
                if packet.previous_packet_dropped and (
                    packet.previous_packet_dropped > 1 or not packet.trusted_packet_sequence_id
                    or (sequence in sequences and not packet.first_packet_on_sequence)
                ):
                    raise MergeError(f"Perfetto packet loss in sequence {sequence} at byte {start}: {path}")
                sequences.add(sequence)
                if packet.HasField("trace_stats"):
                    stats = packet.trace_stats
                    if stats.flushes_failed or stats.final_flush_outcome == 2 or any(
                        b.bytes_overwritten or b.chunks_overwritten or b.chunks_discarded
                        or b.patches_failed or b.abi_violations or b.trace_writer_packet_loss
                        for b in stats.buffer_stats
                    ):
                        raise MergeError(f"Perfetto buffer loss or failed flush at byte {start}: {path}")
                if packet.HasField("ftrace_events") and (packet.ftrace_events.lost_events or packet.ftrace_events.error):
                    raise MergeError(f"Perfetto ftrace event loss at byte {start}: {path}")
                if read_markers is not None and packet.service_event.read_tracing_buffers_completed:
                    read_markers.append((start, source.tell()))
                count += 1
    except (DecodeError, ValueError, OverflowError) as error:
        raise MergeError(f"not an uncompressed native Perfetto trace: {path}") from error
    if not count:
        raise MergeError(f"Perfetto trace has no TracePacket records: {path}")
    return count


def summarize_events(records: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    trace_end: list[dict[str, Any]] = []
    for record in records:
        event_type = record.get("type")
        if not isinstance(event_type, str):
            raise MergeError("Anettrace JSONL contains a record without type")
        counts[event_type] = counts.get(event_type, 0) + 1
        if event_type == "trace_end":
            trace_end.append(record)
    if counts.get("clock_snapshot", 0) < 1:
        raise MergeError("Anettrace JSONL has no clock_snapshot")
    if len(trace_end) != 1:
        raise MergeError("Anettrace JSONL must contain exactly one trace_end")
    return {
        "records": sum(counts.values()),
        "event_types": counts,
        "lost_events": int(trace_end[0].get("lost_events", 0)),
        "queue_lost_events": int(trace_end[0].get("queue_lost_events", 0)),
    }


def prepare_anettrace(path: Path, directory: Path) -> tuple[Path, dict[str, Any] | None]:
    if path.suffix.lower() != ".jsonl":
        validate_native_trace(path)
        return path, None
    try:
        records = read_records(path)
        summary = summarize_events(records)
        encoded = PerfettoExporter(records).serialize()
    except (OSError, ValueError, KeyError) as error:
        raise MergeError(str(error)) from error
    converted = directory / "anettrace.pftrace"
    converted.write_bytes(encoded)
    validate_native_trace(converted)
    return converted, summary


def find_trace_processor(explicit: Path | None) -> Path | None:
    if explicit:
        path = explicit.resolve()
        if not path.is_file():
            raise MergeError(f"Trace Processor does not exist: {path}")
        return path
    for name in ("trace_processor", "trace_processor_shell"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()
    return None


def supports_util_merge(trace_processor: Path | None) -> bool:
    if trace_processor is None:
        return False
    result = run([str(trace_processor), "util", "merge", "--help"], check=False)
    help_text = f"{result.stdout}\n{result.stderr}".lower()
    return (
        result.returncode == 0
        and "util merge" in help_text
        and "--strict" in help_text
    )


def trace_processor_record(trace_processor: Path | None) -> dict[str, Any]:
    if trace_processor is None:
        try:
            package_version = importlib.metadata.version("perfetto")
        except importlib.metadata.PackageNotFoundError:
            package_version = None
        return {
            "interface": "python-api",
            "perfetto_package": package_version,
            "util_merge": False,
        }
    result = run([str(trace_processor), "--version"], check=False)
    version = (result.stdout or result.stderr).strip().splitlines()
    return {
        "interface": "cli",
        "path": str(trace_processor),
        "version": version[0] if version else None,
        "util_merge": supports_util_merge(trace_processor),
    }


def raw_concatenate(inputs: Sequence[Path], output: Path) -> None:
    # The incremental sorter can retire timestamps before late FrameTimeline
    # packets arrive. Move only the small read notifications, preserving the
    # exact wire encoding of every packet, including unknown fields.
    deferred = bytearray()
    with output.open("wb") as destination:
        for path in inputs:
            markers: list[tuple[int, int]] = []
            validate_native_trace(path, markers)
            with path.open("rb") as source:
                for start, end in markers:
                    while source.tell() < start:
                        chunk = source.read(min(start - source.tell(), 1024 * 1024))
                        if not chunk:
                            raise MergeError(f"truncated trace while copying: {path}")
                        destination.write(chunk)
                    deferred.extend(source.read(end - start))
                    if source.tell() != end:
                        raise MergeError(f"truncated read marker: {path}")
                shutil.copyfileobj(source, destination)
        destination.write(deferred)


def merge_inputs(
    system_trace: Path,
    anettrace_trace: Path,
    output: Path,
    trace_processor: Path | None,
    manifest: Path | None,
) -> tuple[str, list[str]]:
    if supports_util_merge(trace_processor):
        validate_native_trace(system_trace)
        command = [
            str(trace_processor),
            "util",
            "merge",
            "-o",
            str(output),
            "--strict",
        ]
        if manifest:
            command.extend(["--manifest", str(manifest)])
        command.extend([str(system_trace), str(anettrace_trace)])
        run(command)
        return "trace_processor_util_merge", command
    if manifest:
        raise MergeError("this Trace Processor has no util merge support for a manifest")
    # Network packets must precede Perfetto's streaming flush/read markers.
    # Otherwise the default importer can discard earlier network timestamps.
    raw_concatenate((anettrace_trace, system_trace), output)
    return "raw_native_tracepacket_concat", []


def normalize_metrics(row: dict[str, Any]) -> dict[str, int]:
    metrics: dict[str, int] = {}
    for key, value in row.items():
        try:
            metrics[key] = int(value)
        except (TypeError, ValueError) as error:
            raise MergeError(f"unexpected integrity value for {key}: {value!r}") from error
    return metrics


def query_integrity(trace: Path, trace_processor: Path | None, *, full_sort: bool = False) -> dict[str, int]:
    sql = INTEGRITY_SQL.read_text(encoding="utf-8")
    flags = ["--full-sort"] if full_sort else []
    if trace_processor:
        result = run(
            [str(trace_processor), *flags, "--query-file", str(INTEGRITY_SQL), str(trace)]
        )
        rows = list(csv.DictReader(result.stdout.splitlines()))
    else:
        try:
            config = TraceProcessorConfig(ingest_ftrace_in_raw=True, extra_flags=flags)
            with TraceProcessor(trace=str(trace), config=config) as processor:
                rows = [vars(row) for row in processor.query(sql)]
        except Exception as error:
            raise MergeError(f"Trace Processor could not load the merged trace: {error}") from error
    if len(rows) != 1:
        raise MergeError(f"integrity query returned {len(rows)} rows, expected one")
    return normalize_metrics(rows[0])


def check_metrics(
    metrics: dict[str, int], *, allow_empty_network: bool, allow_missing_thread_state: bool,
    verified_source_errors: int = 0,
) -> None:
    failures = [name for name in ERROR_STATS if metrics.get(name, 0) > 0]
    if failures:
        raise MergeError("clock/timestamp integrity failed: " + ", ".join(failures))
    losses = [f"{name}={metrics[name]}" for name in LOSS_STATS if metrics.get(name, 0) > 0]
    if losses:
        raise MergeError("trace data loss: " + ", ".join(losses))
    if metrics.get("error_stats_total", 0) != verified_source_errors:
        raise MergeError("Trace Processor reported input/import errors")
    if not allow_empty_network and metrics.get("packet_events", 0) == 0:
        raise MergeError("merged trace contains no Anettrace packet events")
    if not allow_missing_thread_state:
        if metrics.get("thread_states", 0) == 0:
            raise MergeError("system trace contains no thread_state data")
        if metrics.get("packet_events_with_thread_state", 0) == 0:
            raise MergeError("Anettrace packet events do not overlap a traced thread state")


def incomplete_oplus_counters(metrics: dict[str, int]) -> int:
    errors = metrics.get("error_stats_total", 0)
    if errors == metrics.get("systrace_parse_failures") == metrics.get("oplus_counters_without_value"):
        return errors
    return 0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_trace", type=Path)
    parser.add_argument("anettrace", type=Path, help="Anettrace JSONL or native .pftrace")
    parser.add_argument("output", type=Path, help="merged trace/archive; must not exist")
    parser.add_argument("--trace-processor", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--allow-empty-network", action="store_true")
    parser.add_argument("--allow-missing-thread-state", action="store_true")
    args = parser.parse_args(argv)
    args.report = args.report or args.output.with_name(args.output.name + ".integrity.json")
    return args


def execute(args: argparse.Namespace) -> dict[str, Any]:
    output = args.output.resolve()
    report_path = args.report.resolve()
    if output == report_path:
        raise MergeError("output and report paths must be different")
    if output.exists():
        raise MergeError(f"refusing to overwrite output: {output}")
    if report_path.exists():
        raise MergeError(f"refusing to overwrite report: {report_path}")
    output.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "status": "failed",
        "created_at_utc": utc_now(),
        "inputs": {
            "system_trace": {"path": str(args.system_trace.resolve())},
            "anettrace": {"path": str(args.anettrace.resolve())},
        },
    }
    temporary_output: Path | None = None
    try:
        trace_processor = find_trace_processor(args.trace_processor)
        manifest = args.manifest.resolve() if args.manifest else None
        if not args.system_trace.resolve().is_file():
            raise MergeError(f"system trace does not exist: {args.system_trace.resolve()}")
        if not args.anettrace.resolve().is_file():
            raise MergeError(f"Anettrace input does not exist: {args.anettrace.resolve()}")
        if manifest and not manifest.is_file():
            raise MergeError(f"manifest does not exist: {manifest}")
        report["inputs"] = {
            "system_trace": file_record(args.system_trace.resolve()),
            "anettrace": file_record(args.anettrace.resolve()),
        }
        if manifest:
            report["inputs"]["manifest"] = file_record(manifest)
        report["trace_processor"] = trace_processor_record(trace_processor)

        with tempfile.TemporaryDirectory(prefix="anettrace-merge-") as directory_name:
            directory = Path(directory_name)
            anettrace_trace, event_summary = prepare_anettrace(
                args.anettrace.resolve(), directory
            )
            report["anettrace"] = event_summary
            if event_summary and (event_summary["lost_events"] or event_summary["queue_lost_events"]):
                raise MergeError("Anettrace reported lost events")
            temporary_path = output.with_name(f".{output.name}.tmp")
            if temporary_path.exists():
                raise MergeError(f"temporary output already exists: {temporary_path}")
            temporary_output = temporary_path
            method, command = merge_inputs(
                args.system_trace.resolve(),
                anettrace_trace,
                temporary_output,
                trace_processor,
                manifest,
            )
            metrics = query_integrity(temporary_output, trace_processor)
            report.update(method=method, command=command, integrity=metrics)
            verified = incomplete_oplus_counters(metrics)
            if verified:
                # The unmodified input still contains incremental read markers.
                source = query_integrity(args.system_trace.resolve(), trace_processor, full_sort=True)
                if verified != incomplete_oplus_counters(source):
                    raise MergeError("unverified systrace import errors")
                report["warnings"] = [
                    f"{verified} raw oplus_adfr_display_id counters already lack values "
                    "in the system trace and cannot be decoded"
                ]
            if metrics.get("ftrace_setup_errors"):
                report.setdefault("warnings", []).append(
                    "some system events are unavailable on this device; "
                    "check Perfetto metadata ftrace_setup_errors"
                )
            check_metrics(
                metrics,
                allow_empty_network=args.allow_empty_network,
                allow_missing_thread_state=args.allow_missing_thread_state,
                verified_source_errors=verified,
            )
            output_record = file_record(temporary_output)
            output_record["path"] = str(output)
            temporary_output.replace(output)
            temporary_output = None
            report.update(status="success", output=output_record)
            return report
    except (MergeError, OSError) as error:
        report["error"] = str(error)
        raise
    finally:
        if temporary_output:
            temporary_output.unlink(missing_ok=True)
        report_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = execute(args)
    except (MergeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for warning in report.get("warnings", []):
        print(f"warning: {warning}", file=sys.stderr)
    print(f"wrote {report['output']['path']}")
    print(f"integrity: {args.report.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
