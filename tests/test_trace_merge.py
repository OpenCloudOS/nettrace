#!/usr/bin/env python3
"""Unit tests for strict system/network trace merging."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))
SCRIPT = TOOLS / "merge_trace_with_anettrace.py"
SPEC = importlib.util.spec_from_file_location("merge_trace_with_anettrace", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class NativeTraceValidationTest(unittest.TestCase):
    def test_streamed_trace_is_validated_packet_by_packet(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "stream.pftrace"
            # Two valid Trace.packet records with timestamps.
            valid = b"\x0a\x02\x40\x01\x0a\x02\x40\x02"
            trace.write_bytes(valid)
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError):
                self.assertEqual(MODULE.validate_native_trace(trace), 2)
            for tail in (b"\x0a", b"\x0a\x80", b"\x0a\x03\x40\x03", b"\x0a\x01\x40"):
                with self.subTest(tail=tail):
                    trace.write_bytes(valid + tail)
                    with self.assertRaises(MODULE.MergeError):
                        MODULE.validate_native_trace(trace)

    def test_converted_fixture_is_native_perfetto(self) -> None:
        converter = sys.modules["anettrace_to_perfetto"]
        records = converter.read_records(
            ROOT / "tests" / "fixtures" / "perfetto-events.jsonl"
        )
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "anettrace.pftrace"
            trace.write_bytes(converter.PerfettoExporter(records).serialize())
            self.assertGreater(MODULE.validate_native_trace(trace), 0)

    def test_non_proto_input_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace.json"
            trace.write_text('{"traceEvents": []}', encoding="utf-8")
            with self.assertRaisesRegex(MODULE.MergeError, "not an uncompressed native"):
                MODULE.validate_native_trace(trace)


class MergeCapabilityTest(unittest.TestCase):
    def test_network_precedes_streaming_system_read_markers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            network, system, output = (root / name for name in ("net", "system", "combined"))
            event = MODULE.TracePacket(timestamp=1)
            event.track_event.name = "first network event"
            marker = MODULE.TracePacket(timestamp=100)
            marker.service_event.read_tracing_buffers_completed = True
            for path, packet in ((network, event), (system, marker)):
                with path.open("wb") as stream:
                    stream.write(b"\x0a")
                    MODULE.proto.serialize_length_prefixed(packet, stream)
            MODULE.merge_inputs(system, network, output, None, None)
            self.assertEqual(output.read_bytes(), network.read_bytes() + system.read_bytes())

    def test_old_global_help_is_not_mistaken_for_util_merge(self) -> None:
        result = MODULE.subprocess.CompletedProcess([], 0, "global help", "")
        with mock.patch.object(MODULE, "run", return_value=result):
            self.assertFalse(MODULE.supports_util_merge(Path("trace_processor")))

    def test_strict_util_merge_help_is_detected(self) -> None:
        result = MODULE.subprocess.CompletedProcess(
            [], 0, "trace_processor util merge --strict", ""
        )
        with mock.patch.object(MODULE, "run", return_value=result):
            self.assertTrue(MODULE.supports_util_merge(Path("trace_processor")))


class IntegrityGateTest(unittest.TestCase):
    def test_loss_fails_even_when_absent_network_and_sched_are_allowed(self) -> None:
        for name in MODULE.LOSS_STATS:
            with self.subTest(name=name), self.assertRaisesRegex(MODULE.MergeError, name):
                MODULE.check_metrics({name: 1}, allow_empty_network=True,
                                     allow_missing_thread_state=True)

    def test_only_exact_source_counter_errors_are_eligible_for_a_warning(self) -> None:
        metrics = {"error_stats_total": 2, "systrace_parse_failures": 2,
                   "oplus_counters_without_value": 2}
        self.assertEqual(MODULE.incomplete_oplus_counters(metrics), 2)
        for key in metrics:
            self.assertEqual(MODULE.incomplete_oplus_counters({**metrics, key: 1}), 0)
        with self.assertRaisesRegex(MODULE.MergeError, "input/import errors"):
            MODULE.check_metrics(metrics, allow_empty_network=True,
                                 allow_missing_thread_state=True, verified_source_errors=1)

    def test_integrity_query_uses_trace_processor_query_file_interface(self) -> None:
        output = "packet_events,thread_states\n1,2\n"
        completed = MODULE.subprocess.CompletedProcess([], 0, output, "")
        with mock.patch.object(MODULE, "run", return_value=completed) as run:
            metrics = MODULE.query_integrity(
                Path("/tmp/trace.pftrace"), Path("/tmp/trace_processor")
            )
        self.assertEqual(metrics, {"packet_events": 1, "thread_states": 2})
        run.assert_called_once_with(
            [
                "/tmp/trace_processor",
                "--query-file",
                str(MODULE.INTEGRITY_SQL),
                "/tmp/trace.pftrace",
            ]
        )

    def test_valid_system_and_network_metrics_pass(self) -> None:
        metrics = {
            "packet_events": 5,
            "thread_states": 20,
            "packet_events_with_thread_state": 4,
            "error_stats_total": 0,
            **{name: 0 for name in MODULE.ERROR_STATS},
        }
        MODULE.check_metrics(
            metrics, allow_empty_network=False, allow_missing_thread_state=False
        )

    def test_clock_error_fails_the_merge(self) -> None:
        metrics = {
            "packet_events": 5,
            "thread_states": 20,
            "packet_events_with_thread_state": 4,
            "error_stats_total": 0,
            **{name: 0 for name in MODULE.ERROR_STATS},
        }
        metrics["clock_sync_failure_no_path"] = 1
        with self.assertRaisesRegex(MODULE.MergeError, "clock/timestamp integrity"):
            MODULE.check_metrics(
                metrics, allow_empty_network=False, allow_missing_thread_state=False
            )


class FailureHandlingTest(unittest.TestCase):
    def test_missing_input_still_writes_failure_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report_path = root / "integrity.json"
            args = MODULE.parse_args(
                [
                    str(root / "missing-system.pftrace"),
                    str(root / "missing-anettrace.jsonl"),
                    str(root / "combined.pftrace"),
                    "--report",
                    str(report_path),
                ]
            )
            with self.assertRaisesRegex(MODULE.MergeError, "system trace does not exist"):
                MODULE.execute(args)
            report = MODULE.json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "failed")
            self.assertIn("system trace does not exist", report["error"])

    def test_any_trace_processor_import_error_fails_the_merge(self) -> None:
        metrics = {
            "packet_events": 5,
            "thread_states": 20,
            "packet_events_with_thread_state": 4,
            "error_stats_total": 1,
            **{name: 0 for name in MODULE.ERROR_STATS},
        }
        with self.assertRaisesRegex(MODULE.MergeError, "input/import errors"):
            MODULE.check_metrics(
                metrics, allow_empty_network=False, allow_missing_thread_state=False
            )


if __name__ == "__main__":
    unittest.main()
