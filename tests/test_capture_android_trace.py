#!/usr/bin/env python3
"""Unit tests for the cross-platform Android trace orchestrator."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "capture_android_trace.py"
SPEC = importlib.util.spec_from_file_location("capture_android_trace", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class PerfettoProfileTest(unittest.TestCase):
    def test_custom_profiles_add_frequency_without_duplicate_sources(self) -> None:
        source = '''buffers { size_kb: 8192 }
data_sources { config { name: "linux.ftrace" ftrace_config: <
  # ftrace_events: "power/cpu_frequency"
  ftrace_events: "sched/sched_switch"
> } }'''
        config = MODULE.bound_perfetto_config(source, 20)
        self.assertIn('\nftrace_events: "power/cpu_frequency"\n>', config)
        self.assertEqual(config.count("cpufreq_period_ms: 500"), 1)
        self.assertNotIn("target_buffer: 1", config)
        source = config.replace("cpufreq_period_ms: 500", "cpufreq_period_ms: 250")
        config = MODULE.bound_perfetto_config(source, 30)
        self.assertEqual(config.count('\nftrace_events: "power/cpu_frequency"'), 1)
        self.assertEqual(config.count("cpufreq_period_ms"), 1)
        self.assertIn("cpufreq_period_ms: 250", config)
        self.assertEqual(config.count('name: "linux.sys_stats"'), 1)

    def test_custom_config_replaces_only_top_level_duration(self) -> None:
        source = '''# duration_ms: 1
duration_ms /* note */ : 0x20;
data_sources { config { name: "duration_ms: 7" duration_ms: 42 } }
duration_ms: 90000
'''
        bounded = MODULE.bound_perfetto_config(source, 66)
        self.assertIn("# duration_ms: 1", bounded)
        self.assertIn('name: "duration_ms: 7" duration_ms: 42', bounded)
        self.assertNotIn("0x20", bounded)
        self.assertNotIn("90000", bounded)
        self.assertTrue(bounded.endswith("duration_ms: 66000\n"))
        self.assertIn("write_into_file: true\nfile_write_period_ms: 250\n", bounded)
        for invalid in ("", "duration_ms: nope", "duration_ms: 1.5"):
            with self.subTest(invalid=invalid), self.assertRaises(MODULE.CaptureError):
                MODULE.bound_perfetto_config(invalid, 66)

    def test_custom_file_policy_ignores_comments_and_nested_fields(self) -> None:
        source = '# write_into_file: false\ndata_sources { config { name: "file_write_period_ms" } }'
        self.assertIn("write_into_file: true\nfile_write_period_ms: 250\n", MODULE.bound_perfetto_config(source, 10))
        for policy in ("write_into_file: false", "write_into_file: true\nfile_write_period_ms: 250",
                       "file_write_period_ms: 900\nwrite_into_file: true",
                       'output_path: "custom"'):
            with self.subTest(policy=policy):
                self.assertEqual(MODULE.bound_perfetto_config(policy, 10),
                                 policy + "\nduration_ms: 10000\n")
        limits = "max_file_size_bytes: 1024\nfile_write_period_ms: 250"
        self.assertEqual(MODULE.bound_perfetto_config(limits, 10),
                         limits + "\nwrite_into_file: true\nduration_ms: 10000\n")
        enabled = "write_into_file: /* stream */ true"
        self.assertEqual(MODULE.bound_perfetto_config(enabled, 10),
                         enabled + "\nfile_write_period_ms: 250\nduration_ms: 10000\n")

    def test_flush_on_write_respects_legacy_and_explicit_custom_settings(self) -> None:
        adb = mock.Mock()
        for version, supported in (("Perfetto v54.0 (N/A)", True), ("Perfetto v53.0", False), ("unknown", False)):
            adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 0, version, "")
            self.assertEqual(MODULE.perfetto_supports_write_flush(adb), supported)
        policy = "write_flush_mode: WRITE_FLUSH_ENABLED"
        default = '# flush_period_ms: 1000\nwrite_into_file: true'
        self.assertIn(policy, MODULE.bound_perfetto_config(default, 10, flush_on_write=True))
        self.assertNotIn(policy, MODULE.bound_perfetto_config(default, 10))
        for source in ("write_into_file: false", "write_flush_mode: WRITE_FLUSH_DISABLED",
                       "flush_period_ms: 500", 'output_path: "custom"'):
            self.assertNotIn(policy, MODULE.bound_perfetto_config(source, 10, flush_on_write=True))

    def test_oplus_profile_extends_ui_with_ftrace_print(self) -> None:
        config = MODULE.render_perfetto_config("oplus", 15)
        self.assertIn("size_kb: 98304", config)
        self.assertIn("buffer_size_kb: 24576", config)
        self.assertIn('atrace_categories: "binder_driver"', config)
        self.assertIn('atrace_categories: "gfx"', config)
        self.assertIn('atrace_categories: "view"', config)
        self.assertIn('atrace_categories: "ftrace_print"', config)
        self.assertIn('ftrace_events: "sched/sched_switch"', config)
        self.assertIn('ftrace_events: "ftrace/print"', config)
        self.assertIn('name: "android.surfaceflinger.frametimeline"', config)
        self.assertIn("duration_ms: 15000", config)

        ui_config = MODULE.render_perfetto_config("ui", 15)
        self.assertIn("size_kb: 65536", ui_config)
        self.assertIn("buffer_size_kb: 16384", ui_config)
        self.assertNotIn('atrace_categories: "ftrace_print"', ui_config)
        self.assertNotIn('ftrace_events: "ftrace/print"', ui_config)

    def test_sched_profile_is_small_and_has_suspend_events(self) -> None:
        config = MODULE.render_perfetto_config("sched", 7)
        self.assertIn("size_kb: 32768", config)
        self.assertIn('name: "linux.process_stats"\n    target_buffer: 1', config)
        self.assertIn('ftrace_events: "sched/sched_switch"', config)
        self.assertIn('ftrace_events: "power/suspend_resume"', config)
        self.assertNotIn('ftrace_events: "ftrace/print"', config)
        self.assertIn("duration_ms: 7000", config)

    def test_full_profile_keeps_perfallinone_system_sources(self) -> None:
        config = MODULE.render_perfetto_config("full", 20)
        self.assertIn('atrace_categories: "network"', config)
        self.assertIn('atrace_categories: "ftrace_print"', config)
        self.assertIn('ftrace_events: "ftrace/print"', config)
        self.assertIn('name: "android.gpu.memory"', config)
        self.assertIn('name: "linux.sys_stats"', config)
        self.assertIn('name: "android.surfaceflinger.frametimeline"', config)

    def test_all_system_profiles_stream_for_the_entire_requested_duration(self) -> None:
        for profile in MODULE.DEFAULT_DURATIONS.keys() - {"none"}:
            with self.subTest(profile=profile):
                config = MODULE.render_perfetto_config(profile, 120)
                self.assertIn("duration_ms: 120000", config)
                self.assertEqual(config.count("write_into_file: true"), 1)
                self.assertEqual(config.count("file_write_period_ms: 1000\n"), 1)
                self.assertEqual(config.count("clear_period_ms: 5000"), 1)
                self.assertNotIn("max_file_size_bytes", config)
                self.assertIn('ftrace_events: "sched/sched_switch"', config)
                self.assertEqual(config.count('ftrace_events: "power/cpu_frequency"'), 1)
                self.assertEqual(config.count('name: "linux.sys_stats"'), 1)
                self.assertRegex(config, r'name: "linux.sys_stats"\s+target_buffer: 1')
                self.assertEqual(config.count("cpufreq_period_ms: 500"), 1)
                if profile == "long":
                    self.assertIn("size_kb: 153600", config)
        with self.assertRaises(ValueError):
            MODULE.render_perfetto_config("none", 120)


class CliContractTest(unittest.TestCase):
    def test_explicit_root_command_wraps_device_shell_only(self) -> None:
        adb = MODULE.Adb("adb", "device", "su -c")
        with mock.patch.object(MODULE, "run_command") as run_command:
            run_command.return_value = MODULE.subprocess.CompletedProcess(
                [], 0, "", ""
            )
            adb.shell("id -u")
        command = run_command.call_args.args[0]
        self.assertEqual(command[:4], ["adb", "-s", "device", "shell"])
        self.assertEqual(command[4], "su -c 'id -u'")

    def test_explicit_root_command_stages_push_and_pull(self) -> None:
        adb = MODULE.Adb("adb", None, "su -c")
        with mock.patch.object(MODULE, "run_command") as run_command:
            run_command.return_value = MODULE.subprocess.CompletedProcess(
                [], 0, "", ""
            )
            adb.push(Path("/tmp/source"), "/data/root/destination")
            adb.pull("/data/root/source", Path("/tmp/destination"))
        commands = [call.args[0] for call in run_command.call_args_list]
        self.assertEqual(commands[0][:2], ["adb", "push"])
        self.assertIn("su -c", commands[1][-1])
        self.assertEqual(commands[3][0:2], ["adb", "shell"])
        self.assertIn("chown 2000:2000", commands[3][-1])
        self.assertEqual(commands[4][0:2], ["adb", "pull"])

    def test_profile_duration_defaults(self) -> None:
        default_capture = MODULE.parse_args(["--uid", "10000"])
        ui_capture = MODULE.parse_args(["--uid", "10000", "--profile", "ui"])
        full = MODULE.parse_args(["--uid", "10000", "--profile", "full"])
        long_capture = MODULE.parse_args(["--uid", "10000", "--profile", "long"])
        self.assertEqual(default_capture.profile, "oplus")
        self.assertEqual(default_capture.duration, 15)
        self.assertEqual(ui_capture.duration, 15)
        self.assertEqual(full.duration, 20)
        self.assertEqual(long_capture.duration, 600)

    def test_package_target_is_private_by_default(self) -> None:
        args = MODULE.parse_args(["--package", "com.example.app"])
        self.assertEqual(args.package, "com.example.app")
        self.assertIsNone(args.uid)
        self.assertTrue(args.redact_device_metadata)

    def test_package_and_uid_are_mutually_exclusive(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--package", "com.example.app", "--uid", "10000"])

    def test_invalid_package_is_rejected_before_device_access(self) -> None:
        for package in ("", "com.example.app;id", "com.example.app\n", "app name"):
            with self.subTest(package=package):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    MODULE.parse_args(["--package", package])

    def test_tid_alias_preserves_exact_thread_filter(self) -> None:
        current = MODULE.parse_args(["--uid", "10000", "--tid", "42"])
        legacy = MODULE.parse_args(["--uid", "10000", "--pid", "42"])
        self.assertEqual((current.uid, current.pid), (legacy.uid, legacy.pid))
        self.assertEqual(MODULE.parse_args(["--tid", "42"]).pid, 42)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--tid", "42", "--pid", "43"])

    def test_trace_detail_is_forwarded_explicitly(self) -> None:
        args = MODULE.parse_args(["--uid", "10000", "--trace-detail"])
        self.assertTrue(args.trace_detail)

    def test_trace_tags_is_opt_in_and_excludes_detailed_or_diagnostic_modes(self) -> None:
        self.assertFalse(MODULE.parse_args(["--uid", "10000"]).trace_tags)
        self.assertTrue(MODULE.parse_args(["--uid", "10000", "--trace-tags"]).trace_tags)
        for other in ("--trace-detail", "--connect-diagnostics"):
            with self.subTest(other=other), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                MODULE.parse_args(["--uid", "10000", "--trace-tags", other])

    def test_wakeup_chain_is_opt_in(self) -> None:
        self.assertFalse(MODULE.parse_args(["--uid", "10000"]).wakeup_chain)
        self.assertTrue(MODULE.parse_args(["--uid", "10000", "--wakeup-chain"]).wakeup_chain)

    def test_rx_context_is_opt_in_and_requires_a_target(self) -> None:
        self.assertFalse(MODULE.parse_args(["--uid", "10000"]).rx_context)
        self.assertTrue(MODULE.parse_args(["--package", "com.example.app", "--rx-context"]).rx_context)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--rx-context"])
        for target in (["--tid", "42"], ["--uid", "10000", "--tid", "42"],
                       ["--package", "com.example.app", "--pid", "42"]):
            with self.subTest(target=target), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                MODULE.parse_args([*target, "--rx-context"])
        self.assertTrue(MODULE.parse_args(["--tid", "42", "--wakeup-chain"]).wakeup_chain)

    def test_connect_diagnostics_hard_limit_contract(self) -> None:
        args = MODULE.parse_args(
            [
                "--uid",
                "10000",
                "--connect-diagnostics",
                "--max-device-file-mib",
                "256",
                "--redact-device-metadata",
            ]
        )
        self.assertTrue(args.connect_diagnostics)
        self.assertEqual(args.max_device_file_mib, 256)
        self.assertTrue(args.redact_device_metadata)

    def test_resource_sampling_is_explicit_and_summarized(self) -> None:
        args = MODULE.parse_args(
            ["--uid", "10000", "--resource-sample-interval", "5"]
        )
        self.assertEqual(args.resource_sample_interval, 5)
        summary = MODULE.summarize_resource_samples(
            [
                {"elapsed_s": 1.0, "rss_kib": 100, "cpu_ticks": 10, "event_file_bytes": 4},
                {"elapsed_s": 6.0, "rss_kib": 140, "cpu_ticks": 60, "event_file_bytes": 20},
            ],
            100,
        )
        self.assertEqual(summary["peak_rss_kib"], 140)
        self.assertEqual(summary["cpu_seconds"], 0.5)
        self.assertEqual(summary["average_cpu_percent"], 10.0)
        self.assertEqual(summary["max_event_file_bytes"], 20)

    def test_uid_zero_needs_exact_tid(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--uid", "0"])
        args = MODULE.parse_args(["--uid", "0", "--pid", "42"])
        self.assertEqual(args.pid, 42)

    def test_external_command_must_be_last_and_is_not_shell_parsed(self) -> None:
        args = MODULE.parse_args(
            ["--uid", "10000", "--external-command", "python", "capture.py", "--fast"]
        )
        self.assertEqual(args.external_command, ["python", "capture.py", "--fast"])


class OutputValidationTest(unittest.TestCase):
    def test_raw_packet_sequence_validation_is_optional_and_detects_gaps(self) -> None:
        with mock.patch.object(MODULE.importlib.util, "find_spec", return_value=None):
            self.assertFalse(MODULE.check_raw_packet_stream(Path("system")))
        if importlib.util.find_spec("perfetto") is not None:
            with tempfile.TemporaryDirectory() as directory, mock.patch.object(sys, "path", [str(ROOT / "tools"), *sys.path]):
                trace = Path(directory) / "system.pftrace"
                trace.write_bytes(b"\x0a\x02\x50\x01\x0a\x05\xd0\x02\x01\x50\x01")
                with self.assertRaisesRegex(MODULE.CaptureError, "packet loss"):
                    MODULE.check_raw_packet_stream(trace)

    def test_raw_capture_rejects_buffer_loss_without_converting_network_events(self) -> None:
        fields = ("overwritten_bytes,lost_buffer_chunks,lost_ftrace_events,missing_sched_switch,data_loss_total,"
                  "error_stats_total,systrace_parse_failures,oplus_counters_without_value\n")
        with mock.patch.object(MODULE, "run_command") as run:
            def check(row):
                run.return_value.stdout = fields + row + "\n"
                return MODULE.check_raw_system_trace(Path("system"), Path("processor"))
            self.assertEqual(check("0,0,0,0,0,2,2,2")["systrace_parse_failures"], 2)
            self.assertIn("--full-sort", run.call_args.args[0])
            for bad in ("1,0,0,0,0,0,0,0", "0,1,0,0,0,0,0,0", "0,0,1,0,0,0,0,0",
                        "0,0,0,1,0,0,0,0", "0,0,0,0,1,0,0,0", "0,0,0,0,0,2,2,1"):
                with self.subTest(bad=bad), self.assertRaises(MODULE.CaptureError):
                    check(bad)

    def test_fixture_has_required_clock_and_trace_end(self) -> None:
        summary = MODULE.validate_event_stream(ROOT / "tests" / "fixtures" / "perfetto-events.jsonl")
        self.assertEqual(summary["records"], 16)
        self.assertEqual(summary["lost_events"], 0)
        self.assertEqual(summary["event_types"]["packet_event"], 3)

    def test_missing_trace_end_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(
                '{"schema":"anettrace.perfetto.v1","type":"clock_snapshot"}\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(MODULE.CaptureError, "exactly one trace_end"):
                MODULE.validate_event_stream(path)

    def test_raw_trace_concat_is_atomic_and_ordered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.pftrace"
            second = root / "second.pftrace"
            output = root / "combined.pftrace"
            first.write_bytes(b"one")
            second.write_bytes(b"two")
            MODULE.concatenate_traces([first, second], output)
            self.assertEqual(output.read_bytes(), b"onetwo")
            self.assertFalse((root / "combined.pftrace.tmp").exists())


class PackageResolutionTest(unittest.TestCase):
    def test_exact_package_match_does_not_select_prefix_match(self) -> None:
        adb = mock.Mock()
        adb.shell.side_effect = [
            MODULE.subprocess.CompletedProcess(
                [], 0, "package:com.example.app.extra uid:10124\n"
                "package:com.example.app uid:10123\n", ""
            ),
            MODULE.subprocess.CompletedProcess(
                [], 0, "package:com.example.app uid:10123\n"
                "package:com.example.shared uid:10123\n", ""
            ),
        ]
        self.assertEqual(
            MODULE.resolve_package(adb, "com.example.app", False), (10123, [], 2)
        )
        self.assertEqual(
            adb.shell.call_args_list[1],
            mock.call("cmd package list packages -U --uid 10123", check=False),
        )

    def test_missing_or_ambiguous_package_fails_without_disclosing_name(self) -> None:
        for output in ("", "package:com.example.app.extra uid:10123\n",
                       "package:com.example.app uid:10123\n"
                       "package:com.example.app uid:110123\n"):
            with self.subTest(output=output):
                adb = mock.Mock()
                adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 0, output, "")
                with self.assertRaises(MODULE.CaptureError) as raised:
                    MODULE.resolve_package(adb, "com.example.app", False)
                self.assertNotIn("com.example.app", str(raised.exception))

    def test_unverified_shared_uid_query_fails_closed(self) -> None:
        adb = mock.Mock()
        adb.shell.side_effect = [
            MODULE.subprocess.CompletedProcess([], 0, "package:com.example.app uid:10123\n", ""),
            MODULE.subprocess.CompletedProcess([], 1, "", "query failed"),
        ]
        with self.assertRaisesRegex(MODULE.CaptureError, "shared UID"):
            MODULE.resolve_package(adb, "com.example.app", False)


class FailureManifestTest(unittest.TestCase):
    def test_package_failure_manifest_redacts_target_and_device_from_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "anettrace"
            binary.write_bytes(b"mock-binary")
            output = root / "capture"
            args = MODULE.parse_args(
                ["--package", "com.example.app", "--device", "PRIVATE-SERIAL",
                 "--trace-tags",
                 "--anettrace", str(binary), "--out", str(output)]
            )
            with mock.patch.object(MODULE, "Adb") as adb:
                adb.return_value.run.side_effect = MODULE.CaptureError(
                    "adb -s PRIVATE-SERIAL failed while checking com.example.app"
                )
                with self.assertRaises(MODULE.CaptureError):
                    MODULE.capture(args)
            manifest_text = (output / "session-manifest.json").read_text(encoding="utf-8")
            self.assertNotIn("com.example.app", manifest_text)
            self.assertNotIn("PRIVATE-SERIAL", manifest_text)
            self.assertEqual(MODULE.json.loads(manifest_text)["status"], "failed")

    def test_preflight_failure_still_writes_manifest(self) -> None:
        class FakeAdb:
            def __init__(
                self,
                _executable: str,
                _serial: str | None,
                _root_command: str | None = None,
            ):
                pass

            def shell(self, _script: str, *, check: bool = True):
                return MODULE.subprocess.CompletedProcess([], 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "capture"
            missing_binary = Path(directory) / "missing-anettrace"
            args = MODULE.parse_args(
                [
                    "--uid",
                    "10000",
                    "--profile",
                    "none",
                    "--skip-convert",
                    "--anettrace",
                    str(missing_binary),
                    "--out",
                    str(output),
                ]
            )
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                with self.assertRaisesRegex(MODULE.CaptureError, "does not exist"):
                    MODULE.capture(args)

            manifest = MODULE.json.loads(
                (output / "session-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["status"], "failed")
            self.assertIn("does not exist", manifest["errors"][0])


class SuccessfulCaptureTest(unittest.TestCase):
    def test_perfetto_capability_probe_accepts_help_exit_one(self) -> None:
        adb = mock.Mock()
        for notify in (True, False):
            with self.subTest(notify=notify):
                help_text = "--txt --config -c --out -o" + (" --notify-fd FD" if notify else "")
                adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 1, "", help_text)
                self.assertEqual(MODULE.perfetto_supports_notify(adb), notify)

    def test_perfetto_capability_probe_errors_are_not_legacy(self) -> None:
        adb = mock.Mock()
        for status, text in ((7, "--txt -c -o"), (137, ""), (1, "invalid help")):
            with self.subTest(status=status, text=text):
                adb.shell.return_value = MODULE.subprocess.CompletedProcess([], status, "", text)
                with self.assertRaisesRegex(MODULE.CaptureError, "query Perfetto capabilities"):
                    MODULE.perfetto_supports_notify(adb)

    def test_perfetto_readiness_requires_binary_zero_ack(self) -> None:
        process = MODULE.RemoteProcess("perfetto", 200, "/tmp/perfetto.log", "/tmp/session")
        adb = mock.Mock()
        adb.shell.side_effect = [
            MODULE.subprocess.CompletedProcess([], 1, "", ""),
            MODULE.subprocess.CompletedProcess([], 0, "   0\n", ""),
        ]
        with mock.patch.object(MODULE, "remote_alive", return_value=True), mock.patch.object(MODULE.time, "sleep"):
            MODULE.wait_perfetto_ready(adb, process, "/tmp/ready", 1.0)
        self.assertIn("od -An -tu1 -N1", adb.shell.call_args.args[0])

    def test_perfetto_readiness_rejects_failed_ack_or_early_exit(self) -> None:
        process = MODULE.RemoteProcess("perfetto", 200, "/tmp/perfetto.log", "/tmp/session")
        for output, alive in (("1", True), ("48", True), ("", False)):
            with self.subTest(output=output):
                adb = mock.Mock()
                adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 0, output, "")
                with mock.patch.object(MODULE, "remote_alive", return_value=alive):
                    with self.assertRaises(MODULE.CaptureError):
                        MODULE.wait_perfetto_ready(adb, process, "/tmp/ready", 1.0)

    def test_perfetto_readiness_timeout_is_bounded(self) -> None:
        process = MODULE.RemoteProcess("perfetto", 200, "/tmp/perfetto.log", "/tmp/session")
        with mock.patch.object(MODULE.time, "monotonic", side_effect=[0.0, 2.0]):
            with self.assertRaisesRegex(MODULE.CaptureError, "did not become ready"):
                MODULE.wait_perfetto_ready(mock.Mock(), process, "/tmp/ready", 1.0)

    def test_start_remote_tracks_explicit_command_identity(self) -> None:
        adb = mock.Mock()
        adb.shell.return_value = MODULE.subprocess.CompletedProcess(
            [], 0, "321\n", ""
        )
        process = MODULE.start_remote(
            adb,
            "perfetto",
            "perfetto --txt -c config -o /data/misc/perfetto-traces/session.pftrace",
            "/data/local/tmp/session",
            "/data/misc/perfetto-traces/session.pftrace",
        )
        self.assertEqual(process.pid, 321)
        self.assertEqual(
            process.identity,
            "/data/misc/perfetto-traces/session.pftrace",
        )

    def test_remote_signal_requires_matching_session_identity(self) -> None:
        process = MODULE.RemoteProcess(
            name="anettrace",
            pid=200,
            log_path="/data/local/tmp/session/anettrace.log",
            identity="/data/local/tmp/session",
        )
        adb = mock.Mock()
        adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 1, "", "")
        MODULE.signal_remote(adb, process, "TERM")
        self.assertEqual(adb.shell.call_count, 1)
        self.assertIn("/proc/200/cmdline", adb.shell.call_args.args[0])
        self.assertIn(process.identity, adb.shell.call_args.args[0])
        self.assertNotIn("|", adb.shell.call_args.args[0])

    def test_remote_stop_escalates_only_while_identity_matches(self) -> None:
        process = MODULE.RemoteProcess(
            name="anettrace",
            pid=200,
            log_path="/data/local/tmp/session/anettrace.log",
            identity="/data/local/tmp/session",
        )
        adb = mock.Mock()
        with mock.patch.object(
            MODULE,
            "remote_alive",
            side_effect=[True, True, True],
        ), mock.patch.object(
            MODULE, "wait_remote", side_effect=[False, True]
        ), mock.patch.object(MODULE, "signal_remote") as signal_remote:
            self.assertTrue(
                MODULE.stop_remote(adb, process, "INT", timeout_s=0.01)
            )
        self.assertEqual(
            signal_remote.call_args_list,
            [mock.call(adb, process, "INT"), mock.call(adb, process, "KILL")],
        )

    def test_remote_readiness_waits_for_anettrace_marker(self) -> None:
        process = MODULE.RemoteProcess(
            name="anettrace",
            pid=200,
            log_path="/data/local/tmp/session/anettrace.log",
            identity="/data/local/tmp/session/anettrace",
        )
        adb = mock.Mock()
        adb.shell.side_effect = [
            MODULE.subprocess.CompletedProcess([], 1, "", ""),
            MODULE.subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            mock.patch.object(MODULE, "remote_alive", return_value=True),
            mock.patch.object(MODULE.time, "sleep"),
        ):
            MODULE.wait_remote_ready(adb, process, "begin trace...", 1.0)
        self.assertEqual(adb.shell.call_count, 2)
        self.assertIn("begin trace...", adb.shell.call_args.args[0])

    def test_remote_readiness_rejects_early_exit(self) -> None:
        process = MODULE.RemoteProcess(
            name="anettrace",
            pid=200,
            log_path="/data/local/tmp/session/anettrace.log",
            identity="/data/local/tmp/session/anettrace",
        )
        adb = mock.Mock()
        adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 1, "", "")
        with mock.patch.object(MODULE, "remote_alive", return_value=False):
            with self.assertRaisesRegex(MODULE.CaptureError, "exited during startup"):
                MODULE.wait_remote_ready(adb, process, "begin trace...", 1.0)

    def test_mock_device_capture_records_outputs_and_metadata(self) -> None:
        class FakeAdb:
            next_pid = 200
            package_uid = 10123
            readiness_delay = 0.0
            ready_status = 0
            notify_supported = True

            def __init__(
                self,
                _executable: str,
                _serial: str | None,
                _root_command: str | None = None,
            ):
                self.alive: dict[int, bool] = {}
                self.expires: dict[int, float] = {}
                self.configs: dict[str, str] = {}

            @staticmethod
            def result(returncode: int = 0, stdout: str = ""):
                return MODULE.subprocess.CompletedProcess([], returncode, stdout, "")

            def run(self, *args: str, check: bool = True):
                if args == ("get-state",):
                    return self.result(stdout="device\n")
                return self.result()

            def shell(self, script: str, *, check: bool = True):
                if script == "toybox timeout -s KILL 3 perfetto --version":
                    return self.result(stdout="Perfetto v54.0 (N/A)")
                if script == "toybox timeout -s KILL 3 perfetto --help":
                    return self.result(returncode=1, stdout="--txt -c CONFIG -o TRACE" +
                                       (" --notify-fd FD" if self.notify_supported else ""))
                values = {
                    "id -u": "0\n",
                    "command -v perfetto": "/system/bin/perfetto\n",
                    "getprop ro.serialno": "SERIAL1\n",
                    "getprop ro.product.device": "test-device\n",
                    "getprop ro.build.fingerprint": "test/fingerprint\n",
                    "uname -a": "Linux test 6.6 aarch64\n",
                    "cat /proc/sys/kernel/random/boot_id": "boot-123\n",
                    "cmd package list packages -U com.example.app":
                        f"package:com.example.app uid:{self.package_uid}\n",
                    f"cmd package list packages -U --uid {self.package_uid}":
                        f"package:com.example.app uid:{self.package_uid}\n"
                        f"package:com.example.shared uid:{self.package_uid}\n",
                }
                if script in values:
                    return self.result(stdout=values[script])
                if script.endswith("& echo $!"):
                    if "--notify-fd" in script and not self.notify_supported:
                        raise MODULE.CaptureError("perfetto: unrecognized option '--notify-fd'")
                    pid = self.next_pid
                    FakeAdb.next_pid += 1
                    self.alive[pid] = True
                    duration = MODULE.re.search(r"--duration (\d+)", script)
                    if duration:
                        self.expires[pid] = MODULE.time.monotonic() + int(duration[1])
                    elif script.startswith("perfetto "):
                        config = MODULE.re.search(r"-c (\S+)", script)[1]
                        duration_ms = MODULE.re.findall(r"duration_ms:\s*(\d+)", self.configs[config])[-1]
                        self.expires[pid] = MODULE.time.monotonic() + int(duration_ms) / 1000
                    return self.result(stdout=f"{pid}\n")
                if script.startswith("grep -Fq -- 'begin trace...' "):
                    return self.result()
                if "od -An -tu1 -N1" in script:
                    assert MODULE.PERFETTO_TRACE_ROOT + "/" in script and ".pftrace.ready" in script
                    MODULE.time.sleep(self.readiness_delay)
                    return self.result(stdout=f"{self.ready_status}\n")
                match = MODULE.re.match(
                    r"test -r /proc/([0-9]+)/cmdline && ", script
                )
                if match:
                    pid = int(match.group(1))
                    if MODULE.time.monotonic() >= self.expires.get(pid, float("inf")):
                        self.alive[pid] = False
                    return self.result(0 if self.alive.get(pid, False) else 1)
                match = MODULE.re.fullmatch(r"kill -(?:INT|TERM) ([0-9]+)", script)
                if match:
                    self.alive[int(match.group(1))] = False
                    return self.result()
                if script.startswith("test -s "):
                    return self.result()
                if script.startswith("test -e "):
                    return self.result(returncode=1)
                return self.result()

            def push(self, _source: Path, _destination: str) -> None:
                if _destination.endswith(".pbtxt"):
                    self.configs[_destination] = _source.read_text(encoding="utf-8")

            def pull(self, source: str, destination: Path) -> None:
                if source.endswith("anettrace-events.jsonl"):
                    destination.write_bytes(
                        (ROOT / "tests" / "fixtures" / "perfetto-events.jsonl").read_bytes()
                    )
                elif source.endswith(".pftrace"):
                    destination.write_bytes(b"\x0a\x02\x40\x01")
                else:
                    destination.write_text("mock log\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "anettrace"
            binary.write_bytes(b"mock-binary")
            output = root / "capture"
            args = MODULE.parse_args(
                [
                    "--uid",
                    "10000",
                    "--duration",
                    "1",
                    "--trace-detail",
                    "--wakeup-chain",
                    "--skip-convert",
                    "--anettrace",
                    str(binary),
                    "--out",
                    str(output),
                ]
            )
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                manifest_path = MODULE.capture(args)

            manifest = MODULE.json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "success")
            self.assertEqual(manifest["device"]["boot_id"], "boot-123")
            self.assertEqual(manifest["anettrace"]["lost_events"], 0)
            self.assertIn("--trace-detail", manifest["commands"]["anettrace"])
            self.assertIn("--wakeup-chain", manifest["commands"]["anettrace"])
            self.assertTrue(manifest["wakeup_chain"]["enabled"])
            self.assertEqual(manifest["readiness"]["perfetto"], "ready")
            self.assertIn("--notify-fd", manifest["commands"]["perfetto"])
            duration_index = manifest["commands"]["anettrace"].index("--duration")
            self.assertEqual(
                manifest["commands"]["anettrace"][duration_index + 1], "66"
            )
            self.assertEqual(manifest["duration_s"], 1)
            self.assertEqual(manifest["collector_safety_duration_s"], 66)
            self.assertTrue(manifest["cleanup"]["verified"])
            self.assertTrue(manifest["cleanup"]["processes_verified"])
            self.assertEqual(manifest["cleanup"]["remaining_processes"], [])
            self.assertEqual(manifest["cleanup"]["remaining"], [])
            output_names = {record["path"] for record in manifest["outputs"]}
            self.assertIn("anettrace-events.jsonl", output_names)
            self.assertIn("system.pftrace", output_names)

            failed_output = root / "failed-cleanup"
            args.out = failed_output
            with mock.patch.object(MODULE, "Adb", FakeAdb), mock.patch.object(
                MODULE, "stop_remote", return_value=False
            ):
                with self.assertRaisesRegex(
                    MODULE.CaptureError, "cleanup could not be verified"
                ):
                    MODULE.capture(args)
            failed_manifest = MODULE.json.loads(
                (failed_output / "session-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(failed_manifest["status"], "failed")
            self.assertFalse(failed_manifest["cleanup"]["verified"])

            package_output = root / "package-capture"
            package_args = MODULE.parse_args(
                ["--package", "com.example.app", "--device", "PRIVATE-SERIAL",
                 "--trace-tags", "--duration", "1", "--profile", "none", "--skip-convert",
                 "--anettrace", str(binary), "--out", str(package_output)]
            )
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                package_manifest_path = MODULE.capture(package_args)
            package_manifest_text = package_manifest_path.read_text(encoding="utf-8")
            package_manifest = MODULE.json.loads(package_manifest_text)
            self.assertEqual(package_manifest["filter"]["uid"], 10123)
            self.assertEqual(package_manifest["target"]["uid_candidate_count"], 2)
            self.assertTrue(package_manifest["target"]["shared_uid"])
            self.assertTrue(any("shared UID" in item for item in package_manifest["warnings"]))
            self.assertNotIn("com.example", package_manifest_text)
            self.assertNotIn("PRIVATE-SERIAL", package_manifest_text)
            self.assertFalse({"serial", "fingerprint", "kernel", "boot_id"} &
                             package_manifest["device"].keys())
            command = package_manifest["commands"]["anettrace"]
            self.assertEqual(command[command.index("--uid") + 1], "10123")
            self.assertNotIn("--package", command)
            self.assertIn("--trace-tags", command)
            self.assertEqual(package_manifest["network_display"], "tags")

            FakeAdb.package_uid = 0
            package_args.out = root / "root-package-capture"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                with self.assertRaisesRegex(MODULE.CaptureError, "UID 0.*too broad"):
                    MODULE.capture(package_args)

            package_args.pid = 42
            package_args.out = root / "root-thread-capture"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                root_manifest_path = MODULE.capture(package_args)
            root_manifest = MODULE.json.loads(root_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(root_manifest["filter"], {"uid": 0, "tid": 42})
            command = root_manifest["commands"]["anettrace"]
            self.assertEqual(command[command.index("--uid") + 1], "0")
            self.assertEqual(command[command.index("--pid") + 1], "42")

            FakeAdb.readiness_delay = 0.75
            args.out = root / "delayed-readiness"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                delayed_path = MODULE.capture(args)
            delayed = MODULE.json.loads(delayed_path.read_text(encoding="utf-8"))
            self.assertEqual(delayed["status"], "success")
            self.assertTrue(delayed["cleanup"]["verified"])

            custom = root / "custom.pbtxt"
            custom_source = "duration_ms: 1\nbuffers { size_kb: 1024 }\n"
            custom.write_text(custom_source, encoding="utf-8")
            args.perfetto_config = custom
            args.out = root / "custom-delayed-readiness"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                custom_manifest = MODULE.capture(args)
            self.assertEqual(MODULE.json.loads(custom_manifest.read_text())["status"], "success")
            self.assertEqual(custom.read_text(encoding="utf-8"), custom_source)
            self.assertIn("duration_ms: 66000", (args.out / "perfetto-config.pbtxt").read_text())
            self.assertIn("write_flush_mode: WRITE_FLUSH_ENABLED", (args.out / "perfetto-config.pbtxt").read_text())

            FakeAdb.ready_status = 1
            FakeAdb.readiness_delay = 0
            args.out = root / "failed-perfetto-readiness"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                with self.assertRaisesRegex(MODULE.CaptureError, "failed to become ready"):
                    MODULE.capture(args)
            failed_ready = MODULE.json.loads((args.out / "session-manifest.json").read_text())
            self.assertTrue(failed_ready["cleanup"]["verified"])
            self.assertNotIn("ready_at_utc", failed_ready["readiness"])

            FakeAdb.notify_supported = False
            args.out = root / "legacy-perfetto"
            with mock.patch.object(MODULE, "Adb", FakeAdb):
                legacy_path = MODULE.capture(args)
            legacy = MODULE.json.loads(legacy_path.read_text())
            self.assertEqual(legacy["status"], "success")
            self.assertEqual(legacy["readiness"]["perfetto"], "started_unconfirmed")
            self.assertNotIn("--notify-fd", legacy["commands"]["perfetto"])
            self.assertTrue(any("without data-source readiness" in item for item in legacy["warnings"]))
            self.assertTrue(legacy["cleanup"]["verified"])


class OplusSchedAssistTest(unittest.TestCase):
    def test_enable_and_restore_when_node_is_zero(self) -> None:
        adb = mock.Mock()
        adb.shell.side_effect = [
            MODULE.subprocess.CompletedProcess([], 0, "0\n", ""),
            MODULE.subprocess.CompletedProcess([], 0, "", ""),
            MODULE.subprocess.CompletedProcess([], 0, "", ""),
        ]
        warnings: list[str] = []
        original = MODULE.enable_oplus_sched_assist(adb, warnings)
        self.assertEqual(original, "0")
        self.assertEqual(warnings, [])
        self.assertIn("echo 1 >", adb.shell.call_args_list[1].args[0])
        MODULE.restore_oplus_sched_assist(adb, original, warnings)
        self.assertEqual(warnings, [])
        self.assertIn("echo 0 >", adb.shell.call_args_list[2].args[0])

    def test_noop_when_node_already_enabled(self) -> None:
        adb = mock.Mock()
        adb.shell.return_value = MODULE.subprocess.CompletedProcess([], 0, "debug_enabled=1\n", "")
        warnings: list[str] = []
        original = MODULE.enable_oplus_sched_assist(adb, warnings)
        self.assertIsNone(original)
        self.assertEqual(warnings, [])
        self.assertEqual(adb.shell.call_count, 1)

    def test_graceful_degradation_when_missing_or_unwritable(self) -> None:
        cases = [
            ("missing", [MODULE.subprocess.CompletedProcess([], 0, "__MISSING__\n", "")], "not found"),
            ("noperm", [MODULE.subprocess.CompletedProcess([], 0, "__NOPERM__\n", "")], "no permission"),
            ("unknown", [MODULE.subprocess.CompletedProcess([], 0, "debug_enabled=?\n", "")], "unexpected"),
            ("probe_err", [MODULE.subprocess.CompletedProcess([], 1, "", "err")], "failed to inspect"),
            (
                "write_err",
                [
                    MODULE.subprocess.CompletedProcess([], 0, "0\n", ""),
                    MODULE.subprocess.CompletedProcess([], 1, "", "Permission denied"),
                ],
                "failed to enable",
            ),
        ]
        for label, responses, expected in cases:
            with self.subTest(label=label):
                adb = mock.Mock()
                adb.shell.side_effect = responses
                warnings: list[str] = []
                with redirect_stderr(StringIO()):
                    original = MODULE.enable_oplus_sched_assist(adb, warnings)
                self.assertIsNone(original)
                self.assertEqual(len(warnings), 1)
                self.assertIn(expected, warnings[0])

    def test_capture_toggles_and_restores_sched_assist_on_success_failure_and_degrade(self) -> None:
        node = MODULE.OPLUS_SCHED_ASSIST_DEBUG_PATH

        class FakeOplusAdb:
            next_pid = 400
            initial_value: str | None = "0"
            ready_status = 0
            instances: list["FakeOplusAdb"] = []

            def __init__(self, _exe: str, _serial: str | None, _root: str | None = None):
                self.alive: dict[int, bool] = {}
                self.node_value = self.initial_value
                self.value_at_perfetto_start: str | None = None
                FakeOplusAdb.instances.append(self)

            @staticmethod
            def result(returncode: int = 0, stdout: str = ""):
                return MODULE.subprocess.CompletedProcess([], returncode, stdout, "")

            def run(self, *args: str, check: bool = True):
                if args == ("get-state",):
                    return self.result(stdout="device\n")
                return self.result()

            def shell(self, script: str, *, check: bool = True):
                if node in script:
                    if "__MISSING__" in script:
                        if self.node_value is None:
                            return self.result(stdout="__MISSING__\n")
                        return self.result(stdout=f"{self.node_value}\n")
                    match = MODULE.re.match(r"echo (\S+) > ", script)
                    if match:
                        self.node_value = match.group(1)
                        return self.result()
                if script == "toybox timeout -s KILL 3 perfetto --version":
                    return self.result(stdout="Perfetto v53.0")
                if script == "toybox timeout -s KILL 3 perfetto --help":
                    return self.result(returncode=1, stdout="--txt -c CONFIG -o TRACE --notify-fd FD")
                values = {
                    "id -u": "0\n",
                    "command -v perfetto": "/system/bin/perfetto\n",
                    "getprop ro.serialno": "SERIAL1\n",
                    "getprop ro.product.device": "test-device\n",
                    "getprop ro.build.fingerprint": "test/fingerprint\n",
                    "uname -a": "Linux test 6.6 aarch64\n",
                    "cat /proc/sys/kernel/random/boot_id": "boot-123\n",
                }
                if script in values:
                    return self.result(stdout=values[script])
                if script.endswith("& echo $!"):
                    if script.startswith("perfetto "):
                        self.value_at_perfetto_start = self.node_value
                    pid = self.next_pid
                    FakeOplusAdb.next_pid += 1
                    self.alive[pid] = True
                    return self.result(stdout=f"{pid}\n")
                if script.startswith("grep -Fq -- 'begin trace...' "):
                    return self.result()
                if "od -An -tu1 -N1" in script:
                    return self.result(stdout=f"{self.ready_status}\n")
                match = MODULE.re.match(r"test -r /proc/([0-9]+)/cmdline && ", script)
                if match:
                    return self.result(0 if self.alive.get(int(match.group(1)), False) else 1)
                match = MODULE.re.fullmatch(r"kill -(?:INT|TERM) ([0-9]+)", script)
                if match:
                    self.alive[int(match.group(1))] = False
                    return self.result()
                if script.startswith("test -s "):
                    return self.result()
                if script.startswith("test -e "):
                    return self.result(returncode=1)
                return self.result()

            def push(self, _source: Path, _destination: str) -> None:
                pass

            def pull(self, source: str, destination: Path) -> None:
                if source.endswith("anettrace-events.jsonl"):
                    destination.write_bytes(
                        (ROOT / "tests" / "fixtures" / "perfetto-events.jsonl").read_bytes()
                    )
                elif source.endswith(".pftrace"):
                    destination.write_bytes(b"\x0a\x02\x40\x01")
                else:
                    destination.write_text("mock log\n", encoding="utf-8")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "anettrace"
            binary.write_bytes(b"mock-binary")

            # 1. Default oplus profile enables before Perfetto and restores on exit.
            args = MODULE.parse_args(
                ["--uid", "10000", "--duration", "1", "--skip-convert",
                 "--anettrace", str(binary), "--out", str(root / "ok")]
            )
            self.assertEqual(args.profile, "oplus")
            FakeOplusAdb.initial_value = "debug_enabled=0"
            FakeOplusAdb.ready_status = 0
            FakeOplusAdb.instances.clear()
            with mock.patch.object(MODULE, "Adb", FakeOplusAdb), redirect_stderr(StringIO()):
                manifest_path = MODULE.capture(args)
            adb_ok = FakeOplusAdb.instances[-1]
            self.assertEqual(adb_ok.value_at_perfetto_start, "1")
            self.assertEqual(adb_ok.node_value, "0")
            manifest = MODULE.json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["profile"], "oplus")
            self.assertEqual(len(manifest["warnings"]), 1)
            self.assertIn("raw system trace is unverified", manifest["warnings"][0])

            # 2. Failure during Perfetto readiness still restores debug_enabled.
            args.out = root / "fail"
            FakeOplusAdb.ready_status = 1
            with mock.patch.object(MODULE, "Adb", FakeOplusAdb), redirect_stderr(StringIO()):
                with self.assertRaises(MODULE.CaptureError):
                    MODULE.capture(args)
            adb_fail = FakeOplusAdb.instances[-1]
            self.assertEqual(adb_fail.value_at_perfetto_start, "1")
            self.assertEqual(adb_fail.node_value, "0")

            # 3. Missing node degrades gracefully with warning.
            args.out = root / "missing"
            FakeOplusAdb.initial_value = None
            FakeOplusAdb.ready_status = 0
            with mock.patch.object(MODULE, "Adb", FakeOplusAdb), redirect_stderr(StringIO()):
                missing_manifest_path = MODULE.capture(args)
            missing_manifest = MODULE.json.loads(missing_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(missing_manifest["status"], "success")
            self.assertTrue(any("not found" in w for w in missing_manifest["warnings"]))

            # 4. Custom --perfetto-config does not touch sched_assist node.
            custom = root / "custom.pbtxt"
            custom.write_text("buffers { size_kb: 1024 }\n", encoding="utf-8")
            args.perfetto_config = custom
            args.out = root / "custom"
            FakeOplusAdb.initial_value = "0"
            with mock.patch.object(MODULE, "Adb", FakeOplusAdb), redirect_stderr(StringIO()):
                MODULE.capture(args)
            adb_custom = FakeOplusAdb.instances[-1]
            self.assertEqual(adb_custom.value_at_perfetto_start, "0")
            self.assertEqual(adb_custom.node_value, "0")


if __name__ == "__main__":
    unittest.main()
