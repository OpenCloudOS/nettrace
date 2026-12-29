#!/usr/bin/env python3
# SPDX-License-Identifier: MulanPSL-2.0
"""Capture Anettrace with Android Perfetto, simpleperf, or another host tool.

This is the maintained, cross-platform replacement for the original shell-only
capture helper.  The built-in Perfetto profiles preserve the useful capture
profiles from PerfAllInOne without importing its Python 2 runtime or bundled
executables.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence


ROOT = Path(__file__).resolve().parents[1]
EVENT_SCHEMA = "anettrace.perfetto.v1"
MANIFEST_SCHEMA = "anettrace.capture.v1"
DEFAULT_DURATIONS = {
    "oplus": 15,
    "ui": 15,
    "sched": 10,
    "light": 10,
    "full": 20,
    "long": 600,
    "none": 10,
}
REMOTE_ROOT = "/data/local/tmp"
PERFETTO_CONFIG_ROOT = "/data/misc/perfetto-configs"
PERFETTO_TRACE_ROOT = "/data/misc/perfetto-traces"
OPLUS_SCHED_ASSIST_DEBUG_PATH = "/proc/oplus_scheduler/sched_assist/debug_enabled"
ANETTRACE_READY_MARKER = "begin trace..."
ANETTRACE_STARTUP_TIMEOUT_S = 30.0
PERFETTO_WRITE = "write_into_file: true\n"
PERFETTO_STREAMING = PERFETTO_WRITE + "file_write_period_ms: 1000\n"
# Pair transition events with samples for CPUs that stay at one frequency.
CPU_FREQ_POLL = """data_sources: {
  config {
    name: "linux.sys_stats"
    target_buffer: 1
    sys_stats_config { cpufreq_period_ms: 500 }
  }
}
"""

UI_ATRACE_CATEGORIES = (
    "aidl",
    "am",
    "binder_driver",
    "binder_lock",
    "gfx",
    "input",
    "network",
    "sched",
    "sync",
    "view",
    "wm",
)

OPLUS_ATRACE_CATEGORIES = UI_ATRACE_CATEGORIES + ("ftrace_print",)

ATRACE_CATEGORIES = (
    "aidl",
    "am",
    "audio",
    "binder_driver",
    "binder_lock",
    "camera",
    "dalvik",
    "disk",
    "freq",
    "gfx",
    "hal",
    "idle",
    "input",
    "memreclaim",
    "network",
    "nnapi",
    "pdx",
    "pm",
    "power",
    "res",
    "rro",
    "rs",
    "sched",
    "sm",
    "ss",
    "sync",
    "thermal",
    "vibrator",
    "video",
    "view",
    "webview",
    "wm",
    "ftrace_print",
)

SCHED_EVENTS = (
    "sched/sched_switch",
    "sched/sched_wakeup",
    "sched/sched_wakeup_new",
    "sched/sched_waking",
    "sched/sched_process_exec",
    "sched/sched_process_exit",
    "sched/sched_process_free",
    "task/task_newtask",
    "task/task_rename",
    "power/suspend_resume",
    "power/cpu_frequency",
)

OPLUS_EVENTS = SCHED_EVENTS + ("ftrace/print",)

FULL_EVENTS = SCHED_EVENTS + (
    "power/cpu_frequency_limits",
    "power/cpu_idle",
    "power/gpu_frequency",
    "ftrace/print",
)


class CaptureError(RuntimeError):
    """A user-facing capture failure."""


@dataclass
class RemoteProcess:
    name: str
    pid: int
    log_path: str
    identity: str


def _field_lines(name: str, values: Iterable[str], indent: int) -> str:
    prefix = " " * indent
    return "\n".join(f'{prefix}{name}: "{value}"' for value in values)


def bound_perfetto_config(source: str, duration_s: int, *, flush_on_write: bool = False) -> str:
    """Bound the duration and default to streaming unless file settings were provided."""
    if not source.strip() or len(source.encode("utf-8")) > 4 * 1024 * 1024:
        raise CaptureError("custom Perfetto config must contain between 1 byte and 4 MiB")
    tokens = [match for match in re.finditer(
        r'''//[^\n]*|\#[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|[+-]?(?:0[xX][\da-fA-F]+|\d+(?:\.\d+)?)|[^\s]''',
        source, re.DOTALL,
    ) if not match[0].startswith(("//", "/*", "#"))]
    depth = 0
    ftrace_depth = sys_stats_depth = 0
    sources = has_freq = has_poll = False
    cursor = 0
    parts: list[str] = []
    # Small custom buffers need more frequent draining than the built-in profiles.
    write, period = PERFETTO_WRITE, "file_write_period_ms: 250\n"
    flush = "write_flush_mode: WRITE_FLUSH_ENABLED\n" if flush_on_write else ""
    index = 0
    while index < len(tokens):
        token = tokens[index][0]
        if token in ("{", "<", "["):
            depth += 1
        elif token in ("}", ">", "]"):
            extra = ""
            if depth and depth == ftrace_depth:
                if not has_freq:
                    extra = 'ftrace_events: "power/cpu_frequency"'
                has_freq = True
                ftrace_depth = 0
            elif depth and depth == sys_stats_depth:
                if not has_poll:
                    extra = "cpufreq_period_ms: 500"
                has_poll = True
                sys_stats_depth = 0
            if extra:
                parts.extend((source[cursor:tokens[index].start()], f"\n{extra}\n"))
                cursor = tokens[index].start()
            depth -= 1
        elif depth and token == "ftrace_config":
            ftrace_depth = depth + 1
        elif depth and token == "sys_stats_config":
            sys_stats_depth = depth + 1
        elif ftrace_depth and token[0] in "'\"" and token[1:-1] in ("power/cpu_frequency", "cpu_frequency"):
            has_freq = True
        elif sys_stats_depth and token == "cpufreq_period_ms":
            has_poll = True
        elif depth == 0 and token == "data_sources":
            sources = True
        elif depth == 0 and token == "output_path":
            write = period = flush = ""
        elif depth == 0 and token == "write_into_file":
            write = ""
            if index + 2 < len(tokens) and tokens[index + 2][0].lower() in {"false", "f", "0"}:
                period = flush = ""
        elif depth == 0 and token == "file_write_period_ms":
            period = ""
        elif depth == 0 and token in {"write_flush_mode", "flush_period_ms", "no_flush_before_write_into_file"}:
            flush = ""
        elif depth == 0 and token == "duration_ms":
            if (index + 2 >= len(tokens) or tokens[index + 1][0] != ":" or
                not re.fullmatch(r"[+-]?(?:0[xX][\da-fA-F]+|\d+)", tokens[index + 2][0])):
                raise CaptureError("invalid top-level duration_ms in custom Perfetto config")
            parts.append(source[cursor:tokens[index].start()])
            index += 2
            cursor = tokens[index].end()
            if index + 1 < len(tokens) and tokens[index + 1][0] in (";", ","):
                index += 1
                cursor = tokens[index].end()
        index += 1
    parts.append(source[cursor:])
    if sources and not has_poll:
        # The only buffer in a custom config may be buffer 0.
        parts.append('\ndata_sources { config { name: "linux.sys_stats" '
                     'sys_stats_config { cpufreq_period_ms: 500 } } }\n')
    return "".join(parts).rstrip() + f"\n{write}{period}{flush}duration_ms: {duration_s * 1000}\n"


def render_perfetto_config(profile: str, duration_s: int) -> str:
    """Build a textproto config for one supported system-trace profile."""
    if profile not in {"oplus", "ui", "sched", "light", "full", "long"}:
        raise ValueError(f"profile has no Perfetto config: {profile}")

    recording = (
        f"duration_ms: {duration_s * 1000}\n{PERFETTO_STREAMING}flush_period_ms: 30000\n"
        "incremental_state_config { clear_period_ms: 5000 }\n"
    )
    if profile in {"oplus", "ui"}:
        # Match C oplus_perfetto_config / ui_perfetto_config buffer sizing.
        main_buffer_kb = 98304 if profile == "oplus" else 65536
        ftrace_buffer_kb = 24576 if profile == "oplus" else 16384
        categories = (
            OPLUS_ATRACE_CATEGORIES if profile == "oplus" else UI_ATRACE_CATEGORIES
        )
        events = OPLUS_EVENTS if profile == "oplus" else SCHED_EVENTS
        return f"""buffers: {{
  size_kb: {main_buffer_kb}
  fill_policy: RING_BUFFER
}}
buffers: {{ size_kb: 2048 fill_policy: RING_BUFFER }}
buffers: {{ size_kb: 4096 fill_policy: RING_BUFFER }}
data_sources: {{
  config {{
    name: "linux.process_stats"
    target_buffer: 1
    process_stats_config {{
      scan_all_processes_on_start: true
      proc_stats_poll_ms: 5000
    }}
  }}
}}
data_sources: {{
  config {{
    name: "linux.ftrace"
    target_buffer: 0
    ftrace_config {{
{_field_lines("atrace_categories", categories, 6)}
      atrace_apps: "*"
{_field_lines("ftrace_events", events, 6)}
      compact_sched {{ enabled: true }}
      buffer_size_kb: {ftrace_buffer_kb}
      drain_period_ms: 500
    }}
  }}
}}
data_sources: {{
  config {{
    name: "android.surfaceflinger.frametimeline"
    target_buffer: 2
  }}
}}
{CPU_FREQ_POLL}{recording}"""

    if profile == "sched":
        return f"""buffers: {{
  size_kb: 32768
  fill_policy: RING_BUFFER
}}
buffers: {{ size_kb: 2048 fill_policy: RING_BUFFER }}
data_sources: {{
  config {{
    name: "linux.ftrace"
    target_buffer: 0
    ftrace_config {{
{_field_lines("ftrace_events", SCHED_EVENTS, 6)}
      compact_sched {{ enabled: true }}
    }}
  }}
}}
data_sources: {{
  config {{
    name: "linux.process_stats"
    target_buffer: 1
    process_stats_config {{
      scan_all_processes_on_start: true
      proc_stats_poll_ms: 1000
    }}
  }}
}}
{CPU_FREQ_POLL}{recording}"""

    buffer_kb = 512000 if profile == "light" else 200600 if profile == "full" else 153600
    categories = ATRACE_CATEGORIES
    events = FULL_EVENTS if profile in {"full", "long"} else SCHED_EVENTS
    extra_sources = CPU_FREQ_POLL
    if profile in {"full", "long"}:
        extra_sources = """
data_sources: {
  config {
    name: "android.gpu.memory"
    target_buffer: 1
  }
}
data_sources: {
  config {
    name: "linux.sys_stats"
    target_buffer: 1
    sys_stats_config {
      cpufreq_period_ms: 500
      meminfo_period_ms: 1000
      meminfo_counters: MEMINFO_MEM_TOTAL
      meminfo_counters: MEMINFO_MEM_FREE
      meminfo_counters: MEMINFO_MEM_AVAILABLE
      meminfo_counters: MEMINFO_CACHED
      meminfo_counters: MEMINFO_SWAP_TOTAL
      meminfo_counters: MEMINFO_SWAP_FREE
      meminfo_counters: MEMINFO_DIRTY
      meminfo_counters: MEMINFO_ANON_PAGES
      meminfo_counters: MEMINFO_MAPPED
      meminfo_counters: MEMINFO_SHMEM
      stat_period_ms: 1000
      stat_counters: STAT_CPU_TIMES
      stat_counters: STAT_FORK_COUNT
    }
  }
}
data_sources: {
  config { name: "linux.system_info" }
}
"""
        if profile == "full":
            extra_sources += """data_sources: {
  config {
    name: "android.surfaceflinger.frametimeline"
    target_buffer: 2
  }
}
"""

    return f"""buffers: {{
  size_kb: {buffer_kb}
  fill_policy: RING_BUFFER
}}
buffers: {{ size_kb: 2048 fill_policy: RING_BUFFER }}
buffers: {{ size_kb: 10240 fill_policy: RING_BUFFER }}
data_sources: {{
  config {{
    name: "linux.ftrace"
    target_buffer: 0
    ftrace_config {{
      symbolize_ksyms: true
{_field_lines("atrace_categories", categories, 6)}
      atrace_apps: "*"
{_field_lines("ftrace_events", events, 6)}
      buffer_size_kb: 24576
      drain_period_ms: 1000
    }}
  }}
}}
data_sources: {{
  config {{
    name: "linux.process_stats"
    target_buffer: 1
    process_stats_config {{
      scan_all_processes_on_start: true
      proc_stats_poll_ms: 1000
    }}
  }}
}}
{extra_sources}{recording}"""


def run_command(
    command: Sequence[str],
    *,
    check: bool = True,
    cwd: Path | None = None,
    capture_output: bool = True,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(command),
            check=check,
            cwd=cwd,
            text=True,
            capture_output=capture_output,
        )
    except FileNotFoundError as exc:
        raise CaptureError(f"command not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        suffix = f": {detail}" if detail else ""
        raise CaptureError(f"command failed ({exc.returncode}): {' '.join(command)}{suffix}") from exc


class Adb:
    def __init__(
        self,
        executable: str,
        serial: str | None,
        root_command: str | None = None,
    ):
        self.base = [executable]
        if serial:
            self.base.extend(["-s", serial])
        self.root_command = root_command

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run_command([*self.base, *args], check=check)

    def shell(self, script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
        # Pass one command argument to adb.  adb invokes the device shell itself;
        # adding a second `sh -c` loses quoting on some Windows adb builds.
        return self.run(
            "shell",
            wrap_device_shell(script, self.root_command),
            check=check,
        )

    def push(self, source: Path, destination: str) -> None:
        if not self.root_command:
            self.run("push", str(source), destination)
            return
        staging = f"{REMOTE_ROOT}/.anettrace-push-{uuid.uuid4().hex}"
        self.run("push", str(source), staging)
        try:
            self.shell(
                f"cp {shlex.quote(staging)} {shlex.quote(destination)}"
            )
        finally:
            self.run("shell", f"rm -f {shlex.quote(staging)}", check=False)

    def pull(self, source: str, destination: Path) -> None:
        if not self.root_command:
            self.run("pull", source, str(destination))
            return
        staging = f"{REMOTE_ROOT}/.anettrace-pull-{uuid.uuid4().hex}"
        try:
            self.shell(
                f"cp {shlex.quote(source)} {shlex.quote(staging)} && "
                f"chown 2000:2000 {shlex.quote(staging)} && "
                f"chmod 0600 {shlex.quote(staging)}"
            )
            self.run("pull", staging, str(destination))
        finally:
            self.shell(f"rm -f {shlex.quote(staging)}", check=False)


def wrap_device_shell(script: str, root_command: str | None) -> str:
    if not root_command:
        return script
    return f"{root_command} {shlex.quote(script)}"


def start_remote(
    adb: Adb,
    name: str,
    command: str,
    remote_dir: str,
    identity: str,
) -> RemoteProcess:
    log_path = f"{remote_dir}/{name}.log"
    script = f"{command} >{shlex.quote(log_path)} 2>&1 & echo $!"
    output = adb.shell(script).stdout.strip().replace("\r", "")
    if not re.fullmatch(r"[1-9][0-9]*", output):
        raise CaptureError(f"failed to start {name}: {output or 'no pid returned'}")
    return RemoteProcess(
        name=name,
        pid=int(output),
        log_path=log_path,
        identity=identity,
    )


def remote_alive(adb: Adb, process: RemoteProcess) -> bool:
    # Give grep an explicit file. A failed /proc redirection in an Android
    # shell pipeline can leave grep waiting for adb stdin during shutdown.
    script = (
        f"test -r /proc/{process.pid}/cmdline && "
        f"grep -Fq -- {shlex.quote(process.identity)} /proc/{process.pid}/cmdline"
    )
    return adb.shell(script, check=False).returncode == 0


def signal_remote(adb: Adb, process: RemoteProcess, signal_name: str) -> None:
    if remote_alive(adb, process):
        adb.shell(f"kill -{signal_name} {process.pid}", check=False)


def wait_remote(adb: Adb, process: RemoteProcess, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not remote_alive(adb, process):
            return True
        time.sleep(0.1)
    return not remote_alive(adb, process)


def wait_remote_ready(
    adb: Adb,
    process: RemoteProcess,
    marker: str,
    timeout_s: float,
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        result = adb.shell(
            f"grep -Fq -- {shlex.quote(marker)} {shlex.quote(process.log_path)}",
            check=False,
        )
        if result.returncode == 0:
            return
        if not remote_alive(adb, process):
            raise CaptureError(f"{process.name} exited during startup")
        time.sleep(0.1)
    raise CaptureError(
        f"{process.name} did not become ready within {timeout_s:g} seconds"
    )


def stop_remote(
    adb: Adb,
    process: RemoteProcess,
    signal_name: str,
    *,
    timeout_s: float = 2.0,
) -> bool:
    if not remote_alive(adb, process):
        return True
    signal_remote(adb, process, signal_name)
    if wait_remote(adb, process, timeout_s):
        return True
    signal_remote(adb, process, "KILL")
    return wait_remote(adb, process, 2.0)


def perfetto_supports_write_flush(adb: Adb) -> bool:
    # Before v54 the text parser does not know write_flush_mode.
    result = adb.shell("toybox timeout -s KILL 3 perfetto --version", check=False)
    version = re.search(r"Perfetto v(\d+)", result.stdout + result.stderr)
    return result.returncode == 0 and version is not None and int(version[1]) >= 54


def perfetto_supports_notify(adb: Adb) -> bool:
    result = adb.shell("toybox timeout -s KILL 3 perfetto --help", check=False)
    help_text = result.stdout + result.stderr
    # Android Perfetto normally exits with 1 after printing its help.
    if (result.returncode not in (0, 1) or "--txt" not in help_text or
            not any(flag in help_text for flag in ("--config", "-c")) or
            not any(flag in help_text for flag in ("--out", "-o"))):
        raise CaptureError("failed to query Perfetto capabilities")
    return "--notify-fd" in help_text


def wait_perfetto_ready(adb: Adb, process: RemoteProcess, status_path: str, timeout_s: float) -> None:
    """Wait for --notify-fd's binary status byte while retaining the child PID."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        result = adb.shell(
            f"test -s {shlex.quote(status_path)} && "
            f"od -An -tu1 -N1 {shlex.quote(status_path)}",
            check=False,
        )
        status = result.stdout.strip() if result.returncode == 0 else ""
        if status:
            if status == "0" and remote_alive(adb, process):
                return
            raise CaptureError("Perfetto data sources failed to become ready")
        if not remote_alive(adb, process):
            raise CaptureError("Perfetto exited during startup")
        time.sleep(0.1)
    raise CaptureError(f"Perfetto data sources did not become ready within {timeout_s:g} seconds")


def remote_file_exists(adb: Adb, path: str) -> bool:
    return adb.shell(f"test -s {shlex.quote(path)}", check=False).returncode == 0


def remote_process_sample(
    adb: Adb,
    process: RemoteProcess,
    event_path: str,
    elapsed_s: float,
) -> dict[str, Any] | None:
    root_pid = process.pid
    script = f"""
root_pid={root_pid}
rss_kib=0
cpu_ticks=0
child_pids=$(cat /proc/$root_pid/task/$root_pid/children 2>/dev/null)
for process_id in $root_pid $child_pids; do
  process_rss=$(awk '$1 == "VmRSS:" {{print $2}}' /proc/$process_id/status 2>/dev/null)
  process_ticks=$(awk '{{print $14 + $15}}' /proc/$process_id/stat 2>/dev/null)
  rss_kib=$((rss_kib + ${{process_rss:-0}}))
  cpu_ticks=$((cpu_ticks + ${{process_ticks:-0}}))
done
event_bytes=$(stat -c %s {shlex.quote(event_path)} 2>/dev/null || echo 0)
printf '%s %s %s\n' "$rss_kib" "$cpu_ticks" "$event_bytes"
""".strip()
    result = adb.shell(script, check=False)
    if result.returncode != 0:
        return None
    fields = result.stdout.strip().split()
    if len(fields) != 3 or not all(value.isdigit() for value in fields):
        return None
    return {
        "elapsed_s": round(elapsed_s, 3),
        "rss_kib": int(fields[0]),
        "cpu_ticks": int(fields[1]),
        "event_file_bytes": int(fields[2]),
    }


def summarize_resource_samples(
    samples: Sequence[dict[str, Any]], clock_ticks_per_second: int
) -> dict[str, Any]:
    cpu_ticks = [int(sample["cpu_ticks"]) for sample in samples]
    elapsed = [float(sample["elapsed_s"]) for sample in samples]
    cpu_seconds = 0.0
    average_cpu_percent = 0.0
    if len(samples) >= 2 and elapsed[-1] > elapsed[0]:
        cpu_seconds = max(0, cpu_ticks[-1] - cpu_ticks[0]) / clock_ticks_per_second
        average_cpu_percent = cpu_seconds / (elapsed[-1] - elapsed[0]) * 100
    return {
        "samples": len(samples),
        "clock_ticks_per_second": clock_ticks_per_second,
        "peak_rss_kib": max((int(sample["rss_kib"]) for sample in samples), default=0),
        "cpu_ticks_delta": max(0, cpu_ticks[-1] - cpu_ticks[0]) if samples else 0,
        "cpu_seconds": round(cpu_seconds, 3),
        "average_cpu_percent": round(average_cpu_percent, 3),
        "max_event_file_bytes": max(
            (int(sample["event_file_bytes"]) for sample in samples), default=0
        ),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path, output_dir: Path) -> dict[str, Any]:
    return {
        "path": str(path.relative_to(output_dir)).replace(os.sep, "/"),
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def input_record(path: Path) -> dict[str, Any]:
    return {"path": str(path), "size": path.stat().st_size, "sha256": sha256_file(path)}


def repository_record() -> dict[str, Any]:
    try:
        commit_result = run_command(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=False
        )
        status_result = run_command(
            ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
            check=False,
        )
        if commit_result.returncode != 0 or status_result.returncode != 0:
            return {"commit": None, "dirty": None}
        return {
            "commit": commit_result.stdout.strip() or None,
            "dirty": bool(status_result.stdout.strip()),
        }
    except CaptureError:
        return {"commit": None, "dirty": None}


def validate_event_stream(path: Path) -> dict[str, Any]:
    counts: dict[str, int] = {}
    trace_end: dict[str, Any] | None = None
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CaptureError(f"invalid JSONL at line {line_number}: {exc}") from exc
            if record.get("schema") != EVENT_SCHEMA:
                raise CaptureError(f"unexpected event schema at line {line_number}")
            event_type = record.get("type")
            if not isinstance(event_type, str):
                raise CaptureError(f"missing event type at line {line_number}")
            counts[event_type] = counts.get(event_type, 0) + 1
            if event_type == "trace_end":
                trace_end = record

    if counts.get("clock_snapshot", 0) < 1:
        raise CaptureError("Anettrace JSONL has no clock_snapshot")
    if counts.get("trace_end", 0) != 1 or trace_end is None:
        raise CaptureError("Anettrace JSONL must contain exactly one trace_end")
    return {
        "records": sum(counts.values()),
        "event_types": counts,
        "event_count": trace_end.get("event_count"),
        "exported_events": trace_end.get("exported_events"),
        "lost_events": trace_end.get("lost_events"),
        "queue_lost_events": trace_end.get("queue_lost_events", 0),
    }


def convert_events(events: Path, output: Path) -> list[str]:
    converter = ROOT / "tools" / "anettrace_to_perfetto.py"
    command = perfetto_python_command(converter, str(events), str(output))
    run_command(command)
    if not output.is_file() or output.stat().st_size == 0:
        raise CaptureError("converter did not produce a non-empty Perfetto trace")
    return command


def check_raw_packet_stream(trace: Path) -> bool:
    # Raw capture must still work without the optional Python converter.
    # SQL statistics alone can miss gaps after the last buffer snapshot.
    if importlib.util.find_spec("perfetto") is None:
        return False
    try:
        from merge_trace_with_anettrace import MergeError, validate_native_trace
    except (ImportError, SystemExit):
        return False
    try:
        validate_native_trace(trace)
    except MergeError as error:
        raise CaptureError(str(error)) from error
    return True


def check_raw_system_trace(trace: Path, processor: Path) -> dict[str, int]:
    # --skip-convert retains the exact on-device file, including periodic read
    # markers. Sort the complete stream to include late FrameTimeline events.
    sql = ROOT / "tools" / "perfetto_sql" / "anettrace_integrity.sql"
    result = run_command([str(processor), "--full-sort", "--query-file", str(sql), str(trace)])
    rows = list(csv.DictReader(result.stdout.splitlines()))
    if len(rows) != 1:
        raise CaptureError("invalid system trace integrity result")
    metrics = {name: int(value) for name, value in rows[0].items()}
    for name in ("overwritten_bytes", "lost_buffer_chunks", "lost_ftrace_events",
                 "missing_sched_switch", "data_loss_total"):
        if metrics[name]:
            raise CaptureError(f"system trace data loss: {name}={metrics[name]}")
    if not (metrics["error_stats_total"] == metrics["systrace_parse_failures"]
            == metrics["oplus_counters_without_value"]):
        raise CaptureError("Trace Processor reported system trace import errors")
    return metrics


def perfetto_python_command(script: Path, *arguments: str) -> list[str]:
    if importlib.util.find_spec("perfetto") is not None:
        return [sys.executable, str(script), *arguments]
    if shutil.which("uv"):
        return [
            "uv",
            "run",
            "--with",
            "perfetto==0.57.2",
            "python",
            str(script),
            *arguments,
        ]
    raise CaptureError("install perfetto==0.57.2 or uv to process the Perfetto trace")


def merge_and_validate(
    system_trace: Path,
    anettrace_trace: Path,
    output: Path,
    report: Path,
    trace_processor: Path | None,
) -> tuple[list[str], dict[str, Any]]:
    merger = ROOT / "tools" / "merge_trace_with_anettrace.py"
    arguments = [
        str(system_trace),
        str(anettrace_trace),
        str(output),
        "--report",
        str(report),
    ]
    if trace_processor:
        arguments.extend(["--trace-processor", str(trace_processor)])
    command = perfetto_python_command(merger, *arguments)
    run_command(command)
    try:
        merge_report = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CaptureError(f"cannot read merge integrity report: {error}") from error
    if merge_report.get("status") != "success":
        raise CaptureError("merged trace did not pass integrity checks")
    return command, merge_report


def concatenate_traces(inputs: Sequence[Path], output: Path) -> None:
    temporary = output.with_suffix(output.suffix + ".tmp")
    try:
        with temporary.open("wb") as destination:
            for path in inputs:
                if not path.is_file() or path.stat().st_size == 0:
                    raise CaptureError(f"cannot merge empty trace: {path}")
                with path.open("rb") as source:
                    shutil.copyfileobj(source, destination)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def start_external(command: Sequence[str], output_dir: Path) -> subprocess.Popen[Any]:
    kwargs: dict[str, Any] = {"cwd": output_dir}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    log_path = output_dir / "external-command.log"
    log = log_path.open("wb")
    log_path.chmod(0o600)
    kwargs["stdout"] = log
    kwargs["stderr"] = subprocess.STDOUT
    try:
        process = subprocess.Popen(list(command), **kwargs)
    except OSError as exc:
        log.close()
        raise CaptureError(f"failed to start external command: {exc}") from exc
    log.close()
    return process


def stop_external(process: subprocess.Popen[Any], timeout_s: float = 5.0) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt" and hasattr(signal, "CTRL_BREAK_EVENT"):
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(process.pid, signal.SIGINT)
        process.wait(timeout=timeout_s)
    except (OSError, subprocess.TimeoutExpired):
        process.terminate()
        try:
            process.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2.0)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def prepare_output_dir(path: Path) -> Path:
    path = path.resolve()
    if path.exists() and any(path.iterdir()):
        raise CaptureError(f"output directory is not empty: {path}")
    path.mkdir(parents=True, exist_ok=True)
    return path


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Capture Anettrace with PerfAllInOne-style Android trace profiles.",
        epilog=(
            "This helper requires --package, --uid, or --tid to bound the capture. "
            "For unfiltered capture, use the device CLI with --force; "
            "--force keeps supplied filters and compact/detailed mode unchanged."
        ),
    )
    target = parser.add_argument_group("Anettrace filter")
    app_target = target.add_mutually_exclusive_group()
    app_target.add_argument(
        "--package",
        help="resolve an installed Android package to its UID (includes packages sharing that UID)",
    )
    app_target.add_argument("--uid", type=int, help="Android UID to trace")
    thread_target = target.add_mutually_exclusive_group()
    thread_target.add_argument("--tid", dest="pid", type=int, help="exact Android thread ID to trace")
    thread_target.add_argument("--pid", type=int, help="legacy alias for --tid; not a process-wide filter")
    target.add_argument(
        "--trace-tags", action="store_true",
        help="minimal network tags with full packet details and socket creation, without arrows",
    )
    target.add_argument(
        "--trace-detail",
        action="store_true",
        help=(
            "show available registered network probe stages "
            "(default: compact key events); --connect-diagnostics "
            "keeps its bounded probe set; not a full kernel call tree"
        ),
    )
    target.add_argument(
        "--socket-overview",
        action="store_true",
        help="emit per-socket TX/RX mirror tracks (off by default)",
    )
    target.add_argument(
        "--wakeup-chain",
        action="store_true",
        help="record observed wake-to-run context at network syscall entry",
    )
    target.add_argument(
        "--rx-context", action="store_true",
        help="retain early RX events for --package/--uid; cannot be combined with --tid/--pid",
    )
    target.add_argument(
        "--connect-diagnostics",
        action="store_true",
        help="collect the TCP connect diagnostic event set",
    )

    parser.add_argument(
        "--profile",
        choices=("oplus", "ui", "sched", "light", "full", "long", "none"),
        default="oplus",
        help=(
            "system Perfetto data sources "
            "(default: oplus = ui + ftrace_print + sched_assist UX state); "
            "independent of network --trace-detail"
        ),
    )
    parser.add_argument("--duration", type=int, help="capture seconds; profile default when omitted")
    parser.add_argument("--out", type=Path, help="new or empty output directory")
    parser.add_argument("--anettrace", type=Path, default=ROOT / "src" / "anettrace")
    parser.add_argument("--device", help="adb device serial")
    parser.add_argument("--adb", default="adb", help="adb executable")
    parser.add_argument(
        "--root-command",
        help="explicit trusted device-shell prefix, for example 'su -c'",
    )
    parser.add_argument("--perfetto-config", type=Path, help="custom Perfetto textproto config")
    parser.add_argument(
        "--trace-processor",
        type=Path,
        help="Trace Processor CLI used for strict merge or raw system trace validation",
    )
    parser.add_argument(
        "--max-device-file-mib",
        type=int,
        help="device-side hard limit for the Anettrace event file",
    )
    parser.add_argument(
        "--resource-sample-interval",
        type=int,
        help="sample collector CPU, RSS, and event-file size every N seconds",
    )
    parser.add_argument(
        "--redact-device-metadata",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--simpleperf-app", help="also record this Android package")
    parser.add_argument("--simpleperf-pid", type=int, help="also record this process ID")
    parser.add_argument("--simpleperf-frequency", type=int, default=1000)
    parser.add_argument("--skip-convert", action="store_true", help="leave Anettrace as JSONL")
    parser.add_argument("--keep-remote", action="store_true", help="keep device-side temporary files")
    parser.add_argument(
        "--external-command",
        nargs=argparse.REMAINDER,
        help="host command to run during capture; this option must be last",
    )
    args = parser.parse_args(argv)

    if args.package is None and args.uid is None and args.pid is None:
        parser.error("specify --package, --uid, or --tid to bound the capture")
    if args.package is not None and not re.fullmatch(r"[A-Za-z0-9._:]+", args.package):
        parser.error("invalid Android package name")
    if args.uid is not None and args.uid < 0:
        parser.error("UID cannot be negative")
    if args.pid is not None and args.pid <= 0:
        parser.error("TID must be greater than zero")
    if args.rx_context and (args.pid is not None or (args.package is None and args.uid is None)):
        parser.error("--rx-context requires --package or --uid without --tid/--pid")
    if args.uid == 0 and args.pid is None:
        parser.error("--uid 0 alone is too broad; add --tid")
    if args.trace_tags and (args.trace_detail or args.connect_diagnostics or args.socket_overview):
        parser.error("--trace-tags cannot be combined with --trace-detail, --connect-diagnostics, or --socket-overview")
    if args.duration is not None and args.duration <= 0:
        parser.error("duration must be a positive integer")
    if args.max_device_file_mib is not None and args.max_device_file_mib <= 0:
        parser.error("max device file size must be positive")
    if args.resource_sample_interval is not None and args.resource_sample_interval <= 0:
        parser.error("resource sample interval must be positive")
    if args.perfetto_config and args.profile == "none":
        parser.error("--perfetto-config cannot be used with --profile none")
    if args.simpleperf_app and args.simpleperf_pid:
        parser.error("choose only one of --simpleperf-app and --simpleperf-pid")
    if args.simpleperf_pid is not None and args.simpleperf_pid <= 0:
        parser.error("simpleperf PID must be greater than zero")
    if args.simpleperf_frequency <= 0:
        parser.error("simpleperf frequency must be greater than zero")
    if args.simpleperf_app and not re.fullmatch(r"[A-Za-z0-9._:]+", args.simpleperf_app):
        parser.error("invalid Android package name")
    if args.external_command == []:
        parser.error("--external-command needs a command")
    if args.root_command is not None and (
        not args.root_command.strip()
        or any(character in args.root_command for character in "\r\n\0")
    ):
        parser.error("root command must be one non-empty shell prefix")

    args.duration = args.duration or DEFAULT_DURATIONS[args.profile]
    if args.package is not None:
        args.redact_device_metadata = True
    if args.out is None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        args.out = ROOT / "output" / f"trace-capture-{stamp}"
    return args


def device_value(adb: Adb, script: str) -> str:
    result = adb.shell(script, check=False)
    return result.stdout.strip().replace("\r", "") if result.returncode == 0 else ""


def enable_oplus_sched_assist(adb: Any, warnings: list[str]) -> str | None:
    """Enable OPPO/ColorOS sched_assist debug_enabled if present; return original value if modified."""
    node = shlex.quote(OPLUS_SCHED_ASSIST_DEBUG_PATH)
    probe = adb.shell(
        f"if [ ! -e {node} ]; then echo __MISSING__; "
        f"elif [ ! -r {node} ] || [ ! -w {node} ]; then echo __NOPERM__; "
        f"else cat {node}; fi",
        check=False,
    )
    if probe.returncode != 0:
        warning = (
            f"failed to inspect {OPLUS_SCHED_ASSIST_DEBUG_PATH}; "
            "capturing without sched_assist UX state"
        )
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)
        return None
    original = probe.stdout.strip().replace("\r", "")
    if original == "__MISSING__":
        warning = (
            f"{OPLUS_SCHED_ASSIST_DEBUG_PATH} not found; "
            "capturing without sched_assist UX state"
        )
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)
        return None
    if original == "__NOPERM__":
        warning = (
            f"no permission to access {OPLUS_SCHED_ASSIST_DEBUG_PATH}; "
            "capturing without sched_assist UX state"
        )
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)
        return None
    original = original.removeprefix("debug_enabled=")
    if not re.fullmatch(r"[0-9]+", original):
        warning = (
            f"unexpected value from {OPLUS_SCHED_ASSIST_DEBUG_PATH}; "
            "capturing without sched_assist UX state"
        )
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)
        return None
    if original == "1":
        return None
    write_result = adb.shell(f"echo 1 > {node}", check=False)
    if write_result.returncode != 0:
        warning = (
            f"failed to enable {OPLUS_SCHED_ASSIST_DEBUG_PATH}; "
            "capturing without sched_assist UX state"
        )
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)
        return None
    return original


def restore_oplus_sched_assist(adb: Any, original: str, warnings: list[str]) -> None:
    node = shlex.quote(OPLUS_SCHED_ASSIST_DEBUG_PATH)
    try:
        result = adb.shell(f"echo {shlex.quote(original)} > {node}", check=False)
        if result.returncode != 0:
            warning = f"failed to restore {OPLUS_SCHED_ASSIST_DEBUG_PATH} to {original}"
            warnings.append(warning)
            print(f"warning: {warning}", file=sys.stderr)
    except CaptureError as exc:
        warning = f"failed to restore {OPLUS_SCHED_ASSIST_DEBUG_PATH}: {exc}"
        warnings.append(warning)
        print(f"warning: {warning}", file=sys.stderr)


def resolve_package(adb: Any, package: str, include_package: bool) -> tuple[int, list[str], int]:
    """Resolve one exact package and verify the scope of its shared UID."""
    if not re.fullmatch(r"[A-Za-z0-9._:]+", package):
        raise CaptureError("invalid Android package name")
    output = device_value(adb, f"cmd package list packages -U {shlex.quote(package)}")
    matches = re.findall(r"package:([^\s]+)\s+uid:([0-9]+)", output)
    exact = [(name, int(uid)) for name, uid in matches if name == package]
    if len(exact) != 1:
        detail = f": {package}" if include_package else ""
        raise CaptureError(f"package is not installed or is ambiguous{detail}")
    uid = exact[0][1]
    candidate_output = device_value(adb, f"cmd package list packages -U --uid {uid}")
    candidates = sorted(set(re.findall(
        rf"package:([^\s]+)\s+uid:{uid}(?:\s|$)", candidate_output
    )))
    candidate_count = len(candidates)
    if package not in candidates:
        raise CaptureError("cannot determine shared UID ambiguity")
    return uid, candidates if include_package else [], candidate_count


def capture(args: argparse.Namespace) -> Path:
    output_dir = prepare_output_dir(args.out)
    # The host owns the requested capture window after both collectors are ready.
    # Device-side limits include both startup waits so a disconnected host still
    # leaves finite collectors without normal startup shortening that window.
    collector_duration = args.duration + 2 * int(ANETTRACE_STARTUP_TIMEOUT_S) + 5
    session_id = uuid.uuid4().hex[:12]
    remote_dir = f"{REMOTE_ROOT}/anettrace-capture-{session_id}"
    remote_binary = f"{remote_dir}/anettrace"
    remote_events = f"{remote_dir}/anettrace-events.jsonl"
    remote_system_trace = f"{PERFETTO_TRACE_ROOT}/anettrace-capture-{session_id}.pftrace"
    remote_config = f"{PERFETTO_CONFIG_ROOT}/anettrace-capture-{session_id}.pbtxt"
    remote_perf_data = f"{remote_dir}/perf.data"
    # Some Android policies also restrict writes through --notify-fd.
    # Place the status byte beside the trace, where Perfetto can write it.
    remote_perfetto_ready = f"{remote_system_trace}.ready"
    manifest_path = output_dir / "session-manifest.json"
    started_at = utc_now()
    started_monotonic = time.monotonic()
    stop_requested = threading.Event()
    resource_samples: list[dict[str, Any]] = []
    clock_ticks_per_second = 100
    errors: list[str] = []
    warnings: list[str] = []
    commands: dict[str, Any] = {}
    remote_processes: list[RemoteProcess] = []
    external_process: subprocess.Popen[Any] | None = None
    remote_session_created = False
    status = "failed"
    previous_handlers: dict[int, Any] = {}

    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "session_id": session_id,
        "status": status,
        "started_at_utc": started_at,
        "duration_s": args.duration,
        "collector_safety_duration_s": collector_duration,
        "profile": args.profile,
        "network_display": "tags" if args.trace_tags else "detailed" if args.trace_detail else "compact",
        "filter": {"uid": args.uid, "tid": args.pid},
        "wakeup_chain": {"enabled": args.wakeup_chain},
        "rx_context": {"enabled": args.rx_context},
        "readiness": {"anettrace": "pending", "perfetto": "pending" if args.profile != "none" else "not_requested"},
        "commands": commands,
        "repository": repository_record(),
        "device": {},
        "outputs": [],
        "errors": errors,
        "warnings": warnings,
        "cleanup": {
            "requested": not args.keep_remote,
            "verified": False,
            "processes_verified": False,
            "remaining_processes": [],
            "remaining": [],
        },
        "resource_sampling": None,
    }

    def request_stop(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.getsignal(signum)
        signal.signal(signum, request_stop)

    adb = Adb(args.adb, args.device, args.root_command)
    anettrace_process: RemoteProcess | None = None
    companion_processes: list[RemoteProcess] = []
    oplus_debug_original: str | None = None
    interrupted = False
    target_uid = args.uid

    try:
        if not args.anettrace.is_file():
            raise CaptureError(f"Anettrace binary does not exist: {args.anettrace}")
        if args.perfetto_config and not args.perfetto_config.is_file():
            raise CaptureError(f"Perfetto config does not exist: {args.perfetto_config}")
        if args.trace_processor and not args.trace_processor.is_file():
            raise CaptureError(f"Trace Processor does not exist: {args.trace_processor}")

        manifest["inputs"] = {"anettrace": input_record(args.anettrace.resolve())}
        if args.perfetto_config:
            manifest["inputs"]["perfetto_config"] = input_record(
                args.perfetto_config.resolve()
            )

        if adb.run("get-state").stdout.strip() != "device":
            raise CaptureError("Android device is not ready")
        if device_value(adb, "id -u") != "0":
            raise CaptureError(
                "device shell must run as root; use an explicit --root-command if needed"
            )

        if args.package is not None:
            target_uid, _candidates, candidate_count = resolve_package(adb, args.package, False)
            if target_uid == 0 and args.pid is None:
                raise CaptureError("resolved UID 0 alone is too broad; add --tid")
            manifest["filter"]["uid"] = target_uid
            manifest["target"] = {
                "selection": "package",
                "uid_candidate_count": candidate_count,
                "shared_uid": candidate_count > 1,
            }
            if candidate_count > 1:
                warning = (
                    f"target UID {target_uid} is a shared UID for {candidate_count} packages; "
                    "capture includes matching traffic from all of them"
                )
                warnings.append(warning)
                print(f"warning: {warning}", file=sys.stderr)

        if args.redact_device_metadata:
            manifest["device"] = {
                "product": device_value(adb, "getprop ro.product.device"),
                "android_release": device_value(
                    adb, "getprop ro.build.version.release"
                ),
                "sdk": device_value(adb, "getprop ro.build.version.sdk"),
                "architecture": device_value(adb, "uname -m"),
                "kernel_release": device_value(adb, "uname -r"),
            }
        else:
            manifest["device"] = {
                "serial": args.device or device_value(adb, "getprop ro.serialno"),
                "product": device_value(adb, "getprop ro.product.device"),
                "fingerprint": device_value(adb, "getprop ro.build.fingerprint"),
                "kernel": device_value(adb, "uname -a"),
                "boot_id": device_value(adb, "cat /proc/sys/kernel/random/boot_id"),
            }

        adb.shell(
            f"mkdir -p {shlex.quote(remote_dir)} && "
            f"chmod 0700 {shlex.quote(remote_dir)}"
        )
        remote_session_created = True
        adb.push(args.anettrace.resolve(), remote_binary)
        adb.shell(f"chmod 0700 {shlex.quote(remote_binary)}")

        local_config: Path | None = None
        if args.profile != "none":
            if device_value(adb, "command -v perfetto") == "":
                raise CaptureError("device has no perfetto command")
            notify_ready = perfetto_supports_notify(adb)
            local_config = output_dir / "perfetto-config.pbtxt"
            if args.perfetto_config:
                config_text = bound_perfetto_config(
                    args.perfetto_config.read_text(encoding="utf-8"), collector_duration,
                    flush_on_write=perfetto_supports_write_flush(adb),
                )
            else:
                config_text = render_perfetto_config(args.profile, collector_duration)
            local_config.write_text(config_text, encoding="utf-8")
            adb.push(local_config, remote_config)

        filter_args: list[str] = []
        if target_uid is not None:
            filter_args.extend(["--uid", str(target_uid)])
        if args.pid is not None:
            filter_args.extend(["--pid", str(args.pid)])
        trace_mode_args = ["--trace-detail"] if args.trace_detail else []
        if args.trace_tags:
            trace_mode_args.append("--trace-tags")
        if args.socket_overview:
            trace_mode_args.append("--socket-overview")
        diagnostic_args = ["--connect-diagnostics"] if args.connect_diagnostics else []
        wakeup_args = ["--wakeup-chain"] if args.wakeup_chain else []
        rx_context_args = ["--rx-context"] if args.rx_context else []
        anettrace_parts = [
            remote_binary,
            "--perfetto-events",
            remote_events,
            "--duration",
            str(collector_duration),
            *trace_mode_args,
            *diagnostic_args,
            *wakeup_args,
            *rx_context_args,
            *filter_args,
            "-v",
        ]
        anettrace_command = " ".join(
            shlex.quote(part) for part in anettrace_parts
        )
        if args.profile != "none":
            # The system trace already supplies the frequency tracks.
            anettrace_command = "env ANETTRACE_SYSTEM_CPU_FREQ=1 " + anettrace_command
        if args.max_device_file_mib:
            file_blocks = args.max_device_file_mib * 2048
            anettrace_command = (
                f"ulimit -f {file_blocks}; exec toybox timeout -s INT "
                f"{collector_duration + int(ANETTRACE_STARTUP_TIMEOUT_S) + 5} "
                f"{anettrace_command}"
            )
        commands["anettrace"] = anettrace_parts
        anettrace_process = start_remote(
            adb,
            "anettrace",
            anettrace_command,
            remote_dir,
            remote_binary,
        )
        remote_processes.append(anettrace_process)
        if args.resource_sample_interval:
            clock_ticks = device_value(adb, "getconf CLK_TCK")
            if clock_ticks.isdigit() and int(clock_ticks) > 0:
                clock_ticks_per_second = int(clock_ticks)
            else:
                warnings.append(
                    "device clock tick rate unavailable; resource CPU uses Linux USER_HZ=100"
                )
        wait_remote_ready(
            adb,
            anettrace_process,
            ANETTRACE_READY_MARKER,
            ANETTRACE_STARTUP_TIMEOUT_S,
        )
        manifest["readiness"]["anettrace"] = "ready"

        if args.profile != "none":
            if args.profile == "oplus" and not args.perfetto_config:
                oplus_debug_original = enable_oplus_sched_assist(adb, warnings)
            commands["perfetto"] = [
                "perfetto",
                *(["--notify-fd", "3"] if notify_ready else []),
                "--txt",
                "-c",
                remote_config,
                "-o",
                remote_system_trace,
            ]
            perfetto_command = " ".join(shlex.quote(part) for part in commands["perfetto"])
            if notify_ready:
                perfetto_command += f" 3>{shlex.quote(remote_perfetto_ready)}"
            perfetto_process = start_remote(
                adb,
                "perfetto",
                perfetto_command,
                remote_dir,
                remote_system_trace,
            )
            remote_processes.append(perfetto_process)
            companion_processes.append(perfetto_process)
            if notify_ready:
                wait_perfetto_ready(adb, perfetto_process, remote_perfetto_ready, ANETTRACE_STARTUP_TIMEOUT_S)
                manifest["readiness"]["perfetto"] = "ready"
            else:
                time.sleep(0.2)
                if not remote_alive(adb, perfetto_process):
                    raise CaptureError("Perfetto exited during startup")
                manifest["readiness"]["perfetto"] = "started_unconfirmed"
                warning = "Perfetto has no --notify-fd; capturing without data-source readiness confirmation"
                warnings.append(warning)
                print(f"warning: {warning}", file=sys.stderr)

        if args.simpleperf_app or args.simpleperf_pid:
            if device_value(adb, "command -v simpleperf") == "":
                raise CaptureError("device has no simpleperf command")
            target = (
                ["--app", args.simpleperf_app]
                if args.simpleperf_app
                else ["-p", str(args.simpleperf_pid)]
            )
            simpleperf_parts = [
                "simpleperf",
                "record",
                *target,
                "--duration",
                str(collector_duration),
                "-f",
                str(args.simpleperf_frequency),
                "--call-graph",
                "dwarf",
                "-o",
                remote_perf_data,
            ]
            commands["simpleperf"] = simpleperf_parts
            simpleperf_process = start_remote(
                adb,
                "simpleperf",
                " ".join(shlex.quote(part) for part in simpleperf_parts),
                remote_dir,
                remote_perf_data,
            )
            remote_processes.append(simpleperf_process)
            companion_processes.append(simpleperf_process)

        for process in remote_processes:
            if not remote_alive(adb, process):
                raise CaptureError(f"{process.name} exited before all collectors became ready")
        manifest["readiness"]["ready_at_utc"] = utc_now()
        manifest["readiness"]["ready_elapsed_s"] = round(time.monotonic() - started_monotonic, 3)
        deadline = time.monotonic() + args.duration
        print("capture ready: reproduce the network operation now", file=sys.stderr, flush=True)

        if args.external_command:
            commands["external"] = list(args.external_command)
            external_process = start_external(args.external_command, output_dir)

        next_resource_sample = time.monotonic()
        while time.monotonic() < deadline:
            if stop_requested.wait(timeout=min(0.25, max(0.0, deadline - time.monotonic()))):
                interrupted = True
                break
            if (
                anettrace_process
                and not remote_alive(adb, anettrace_process)
                and deadline - time.monotonic() > 0.5
            ):
                raise CaptureError("Anettrace exited before capture completed")
            for process in companion_processes:
                if not remote_alive(adb, process) and deadline - time.monotonic() > 0.5:
                    raise CaptureError(f"{process.name} exited before capture completed")
            if (
                external_process
                and external_process.poll() is not None
                and deadline - time.monotonic() > 0.5
            ):
                raise CaptureError(
                    f"external command exited early with status {external_process.returncode}"
                )
            if (
                args.resource_sample_interval
                and anettrace_process
                and time.monotonic() >= next_resource_sample
            ):
                sample = remote_process_sample(
                    adb,
                    anettrace_process,
                    remote_events,
                    time.monotonic() - started_monotonic,
                )
                if sample is not None:
                    resource_samples.append(sample)
                else:
                    warnings.append("collector resource sample was unavailable")
                next_resource_sample += args.resource_sample_interval

        if external_process and external_process.poll() not in (None, 0):
            raise CaptureError(
                f"external command failed with status {external_process.returncode}"
            )

        if anettrace_process and remote_alive(adb, anettrace_process):
            signal_remote(adb, anettrace_process, "INT")
            if not wait_remote(adb, anettrace_process, 5.0):
                signal_remote(adb, anettrace_process, "TERM")
                if not wait_remote(adb, anettrace_process, 2.0):
                    raise CaptureError("Anettrace did not stop after SIGINT/SIGTERM")

        for process in companion_processes:
            if remote_alive(adb, process):
                signal_remote(adb, process, "TERM")
                if not wait_remote(adb, process, 5.0):
                    raise CaptureError(f"{process.name} did not stop")

        if external_process:
            stop_external(external_process)

        if oplus_debug_original is not None:
            restore_oplus_sched_assist(adb, oplus_debug_original, warnings)
            oplus_debug_original = None

        pull_specs = [
            (remote_events, output_dir / "anettrace-events.jsonl", True),
            (f"{remote_dir}/anettrace.log", output_dir / "anettrace.log", False),
        ]
        if args.profile != "none":
            pull_specs.extend(
                [
                    (remote_system_trace, output_dir / "system.pftrace", True),
                    (f"{remote_dir}/perfetto.log", output_dir / "perfetto.log", False),
                ]
            )
        if args.simpleperf_app or args.simpleperf_pid:
            pull_specs.extend(
                [
                    (remote_perf_data, output_dir / "perf.data", True),
                    (f"{remote_dir}/simpleperf.log", output_dir / "simpleperf.log", False),
                ]
            )

        for remote, local, required in pull_specs:
            if remote_file_exists(adb, remote):
                adb.pull(remote, local)
            elif required:
                raise CaptureError(f"missing device output: {remote}")

        events_path = output_dir / "anettrace-events.jsonl"
        event_summary = validate_event_stream(events_path)
        manifest["anettrace"] = event_summary
        if event_summary["lost_events"] or event_summary["queue_lost_events"]:
            raise CaptureError("Anettrace reported lost events, see the session manifest")

        anettrace_trace = output_dir / "anettrace.pftrace"
        if args.skip_convert and args.profile != "none":
            warning = None
            manifest["packet_stream_checked"] = check_raw_packet_stream(output_dir / "system.pftrace")
            if args.trace_processor:
                if not manifest["packet_stream_checked"]:
                    limited = "raw packet sequences unverified; install perfetto==0.57.2 to check sequence gaps"
                    warnings.append(limited)
                    print(f"warning: {limited}", file=sys.stderr)
                metrics = check_raw_system_trace(output_dir / "system.pftrace", args.trace_processor)
                manifest["system_integrity"] = metrics
                if metrics["ftrace_setup_errors"]:
                    setup = "some system events are unavailable; check Perfetto metadata ftrace_setup_errors"
                    warnings.append(setup)
                    print(f"warning: {setup}", file=sys.stderr)
                if metrics["oplus_counters_without_value"]:
                    warning = f"{metrics['oplus_counters_without_value']} raw oplus_adfr_display_id counters lack values"
            else:
                warning = "raw system trace is unverified by Trace Processor; use --trace-processor to check for data loss"
            if warning:
                warnings.append(warning)
                print(f"warning: {warning}", file=sys.stderr)
        elif not args.skip_convert:
            commands["converter"] = convert_events(events_path, anettrace_trace)
            if args.profile != "none":
                merge_command, merge_report = merge_and_validate(
                    output_dir / "system.pftrace",
                    anettrace_trace,
                    output_dir / "anettrace-combined.pftrace",
                    output_dir / "merge-integrity.json",
                    args.trace_processor,
                )
                commands["merge"] = merge_command
                for warning in merge_report.get("warnings", []):
                    warnings.append(warning)
                    print(f"warning: {warning}", file=sys.stderr)
                manifest["merge"] = {
                    "method": merge_report["method"],
                    "inputs": ["system.pftrace", "anettrace.pftrace"],
                    "output": "anettrace-combined.pftrace",
                    "integrity_report": "merge-integrity.json",
                    "integrity": merge_report["integrity"],
                }

        if interrupted:
            status = "interrupted"
            raise CaptureError("capture interrupted by signal")
        status = "success"
        return manifest_path
    except CaptureError as exc:
        errors.append(str(exc))
        raise
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
        raise CaptureError(str(exc)) from exc
    finally:
        cleanup_error: str | None = None
        remaining_processes: list[str] = []
        try:
            if anettrace_process and not stop_remote(
                adb, anettrace_process, "INT"
            ):
                remaining_processes.append(anettrace_process.name)
            for process in companion_processes:
                if not stop_remote(adb, process, "TERM"):
                    remaining_processes.append(process.name)
        except CaptureError as exc:
            warnings.append(f"remote process cleanup failed: {exc}")
            remaining_processes.append("cleanup_check_failed")
        manifest["cleanup"]["remaining_processes"] = sorted(
            set(remaining_processes)
        )
        manifest["cleanup"]["processes_verified"] = not remaining_processes
        if remaining_processes:
            warnings.append(
                "remote process cleanup is incomplete: "
                + ", ".join(sorted(set(remaining_processes)))
            )
        if external_process:
            stop_external(external_process)

        if oplus_debug_original is not None:
            restore_oplus_sched_assist(adb, oplus_debug_original, warnings)
            oplus_debug_original = None

        for process in remote_processes:
            local_log = output_dir / f"{process.name}.log"
            try:
                if not local_log.exists() and remote_file_exists(adb, process.log_path):
                    adb.pull(process.log_path, local_log)
            except CaptureError as exc:
                warnings.append(f"log collection failed: {exc}")

        if remote_processes:
            fallback_outputs = [
                (remote_events, output_dir / "anettrace-events.jsonl"),
                (remote_system_trace, output_dir / "system.pftrace"),
                (remote_perf_data, output_dir / "perf.data"),
            ]
            for remote, local in fallback_outputs:
                try:
                    if not local.exists() and remote_file_exists(adb, remote):
                        adb.pull(remote, local)
                except CaptureError as exc:
                    warnings.append(f"partial output collection failed: {exc}")

        if args.resource_sample_interval:
            samples_path = output_dir / "resource-samples.jsonl"
            samples_path.write_text(
                "".join(json.dumps(sample, sort_keys=True) + "\n" for sample in resource_samples),
                encoding="utf-8",
            )
            samples_path.chmod(0o600)
            manifest["resource_sampling"] = summarize_resource_samples(
                resource_samples, clock_ticks_per_second
            )

        if not args.keep_remote and remote_session_created:
            try:
                adb.shell(f"rm -rf {shlex.quote(remote_dir)}", check=False)
                adb.shell(f"rm -f {shlex.quote(remote_config)}", check=False)
                adb.shell(f"rm -f {shlex.quote(remote_system_trace)}", check=False)
                adb.shell(f"rm -f {shlex.quote(remote_perfetto_ready)}", check=False)
                cleanup_targets = {
                    "session_directory": remote_dir,
                    "perfetto_config": remote_config,
                    "perfetto_trace": remote_system_trace,
                    "perfetto_ready": remote_perfetto_ready,
                }
                device_ready = adb.run("get-state", check=False)
                if device_ready.returncode != 0 or device_ready.stdout.strip() != "device":
                    warnings.append("remote artifact cleanup could not be verified")
                else:
                    remaining = [
                        name
                        for name, path in cleanup_targets.items()
                        if adb.shell(
                            f"test -e {shlex.quote(path)}", check=False
                        ).returncode
                        == 0
                    ]
                    manifest["cleanup"]["remaining"] = remaining
                    manifest["cleanup"]["verified"] = (
                        not remaining
                        and manifest["cleanup"]["processes_verified"]
                    )
                if manifest["cleanup"]["remaining"]:
                    warnings.append(
                        "remote artifact cleanup is incomplete: "
                        + ", ".join(manifest["cleanup"]["remaining"])
                    )
            except CaptureError as exc:
                warnings.append(f"remote directory cleanup failed: {exc}")
        elif not args.keep_remote:
            manifest["cleanup"]["verified"] = manifest["cleanup"][
                "processes_verified"
            ]

        if (
            status == "success"
            and not args.keep_remote
            and not manifest["cleanup"]["verified"]
        ):
            cleanup_error = "remote process or artifact cleanup could not be verified"
            errors.append(cleanup_error)
            status = "failed"

        manifest["status"] = status
        manifest["ended_at_utc"] = utc_now()
        manifest["elapsed_s"] = round(time.monotonic() - started_monotonic, 3)
        manifest["outputs"] = [
            file_record(path, output_dir)
            for path in sorted(output_dir.iterdir())
            if path.is_file() and path != manifest_path and not path.name.endswith(".tmp")
        ]
        if args.package is not None:
            for secret in (args.package, args.device):
                if secret:
                    errors[:] = [value.replace(secret, "<redacted>") for value in errors]
                    warnings[:] = [value.replace(secret, "<redacted>") for value in warnings]
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        if cleanup_error:
            raise CaptureError(cleanup_error)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        manifest = capture(args)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"capture complete: {manifest.parent}")
    print(f"manifest: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
