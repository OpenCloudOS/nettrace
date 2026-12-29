#!/usr/bin/env bash
# SPDX-License-Identifier: MulanPSL-2.0

set -euo pipefail

if [[ $# -ne 2 ]]; then
	echo "usage: $0 OUTPUT_DIR ANDROID_BINARY" >&2
	exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output_dir="$1"
android_binary="$2"
version="$(tr -d '[:space:]' < "$root/VERSION")"

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "invalid VERSION: $version" >&2
	exit 1
fi
if [[ ! -f "$android_binary" ]]; then
	echo "Android binary not found: $android_binary" >&2
	exit 1
fi
if ! git -C "$root" diff --quiet || \
	! git -C "$root" diff --cached --quiet; then
	echo "release packaging requires a clean tracked checkout" >&2
	exit 1
fi

mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
staging_root="$(mktemp -d "${TMPDIR:-/tmp}/anettrace-release.XXXXXX")"
trap 'rm -rf -- "$staging_root"' EXIT

host_name="anettrace-${version}-host-tools"
host_root="$staging_root/$host_name"
source_commit="$(git -C "$root" rev-parse --verify 'HEAD^{commit}')"
mkdir -p "$host_root/docs" "$host_root/schemas" \
	"$host_root/tools/perfetto_sql" "$host_root/tests/android"

cp "$root/VERSION" "$root/README.md" "$root/LICENSE" "$host_root/"
printf '%s\n' "$source_commit" > "$host_root/SOURCE_COMMIT"
cp "$root/docs/connect-diagnostics.md" "$host_root/docs/"
cp "$root/docs/capture-buffers.md" "$host_root/docs/"
cp "$root/docs/hook-startup-baseline.md" "$host_root/docs/"
cp "$root/tests/android/socket_chain_workload.c" "$host_root/tests/android/"
cp "$root/docs/network-performance-report.md" "$host_root/docs/"
cp "$root/docs/analysis-skill.md" "$host_root/docs/"
cp "$root/docs/perfetto-chain.md" "$root/docs/packet-flow-foundations.md" "$host_root/docs/"
cp "$root/schemas/connect-diagnostics-v1.schema.json" "$host_root/schemas/"
cp "$root/schemas/network-performance-v1.schema.json" "$host_root/schemas/"
cp "$root/tools/anettrace_to_perfetto.py" \
	"$root/tools/benchmark_android_startup.py" \
	"$root/tools/capture_android_trace.py" \
	"$root/tools/connect_diagnostics.py" \
	"$root/tools/network_report.py" \
	"$root/tools/diagnose_android_connect.py" \
	"$root/tools/validate_android_connect.py" \
	"$root/tools/soak_android_connect.py" \
	"$root/tools/merge_trace_with_anettrace.py" \
	"$root/tools/requirements-perfetto.txt" "$host_root/tools/"
# The report implementation is independently installable; keep legacy entry points.
while IFS= read -r -d '' member; do
	mkdir -p "$host_root/$(dirname "$member")"
	cp "$root/$member" "$host_root/$member"
done < <(git -C "$root" ls-files -z skills/anettrace-analysis)
cp "$root/skills/anettrace-analysis/assets/report.html" "$host_root/tools/network_report.html"
cp "$root/tools/perfetto_sql/anettrace_integrity.sql" \
	"$root/tools/perfetto_sql/connect_diagnostics.sql" \
	"$root/tools/perfetto_sql/connect_diagnostics_metrics.sql" \
	"$root/tools/perfetto_sql/network_chain.sql" \
	"$host_root/tools/perfetto_sql/"
chmod 0755 "$host_root/tools/"*.py
find "$host_root" -type f ! -path '*/tools/*.py' -exec chmod 0644 {} +

tar -C "$staging_root" -cjf "$output_dir/${host_name}.tar.bz2" "$host_name"
install -m 0755 "$android_binary" \
	"$output_dir/anettrace-${version}-android-arm64-dual"
