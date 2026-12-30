# SPDX-License-Identifier: MulanPSL-2.0

import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
NS = 1_000_000_000
UDP = (17, 8001, 53, 31, 123, 0, 0, 0)
TCP = (6, 50123, 443, 63, 0, 0xAABBCCDD, 0x11223344, 0x18)


def evidence(stage, stamp=NS, packet=1, tid=87, task="网络线程", key=UDP):
    addresses = ("::1", "::2") if key == TCP else ("192.0.2.1", "192.0.2.2")
    args = [stage, stamp, packet, 42, tid, *addresses, *key, task]
    return " ".join(map(str, args)) + "\n"


def frame(link=276, key=UDP, vlan=False):
    proto, sport, dport, length, ip_id, seq, ack, flags = key
    ports = struct.pack("!HH", sport, dport)
    if proto == 17:
        kind = 0x0800
        data = struct.pack("!BBHHHBBH", 0x45, 0, length, ip_id, 0, 64, proto, 0)
        data += socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2")
        data += ports + struct.pack("!HH", 11, 0)
    else:
        kind = 0x86DD
        data = struct.pack("!IHBB", 6 << 28, length - 40, proto, 64)
        data += socket.inet_pton(socket.AF_INET6, "::1") + socket.inet_pton(socket.AF_INET6, "::2")
        data += ports + struct.pack("!IIBBHHH", seq, ack, 0x50, flags, 1, 0, 0)
    data += b"abc"
    if vlan:
        data = struct.pack("!HH", 0, kind) + data
        kind = 0x8100
    tag = struct.pack("!H", kind)
    return {1: bytes(12) + tag, 113: bytes(14) + tag, 276: tag + bytes(18), 101: b""}[link] + data


def classic(rows, link=276, nano=True):
    header = struct.pack("=IHHIIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 262144, link)
    for ts, data, original in rows:
        sec, frac = divmod(ts, NS)
        header += struct.pack("=IIII", sec, frac if nano else frac // 1000, len(data), original) + data
    return header


def blocks(path):
    buf = path.read_bytes()
    offset = 0
    while offset < len(buf):
        kind, size = struct.unpack_from("=II", buf, offset)
        assert size >= 12 and size % 4 == 0 and offset + size <= len(buf)
        assert struct.unpack_from("=I", buf, offset + size - 4)[0] == size
        yield kind, buf[offset + 8:offset + size - 4]
        offset += size


def read_packets(path, link=276, nano=True):
    (section, shb), (interface, idb), *packets = blocks(path)
    assert section == 0x0A0D0D0A and struct.unpack("=IHHq", shb) == (0x1A2B3C4D, 1, 0, -1)
    assert interface == 1 and struct.unpack("=HHIHHII", idb) == (link, 0, 262144, 9, 1, 9 if nano else 6, 0)
    for typ, body in packets:
        iface, hi, lo, caplen, origlen = struct.unpack_from("=5I", body)
        assert typ == 6 and iface == 0
        pos = 20 + ((caplen + 3) & ~3)
        option, length = struct.unpack_from("=HH", body, pos)
        assert option == 1 and pos + 8 + ((length + 3) & ~3) == len(body)
        assert body[-4:] == bytes(4)
        yield (hi << 32 | lo) * (1 if nano else 1000), body[20:20 + caplen], origlen, \
            body[pos + 4:pos + 4 + length].decode()


class TcpdumpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.build.cleanup)
        cls.bin_dir = Path(cls.build.name)
        cls.driver = cls.bin_dir / "driver"
        subprocess.run(["cc", "-O2", "-std=gnu11", "-Werror", "-Wall", "-Wextra", "-Isrc",
                        "tests/tcpdump_test.c", "src/tcpdump.c", "src/pcapng.c", "src/perfetto_trim.c",
                        "-pthread", "-o", cls.driver], cwd=ROOT, check=True)
        fake = cls.bin_dir / "tcpdump"
        fake.write_text(f"#!{sys.executable}\n" + r'''
import os, signal, sys, time
assert sys.argv[1:] == ["-i", "any", "-nn", "-p", "-s", "0", "-B", "262144", "-w", "-"]
if os.getenv("FAIL"):
    sys.exit(2)
fixture = open("fixture", "rb").read()
def stop(sig, frame):
    if os.getenv("FLUSH_ON_STOP"):
        sys.stdout.buffer.write(fixture)
        sys.stdout.buffer.flush()
    print(os.environ["COUNT"], "packets captured", file=sys.stderr)
    print(os.environ.get("DROPS", 0), "packets dropped by kernel", file=sys.stderr)
    if os.getenv("IFDROPS"):
        print(os.environ["IFDROPS"], "packets dropped by interface", file=sys.stderr)
    sys.exit(0)
signal.signal(signal.SIGINT, stop)
if os.getenv("DELAY_BLOCK"):
    print("tcpdump: listening on any, link-type LINUX_SLL2", file=sys.stderr, flush=True)
    time.sleep(1)
if not os.getenv("FLUSH_ON_STOP"):
    sys.stdout.buffer.write(fixture)
    sys.stdout.buffer.flush()
if not os.getenv("DELAY_BLOCK"):
    print("tcpdump: listening on any, link-type LINUX_SLL2", file=sys.stderr, flush=True)
if os.getenv("WAIT_FOR_EOF"):
    time.sleep(0.1)
    stop(0, None)
signal.pause()
''')
        fake.chmod(0o700)

    def capture(self, rows, events="", link=276, nano=True, window=0, end=0,
                success=True, exists=False, tail=b"", **options):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        (base / "fixture").write_bytes(classic(rows, link, nano) + tail)
        output = base / "session.pcapng"
        if exists:
            output.write_bytes(b"original")
        env = dict(os.environ, PATH=str(self.bin_dir), COUNT=str(len(rows)))
        env.update(options)
        result = subprocess.run([self.driver, base / "session.pftrace", str(window), str(end)],
                                cwd=base, env=env, input=events.encode(), capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, success, result)
        self.assertGreaterEqual(result.returncode, 0)
        if "PATH" in options:
            self.assertIn(b"cannot execute tcpdump", result.stderr)
        self.assertFalse(set(base.iterdir()) - {base / "fixture", output})
        if exists:
            self.assertEqual(output.read_bytes(), b"original")
        return output

    def test_cooked_and_ethernet_frames_keep_bytes_time_and_late_reader(self):
        for link in (1, 113, 276, 101):
            with self.subTest(link=link):
                data = frame(link, vlan=link == 1)
                rows = [(2 * NS + 123456, data, len(data))]
                events = evidence(2, stamp=4 * NS, tid=89, task="Echo loop")
                events += evidence(1, tid=33, task="softirq") + evidence(0)
                output = self.capture(rows, events, link)
                self.assertEqual(list(read_packets(output, link)), [
                    (*rows[0], "Anettrace TX=网络线程 (pid=42 tid=87) RX=Echo loop (pid=42 tid=89)")])

    def test_ipv6_tcp_sequence_and_microsecond_precision(self):
        data = frame(key=TCP)
        rows = [(2 * NS + 123000, data, len(data))]
        events = evidence(0, key=TCP, task="NetWorker")
        output = self.capture(rows, events, nano=False)
        self.assertEqual(list(read_packets(output, nano=False)),
                         [(*rows[0], "Anettrace TX=NetWorker (pid=42 tid=87) RX=unknown")])
        for idx in (44, 48, 53):  # Sequence, acknowledgement, flags after cooked and IPv6 headers.
            changed = bytearray(data)
            changed[20 + idx] ^= 1
            output = self.capture([(2 * NS, changed, len(changed))], events)
            self.assertNotIn("NetWorker", next(read_packets(output))[3])

    def test_loopback_copy_without_rx_probe_requires_same_packet_instance(self):
        data = frame()
        rows = [(2 * NS, data, len(data))]
        write = evidence(0, packet=77, tid=50, task="Writer")
        copy = evidence(2, stamp=4 * NS, packet=77, tid=51, task="Reader")
        comment = next(read_packets(self.capture(rows, write + copy)))[3]
        self.assertEqual(comment, "Anettrace TX=Writer (pid=42 tid=50) RX=Reader (pid=42 tid=51)")
        for other in (evidence(0, packet=78), write + evidence(0, packet=78),
                      evidence(0, packet=0)):
            comment = next(read_packets(self.capture(rows, other + copy)))[3]
            self.assertIn("RX=unknown", comment)

    def test_no_guess_from_tuple_owner_or_nearby_conflicting_threads(self):
        data = frame()
        rows = [(2 * NS, data, len(data)), (3 * NS, data, len(data)),
                (2 * NS, data[:24], len(data)), (2 * NS, b"other", 5)]
        events = evidence(0) + evidence(0, tid=91, packet=7) + evidence(1)
        events += evidence(2, tid=123, packet=55, task="unrelated")
        events += evidence(0, stamp=2 * NS, key=(*UDP[:4], 456, 0, 0, 0))
        packets = list(read_packets(self.capture(rows, events)))
        self.assertEqual([r[:3] for r in packets], rows)
        self.assertEqual(packets[0][3], "Anettrace TX=ambiguous RX=unknown")
        self.assertTrue(all(r[3] == "Anettrace TX=unknown RX=unknown" for r in packets[1:]))

    def test_ring_cutoff_and_rotated_evidence(self):
        data = frame()
        rows = [(t * NS, data, len(data)) for t in range(2, 6)]
        events = "".join(evidence(0, stamp=i * NS, tid=i) for i in range(1, 5))
        output = self.capture(rows, events, window=1, end=5 * NS)
        packets = list(read_packets(output))
        self.assertEqual([r[:3] for r in packets], rows[-2:])
        self.assertIn("tid=3", packets[0][3])
        self.assertIn("tid=4", packets[1][3])

    def test_delayed_block_cannot_shift_ring_past_stop(self):
        # The delayed block spans enough time to overwrite both ring segments.
        rows = [(t, b"frame", 5) for t in (4 * NS - 1, 4 * NS, 5 * NS, 5 * NS + 1,
                                          6 * NS, 7 * NS)]
        output = self.capture(rows, window=1, end=5 * NS, DELAY_BLOCK="1")
        self.assertEqual([row[:3] for row in read_packets(output)], rows[1:3])

    def test_buffered_stdout_is_drained_through_eof(self):
        data = bytes(range(256)) * 1024
        rows = [(2 * NS + i * 1000, data, len(data)) for i in range(6)]
        output = self.capture(rows, nano=False, end=2 * NS + 4000, FLUSH_ON_STOP="1")
        self.assertEqual([row[:3] for row in read_packets(output, nano=False)], rows[:5])

    def test_errors_cleanup_and_explicit_loss(self):
        self.assertFalse(self.capture([], PATH=str(self.bin_dir / "missing"), success=False).exists())
        self.assertFalse(self.capture([], FAIL="1", success=False).exists())
        self.assertFalse(self.capture([], tail=b"short", success=False).exists())
        self.assertFalse(self.capture([], ABORT_CAPTURE="1").exists())
        self.capture([], exists=True, success=False)
        self.capture([], WAIT_FOR_EOF="1", success=False)
        self.assertEqual(list(read_packets(self.capture([]))), [])
        for options in ({"DROPS": "1"}, {"IFDROPS": "1"}, {"COUNT": "9"}):
            output = self.capture([(2 * NS, b"frame", 5)], success=False, **options)
            self.assertEqual(next(read_packets(output))[1], b"frame")
