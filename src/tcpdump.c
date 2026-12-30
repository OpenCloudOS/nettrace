// SPDX-License-Identifier: MulanPSL-2.0
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include "pcapng.h"

#define NS_PER_SEC 1000000000ULL

static struct {
	char path[PATH_MAX];
	pid_t pid;
	FILE *log;
	pthread_t reader, stopper;
	bool started, draining, incomplete;
	atomic_bool done;
	atomic_int error;
	atomic_uint_fast64_t end_ns;
	uint64_t offset_ns, count;
	struct pcap_header header;
	struct perfetto_window frames;
	struct packet_index index;
} dump;

static uint64_t now_ns(clockid_t clock)
{
	struct timespec t;

	return clock_gettime(clock, &t) ? 0 : (uint64_t)t.tv_sec * NS_PER_SEC + t.tv_nsec;
}

/* Consume stdout independently of the BPF exporter. Each anonymous segment
 * contains whole records, never partial raw files in the output directory. */
static void *drain_packets(void *arg)
{
	struct frame {
		struct pcap_record record;
		uint8_t bytes[];
	} *frame = NULL;
	FILE *input = arg;
	int err = pcap_read_header(input, &dump.header);

	if (!err) {
		frame = malloc(sizeof(*frame) + dump.header.snaplen);
		if (!frame)
			err = -ENOMEM;
	}
	while (!err) {
		uint64_t ts, end;

		err = pcap_read_record(input, &dump.header, &frame->record, frame->bytes);
		if (err <= 0)
			break;
		/* Count the entire pipe for check_counts(), but never let traffic
		 * during shutdown rotate the last in-window segment away. */
		dump.count++;
		ts = pcap_timestamp_ns(&dump.header, &frame->record);
		end = dump.end_ns;
		err = 0;
		if (!end || ts <= end)
			err = perfetto_window_write(&dump.frames, ts, frame,
						    sizeof(*frame) + frame->record.captured);
	}
	if (err)
		dump.error = err;
	free(frame);
	fclose(input);
	dump.done = true;
	return NULL;
}

static int start_child(void)
{
	int fds[2], log_fd = fileno(dump.log), err;
	pid_t parent = getpid();
	FILE *input;

	if (pipe(fds))
		return -errno;
#ifdef F_SETPIPE_SZ
	/* Absorb short writer stalls. Restricted kernels can keep their default. */
	(void)fcntl(fds[0], F_SETPIPE_SZ, 1024 * 1024);
#endif
	dump.pid = fork();
	if (!dump.pid) {
		close(fds[0]);
		/* Only the parent handles a terminal interrupt. Stop this child
		 * after BPF is disabled, even when the whole CLI group got Ctrl-C. */
		if (setpgid(0, 0) || signal(SIGINT, SIG_DFL) == SIG_ERR ||
		    signal(SIGTERM, SIG_DFL) == SIG_ERR ||
		    dup2(fds[1], STDOUT_FILENO) < 0 || dup2(log_fd, STDERR_FILENO) < 0)
			_exit(126);
#ifdef __linux__
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
			_exit(126);
#else
		(void)parent;
#endif
		close(fds[1]);
		/* -B is in KiB. Allow Linux TPACKET_V3 batching and buffered stdout. */
		execlp("tcpdump", "tcpdump", "-i", "any", "-nn", "-p", "-s", "0",
		       "-B", "262144", "-w", "-", (char *)NULL);
		_exit(errno == ENOENT ? 127 : 126);
	}
	err = errno;
	close(fds[1]);
	if (dump.pid < 0) {
		close(fds[0]);
		return -err;
	}
	input = fdopen(fds[0], "rb");
	if (!input) {
		err = errno;
		close(fds[0]);
		return -err;
	}
	err = pthread_create(&dump.reader, NULL, drain_packets, input);
	if (err) {
		fclose(input);
		return -err;
	}
	dump.started = true;
	return 0;
}

static int diagnostics(char *buf, size_t size)
{
	ssize_t n = pread(fileno(dump.log), buf, size - 1, 0);

	if (n < 0)
		return -errno;
	buf[n] = 0;
	return 0;
}

static int wait_ready(void)
{
	char log[4096];

	for (int i = 0; i < 500; i++) {
		if (diagnostics(log, sizeof(log)))
			return -EIO;
		if (dump.done)
			return -EPIPE;
		if (strstr(log, "listening on any"))
			return 0;
		usleep(10000);
	}
	return -ETIMEDOUT;
}

int tcpdump_start(const char *trace_path, uint32_t window_s)
{
	uint64_t span = window_s ? (uint64_t)window_s * NS_PER_SEC : UINT64_MAX;
	size_t n = strlen(trace_path);
	struct stat st;
	int err;

	if (n >= 8 && !strcmp(trace_path + n - 8, ".pftrace"))
		n -= 8;
	if (n + sizeof(".pcapng") > sizeof(dump.path))
		return -ENAMETOOLONG;
	snprintf(dump.path, sizeof(dump.path), "%.*s.pcapng", (int)n, trace_path);
	if (!lstat(dump.path, &st))
		return -EEXIST;
	if (errno != ENOENT)
		return -errno;
	err = capture_tempfile(dump.path, &dump.log);
	if (!err)
		err = perfetto_window_open(&dump.frames, dump.path, span);
	if (!err)
		err = packet_index_open(&dump.index, dump.path, span);
	if (!err)
		err = start_child();
	if (!err)
		err = wait_ready();
	if (err) {
		int child_err = tcpdump_finish(false);

		if (child_err == -ENOENT || child_err == -EACCES) {
			fprintf(stderr, "cannot execute tcpdump; check PATH and executable permissions\n");
			return child_err;
		}
		return err;
	}
	fprintf(stderr, "tcpdump -i any: capturing full packets across all UIDs; "
		"Anettrace filters only limit thread annotations\n");
	return 0;
}

/* Called under the Perfetto export lock, including its initial snapshot. */
void tcpdump_clock(uint64_t monotonic_ns, uint64_t realtime_ns)
{
	if (dump.started)
		dump.offset_ns = realtime_ns - monotonic_ns;
}

void tcpdump_observe(const struct packet_evidence *event)
{
	int err;

	if (!dump.started || dump.error || !dump.offset_ns)
		return;
	err = packet_index_add(&dump.index, event, event->time_ns + dump.offset_ns);
	if (err)
		dump.error = err;
}

bool tcpdump_failed(void)
{
	return dump.started && (dump.done || dump.error);
}

static void interrupt_child(void)
{
	if (dump.done)
		dump.incomplete = true;
	if (kill(dump.pid, SIGINT))
		dump.incomplete = true;
}

/* SIGINT breaks libpcap's loop without reading a partially filled kernel
 * block. Allow tcpdump's 1 s read timeout plus scheduling slack, in parallel
 * with Perfetto shutdown and the BPF drain, outside the export lock. */
static void *stop_after_drain(void *unused)
{
	struct timespec delay = { .tv_sec = 1, .tv_nsec = 200000000 };

	(void)unused;
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
	interrupt_child();
	return NULL;
}

void tcpdump_stop(uint64_t realtime_ns)
{
	if (dump.pid <= 0 || dump.end_ns)
		return;
	dump.end_ns = realtime_ns ? realtime_ns : now_ns(CLOCK_REALTIME);
	/* Startup failures and cancellations have no capture window to drain. */
	if (realtime_ns && !dump.done && !dump.error) {
		int err = pthread_create(&dump.stopper, NULL, stop_after_drain, NULL);

		if (!err) {
			dump.draining = true;
			return;
		}
		fprintf(stderr, "cannot wait for buffered tcpdump packets: %s\n", strerror(err));
		dump.incomplete = true;
	}
	interrupt_child();
}

static int reap_child(void)
{
	int status;
	pid_t pid;

	for (int i = 0; i < 500; i++) {
		pid = waitpid(dump.pid, &status, WNOHANG);
		if (pid == dump.pid) {
			if (!WIFEXITED(status))
				return -EIO;
			switch (WEXITSTATUS(status)) {
			case 0: return 0;
			case 126: return -EACCES;
			case 127: return -ENOENT;
			default: return -EIO;
			}
		}
		if (pid < 0 && errno != EINTR)
			return -errno;
		usleep(10000);
	}
	kill(dump.pid, SIGKILL);
	while (waitpid(dump.pid, &status, 0) < 0 && errno == EINTR)
		;
	return -ETIMEDOUT;
}

static int publish_pcapng(void)
{
	char temp[PATH_MAX];
	struct pcap_stats stats = {};
	FILE *out;
	int fd, err;

	if (snprintf(temp, sizeof(temp), "%s.XXXXXX", dump.path) >= (int)sizeof(temp))
		return -ENAMETOOLONG;
	fd = mkstemp(temp);
	if (fd < 0)
		return -errno;
	out = fdopen(fd, "wb");
	if (!out) {
		err = -errno;
		close(fd);
		goto cleanup;
	}
	err = pcapng_write(out, &dump.header, &dump.frames, &dump.index,
			   dump.end_ns, &stats);
	if (!err && (fflush(out) || fsync(fd)))
		err = -errno;
	if (fclose(out) && !err)
		err = -EIO;
	if (err)
		goto cleanup;
#ifdef SYS_renameat2
	if (syscall(SYS_renameat2, AT_FDCWD, temp, AT_FDCWD, dump.path, 1 /* RENAME_NOREPLACE */))
		err = -errno;
#else
	if (link(temp, dump.path))
		err = -errno;
#endif
	if (!err)
		printf("pcapng: %s\npackets: %" PRIu64 ", with thread: %" PRIu64
		       ", ambiguous: %" PRIu64 "\n", dump.path, stats.frames,
		       stats.matched, stats.ambiguous);
cleanup:
	unlink(temp);
	return err;
}

/* 'received by filter' may include both copies of loopback traffic. Compare
 * the actual tcpdump write count and check the kernel drop counter instead. */
static bool check_counts(char *log)
{
	bool captured = false, dropped = false;
	char *line, *state;

	for (line = strtok_r(log, "\n", &state); line; line = strtok_r(NULL, "\n", &state)) {
		uint64_t n;
		char kind[64];

		if (sscanf(line, "%" SCNu64 " %*s %63[^\n]", &n, kind) != 2)
			continue;
		if (!strcmp(kind, "captured"))
			captured = n == dump.count;
		if (!strcmp(kind, "dropped by kernel"))
			dropped = n == 0;
		if (!strcmp(kind, "dropped by interface") && n)
			return false;
	}
	return captured && dropped;
}

int tcpdump_finish(bool publish)
{
	int err = 0;
	char log[4096] = {};

	if (dump.pid > 0) {
		tcpdump_stop(0);
		if (dump.draining)
			pthread_join(dump.stopper, NULL);
		err = reap_child();
	}
	if (dump.started)
		pthread_join(dump.reader, NULL);
	if (dump.log) {
		if (!diagnostics(log, sizeof(log)) && *log)
			fprintf(stderr, "%s", log);
		fclose(dump.log);
	}
	if (!err && dump.error)
		err = dump.error;
	if (publish && dump.started && !err) {
		err = publish_pcapng();
		if (!err && (dump.incomplete || !check_counts(log)))
			err = -ENOBUFS;
	}
	if (err && publish)
		fprintf(stderr, "tcpdump capture incomplete: %s\n", strerror(-err));
	perfetto_window_close(&dump.frames);
	packet_index_close(&dump.index);
	memset(&dump, 0, sizeof(dump));
	return err;
}
