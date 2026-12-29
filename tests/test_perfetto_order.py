"""Perf-buffer migration must not pair a stale return with a new call."""
import unittest

from tests import test_flow_identity as helpers


class PerfettoOrderTests(unittest.TestCase):
    run_source = helpers.FlowIdentityTests.run_source

    def test_tick_does_not_expire_evidence_ahead_of_buffered_packets(self):
        code = r'''
#include <pthread.h>
#include <time.h>
typedef long long s64;
typedef int32_t s32;
#include "src/progs/shared.h"
#include "src/perfetto_order.h"
static struct perfetto_order sample_order;
static FILE *export_file, *native_file;
static pthread_mutex_t export_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t rx_context_lock=PTHREAD_MUTEX_INITIALIZER;
static u64 capture_end_ns, rx_context, overview, sampled;
static size_t flow_count=1;
static struct flow { bool active; u8 protocol; u64 last_ts; } flows[1];
#define UDP_FLOW_IDLE_NS 30000000000ULL
static u64 timespec_to_ns(const struct timespec *unused) { return UDP_FLOW_IDLE_NS+100; }
static void perfetto_export_ordered(const void *p, int cpu, u32 size) {
    flows[0].last_ts=((const rx_handoff_event_t *)p)->ts;
}
static void rx_context_expire(u64 *rx, u64 ts) { *rx=ts; }
static void write_clock_snapshot_if_due(void) {}
static void sample_cpu_frequency(u64 ts) { sampled=ts; }
static void native_packet_overview_flush(u64 ts, bool all) { overview=ts; }
static void flow_finish(struct flow *f, u64 ts, const char *reason, bool idle) {
    f->active=false;
}
''' + helpers.function(helpers.EXPORT.read_text(), "perfetto_export_tick")
        result = self.run_source(code, r'''
export_file=stdout;
flows[0]=(struct flow){true,IPPROTO_UDP,100};
rx_handoff_event_t event={.meta=FUNC_TYPE_RX_HANDOFF,.ts=UDP_FLOW_IDLE_NS+99};
perfetto_order_push(&sample_order,&event,1,sizeof(event),perfetto_export_ordered);
perfetto_export_tick();
printf("%d %zu %llu %llu %llu",flows[0].active,sample_order.count,
       sampled-rx_context, sampled-overview, sampled);
''')
        self.assertEqual(result, ["1", "1", "10000000", "10000000", "30000000100"])

    def test_stable_bounded_drain_reuse_and_extended_records(self):
        code = r'''
#include <assert.h>
typedef long long s64;
typedef int32_t s32;
#include "src/progs/shared.h"
#define PERFETTO_ORDER_SLOTS 4
#include "src/perfetto_order.h"
static struct perfetto_order q;
static unsigned n;
static int seen[24];
static void take(const void *data, int cpu, u32 size) {
    assert(n < 24);
    if (cpu==9) {
        assert(size==sizeof(detail_nf_hooks_event_t));
        assert(((const detail_nf_hooks_event_t *)data)->hooks[5]==444);
    }
    if (cpu==10) {
        assert(size==MAX_EVENT_SIZE+16);
        assert(((const unsigned char *)data)[size-1]==55);
    }
    seen[n++]=cpu;
}
static void submit(int cpu, u64 ts) {
    rx_handoff_event_t sample={.meta=FUNC_TYPE_RX_HANDOFF,.ts=ts};
    perfetto_order_push(&q,&sample,cpu,sizeof(sample),take);
    memset(&sample,0xff,sizeof(sample));
}
'''
        result = self.run_source(code, r'''
submit(1,40); submit(2,20); submit(3,20); submit(4,30);
assert(q.count==4 && !n);
submit(0,10); /* older than every retained sample */
submit(5,30); /* pressure releases the oldest, even on a tie */
assert(n==2 && seen[0]==0 && seen[1]==2);
perfetto_order_drain(&q,30,take);
assert(n==5 && seen[2]==3 && seen[3]==4 && seen[4]==5);
submit(6,40); submit(7,41); submit(8,42);
detail_nf_hooks_event_t extended={};
extended.event.meta=FUNC_TYPE_FUNC;
extended.event.pkt.ts=43; extended.hooks[5]=444;
perfetto_order_push(&q,&extended,9,sizeof(extended),take);
memset(&extended,0,sizeof(extended));
unsigned char large[MAX_EVENT_SIZE+16]={};
extended.event.pkt.ts=44;
memcpy(large,&extended,sizeof(extended));
large[sizeof(large)-1]=55;
perfetto_order_push(&q,large,10,sizeof(large),take);
assert(!q.count && n==11);
submit(11,50); submit(12,50+PERFETTO_ORDER_NS);
assert(q.count==1 && n==12);
perfetto_order_drain(&q,UINT64_MAX,take);
assert(!q.count && n==13);
for (unsigned i=0;i<n;i++) printf("%d ",seen[i]);
''')
        self.assertEqual(result, "0 2 3 4 5 1 6 7 8 9 10 11 12".split())

    def test_migration_preserves_io_and_syscall_boundaries(self):
        source = helpers.EXPORT.read_text()
        code = r'''
#include <assert.h>
#include <pthread.h>
typedef long long s64;
typedef int32_t s32;
#include "src/progs/shared.h"
#include "src/rx_context.h"
#include "src/perfetto_order.h"
static struct perfetto_order sample_order;
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
static FILE *export_file, *native_file;
static struct { bpf_args_t bpf_args; } trace_ctx;
static struct rx_context rx_context;
static pthread_mutex_t rx_context_lock=PTHREAD_MUTEX_INITIALIZER;
typedef struct { int unused; } trace_t;
static trace_t trace;
static trace_t *get_trace(u16 index) { return &trace; }
static bool trace_using_sk(trace_t *t) { return false; }
static struct {
    network_syscall_event_t event;
    u64 flow_id,completed_ts;
    bool active;
} pending_syscalls[8];
static size_t pending_syscall_count;
static u64 lost_events,open_io,closed[8];
static unsigned complete,incomplete,invalid,io_count;
static void export_network_syscall(const network_syscall_event_t *call,u64 flow,bool partial) {
    if (partial) incomplete++;
    else closed[complete++]=call->start_ts;
}
''' + helpers.function(source, "handle_network_syscall") + r'''
static void perfetto_export_event_now(const void *data,int cpu,u32 size) {
    u16 type=*(const u16 *)data;
    if (type==FUNC_TYPE_SYSCALL) handle_network_syscall(data);
    else if (type==FUNC_TYPE_FUNC) {
        if (open_io) invalid++;
        open_io=((const detail_event_t *)data)->ske.ts;
    } else if (type==FUNC_TYPE_RET || type==FUNC_TYPE_TRACING_RET) {
        u64 end=type==FUNC_TYPE_RET ? ((const retevent_t *)data)->ts :
                ((const detail_event_t *)data)->ske.ts;
        if (!open_io || end<=open_io) invalid++;
        open_io=0; io_count++;
    }
}
''' + helpers.function(source, "perfetto_export_ordered") + helpers.function(source, "perfetto_export_event")
        result = self.run_source(code, r'''
export_file=stdout;
network_syscall_event_t call={.meta=FUNC_TYPE_SYSCALL,.tid=12,.tgid=10,
    .kind=NETWORK_SYS_RECVFROM,.start_ts=100,.ts=100};
detail_event_t io={.meta=FUNC_TYPE_FUNC,.tid=12,.tgid=10};
io.ske.ts=110;
perfetto_export_event(&call,1,sizeof(call));
perfetto_export_event(&io,1,sizeof(io));
/* The task migrated from CPU 1 to 3 and back. CPU 1 drains first. */
call.start_ts=call.ts=300;
io.ske.ts=310;
perfetto_export_event(&call,1,sizeof(call));
perfetto_export_event(&io,1,sizeof(io));
retevent_t ret={.meta=FUNC_TYPE_RET,.tid=12,.ts=180};
perfetto_export_event(&ret,3,sizeof(ret));
call.finished=1; call.start_ts=100; call.ts=200;
perfetto_export_event(&call,3,sizeof(call));
io.meta=FUNC_TYPE_TRACING_RET; io.ske.ts=380;
perfetto_export_event(&io,1,sizeof(io));
call.start_ts=300; call.ts=400;
perfetto_export_event(&call,1,sizeof(call));
/* Advance the event clock past the reordering window. */
connect_event_t next={.meta=FUNC_TYPE_CONNECT,.ts=2000000000};
perfetto_export_event(&next,1,sizeof(next));
printf("%u %u %u %u %llu %llu",complete,incomplete,io_count,invalid,closed[0],closed[1]);
''')
        self.assertEqual(result, ["2", "0", "2", "0", "100", "300"])
