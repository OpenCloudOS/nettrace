# 抓取缓冲区与事件丢失

`lost_events` 表示采集记录丢失，不能据此判断网络丢包。BPF 在各 CPU 的
perf 环形缓冲区中写入事件，用户态消费不足时缓冲区会满。

## 长时间采集与窗口保存

从 v0.10.0 起，设备端 `oplus`、`ui`、`sched`、`full` 和主机端所有系统配置均每秒将 Perfetto 数据写入文件。
联合采集和 `--system-trace-only` 共用这套策略。系统缓冲容量只用于吸收短时积压。所有内置配置都将进程统计与高频 ftrace 事件分开缓冲。
`--trace-tags`、`--trace-detail` 和 `--socket-overview` 不改变系统写盘策略。主机 `none` 不启动系统 Perfetto 会话。

### CPU 频点

所有内置系统配置都订阅 `power/cpu_frequency`，并通过 `linux.sys_stats` 每 500 毫秒采样一次各核频率，让长时间没有变频的核心也有记录。联合、仅系统和滚动采集共用这些设置。自定义配置会在已有的 `ftrace_config` 中补上变频事件，未指定 `cpufreq_period_ms` 时补上采样。显式设置的采样周期保持不变。

独立 `--perfetto-events` 和主机 `--profile none` 从各核的 `scaling_cur_freq` 读取快照，目标间隔为 500 毫秒。使用随版本发布的转换工具将 JSONL 中的 `cpu_frequency` 记录转为标准 `cpufreq` 轨道。采样无法还原两次读数间的全部变化，需要逐次变频事件时请启用系统采集。离线或不可读取的核心以 0 标记，全部不可读时独立导出会提示警告并跳过该次快照。

在 Perfetto 中可按核核对采样数和频率范围。下列数值的单位为 kHz。

```sql
SELECT t.cpu, count(*) AS samples, min(c.value) AS min_khz, max(c.value) AS max_khz
FROM counter c JOIN cpu_counter_track t ON t.id = c.track_id
WHERE t.name = 'cpufreq' AND c.value > 0 GROUP BY t.cpu ORDER BY t.cpu;
```

### 写盘及窗口设置

- 定时采集需要为原始文件和合并结果同时留出空间。例如系统数据每秒 15 MiB 时，120 秒约产生 1.76 GiB，合并时应预留至少两份空间，另计网络数据和余量。
- `--ring-buffer --duration N` 持续采集至中断，保存最近 N 秒的事件及解释它们所需的时钟、配置和进程表。系统事件使用两个交替复用的临时文件，停止时按时间戳裁剪。为保留中途启动的进程和线程归属，进程表及其更新单独保留，元数据大小随采集期间的更新量增长。网络窗口在 64 MiB 内存不足时也会暂存到磁盘。临时文件与输出位于同一文件系统，空间需求还取决于窗口长度和事件速率。
- `--perfetto-config` 缺省开启持续写盘，考虑到自定义缓冲区可能较小，默认每 250 毫秒写盘一次。检测到 Perfetto v54 或更高版本时，默认在写盘前刷新数据源（`write_flush_mode: WRITE_FLUSH_ENABLED`），避免低频进程采样在共享小缓冲区中被覆盖。保留显式的写盘、刷新、文件大小和路径设置。关闭写盘、设置过长的周期或使用过小的共享缓冲区仍可能导致覆盖。自定义滚动配置须关闭 `compact_sched` 和压缩，裁剪器遇到不支持的格式会报错。

设备端发现 Perfetto 提前退出、文件截断、缓冲覆盖、刷新失败、写入端丢包、包序列中断、ftrace 解析异常或本次采集新增的内核溢出时返回失败，按日志路径检查原始文件。
设备和主机在合并时逐包检查同一序列的 `previous_packet_dropped`，即使最后一次统计快照没有记录到覆盖也能发现中途丢失。兼容旧版数据源的首包标记。
若设备明确报告无法开启请求的 `sched/sched_switch`，采集失败。其他设备不支持的事件会触发警告，具体项目可在 Perfetto 的 `metadata` 表查询 `ftrace_setup_errors`。
网络导出发生已知丢失时仍会完成收尾并返回非零状态，文件中保留丢失计数。主机合并的 `merge-integrity.json` 记录覆盖字节、丢失块和导入错误。
部分 Oplus 内核输出缺少数值的 `oplus_adfr_display_id`。只有所有导入错误均与这类原始记录计数一致且源文件复核通过时，工具保留原始记录并单独告警，不补造数值。

设备端成品和主机合并文件把 Perfetto 的读取完成通知放在数据之后，保留各包内容、时间戳和通知顺序，避免导入时提前丢弃晚到的帧记录。打开大文件时，全量排序会占用额外内存。
主机原始 `system.pftrace` 保持设备写入的顺序，单独分析它时请给 Trace Processor 加 `--full-sort`。
`--skip-convert` 保留 JSONL 和原始系统文件。已安装 Python 的 `perfetto==0.57.2` 时会逐包检查，结果记入清单的 `packet_stream_checked`。搭配 `--trace-processor` 还会检查系统覆盖和导入错误，缺少校验条件时会提示。
没有上报丢失不等于所有探针、过滤范围和硬件路径均有覆盖。

## tcpdump 抓包缓冲

`--tcpdump` 单独向 libpcap 请求 256 MiB 缓冲（`-B 262144`），不占用 BPF 的 perf 缓冲或导出队列配额。
去掉 `--immediate-mode` 后，支持 [TPACKET_V3 的 Linux libpcap](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.10.6/pcap-linux.c#L2812-L2853) 可以批量交付报文。标准输出也不再用 `-U` 逐包刷新。
Linux 上尝试把读取管道设为 1 MiB，系统拒绝时保留原容量。实际抓包缓冲大小取决于设备和 libpcap。

停止时先固定采集结束时间，再给 tcpdump 约 1.2 秒交付最后一批报文，期间并行处理 Perfetto 和 BPF 收尾。
读取线程一直读到管道关闭。所有读到的报文都计入 tcpdump 输出数量核对，pcapng 只写入保留窗口内的报文。
出现内核或接口丢包、输出计数不符时，命令仍返回非零。持续过载或超过等待时间的积压仍可能造成遗漏。

开发机 PKC130 上用 4 个并发线程在隔离回环中突发发送 1,400 字节 UDP 负载，逐包核对序号和内容。
每轮 4 万包，发送后等 1.3 秒再停，原参数两轮分别漏 13,952 和 10,746 包，仅将缓冲增至 128 MiB 仍漏 8,242 和 9,787 包。
批量模式下，12 万包测试中单独加大标准 I/O 缓冲未稳定改善结果。20 万包、1 MiB 管道、等待 1.4 秒时，128 MiB 两轮均有内核丢包，256 MiB 两轮均为零。
最终配置在发送完立即请求停止的测试中，三轮 4 万包和两轮 20 万包均收齐。结果仅覆盖该设备的回环抓包路径。

## 扩大缓冲区的代价

perf 数据区内存约为 `CPU 缓冲区数量 × 页数 × 系统页大小`，每个 CPU 另有一页元数据。
这些页在抓取期间占用内核内存；增加容量主要增加内存和可容纳的积压，不降低每个事件的处理成本。
高负载下还会延长退出前的排空时间。CPU 数量、内核页大小和可用锁页额度会影响分配能否成功。

以 8 个 CPU、4 KiB 页为例：

| 页数/CPU | 每 CPU 数据区 | 数据区合计 | 比原先增加 |
| --- | --- | --- | --- |
| 1024（原值） | 4 MiB | 32 MiB | 0 |
| 4096 | 16 MiB | 128 MiB | 96 MiB |
| 8192 | 32 MiB | 256 MiB | 224 MiB |

假设每条 perf 记录共 224 字节，单 CPU 分别能容纳约 1.87 万、7.49 万、14.98 万条。
这是容量估算，实际记录大小取决于事件类型。CPU 的容量彼此独立，空闲 CPU 的空间不能供繁忙 CPU 使用。
当事件产生速率持续超过处理速率时，任何有限容量最终都会溢出。

## 当前采集策略

- Perfetto 输出默认先尝试 **16 MiB/CPU**，根据实际页大小换算页数。
  分配返回 `ENOMEM` 时，页数逐次减半，最低尝试到 64 页/CPU，成功后日志打印实际容量。
  显式指定 `--perf-buffer-pages` 时按指定值分配；其他分配错误会直接报告。
- `--capture-trace` 默认使用 **32 MiB 有界队列**，可用 `--capture-queue-mib` 调整为 1..512 MiB。
  未设置 UID/TID/报文过滤的 `--force --trace-detail` 抓取默认使用 **256 MiB**，应对全量阶段事件突发。
  采集线程只复制原始事件，工作线程负责关联、编码和写盘。
  8 CPU 设备上，perf 数据区加导出队列约 **160 MiB**，比旧版增加约 **128 MiB**；另有 BPF map、
  导出状态、线程栈、系统 Perfetto 等内存。
- 导出注释直接编码，避免每个字段单独分配临时内存；数值保持原有文本表示。
  原生文件使用实际提供的 256 KiB 写缓冲，降低小块写盘调用开销。
- 队列满时采集线程不等待磁盘，准确记录队列丢失；`trace_end.lost_events` 包含内核与队列丢失。
  原生轨迹的 `capture_queue.lost_events` 单独记录队列丢失，JSONL 的 `trace_end.queue_lost_events` 同义。
- 抓取结束时先关闭 BPF 生产开关，消费残留 perf 数据，再排空已接收的队列；收到 SIGINT 也会排空。
  所以命令退出可能晚于 `--duration`，排空时间不代表延长有效抓取。
- 原生抓取不再逐条打印丢失警告，结束时汇总。普通终端跟踪保留原来的 1024 页/CPU 和丢失时停止行为。
  `--perfetto-events` 的终端分析仍同步执行。

可覆盖页数，必须为 64 到 16384 之间的 2 的幂：

```sh
# 内存受限设备：4 KiB 页时恢复为 4 MiB/CPU，仍使用异步导出队列
anettrace --capture-trace --uid 10187 --duration 10 \
  --perf-buffer-pages 1024 --output capture.pftrace

# 全量详细突发抓取：以额外内存换取更大的导出积压容量
anettrace --capture-trace --force --trace-detail --duration 10 \
  --capture-queue-mib 256 --output burst.pftrace
```

8 CPU、4 KiB 页、默认 perf 容量下，队列取 32、128、256 MiB 时，perf 数据区与队列
合计约为 160、256、384 MiB。扩大 perf 页数解决内核突发积压；扩大导出队列解决导出突发积压，
两者不能互相替代。

优先缩小 UID、协议、端口范围；扩大 perf 缓冲区适合吸收突发。
持续过载需要减少事件量或降低导出成本，不能承诺所有负载下零丢失。

参考：[Linux perf ring buffer](https://docs.kernel.org/userspace-api/perf_ring_buffer.html)。

## 慢设备停止与失败现场

停止系统 Perfetto 后，先给予至少 30 秒退出宽限期。每 100 ms 检查子进程和 system trace
文件大小；超过宽限期后，只有连续 3 秒未增长才按“疑似停滞”发送 SIGKILL。
文件仍增长时继续等待，每 5 秒输出等待时间、未增长时间、路径和字节数。这里的 30 秒不是
有写入进度时的硬截止时间；文件未增长也只是启发式，无法证明进程必然卡死。
读取进度失败会报告具体错误并保留现场，不把 stat 的超时错误误当作已确认停滞。

这套策略同时用于正常结束和失败中止。强停后最多再等待 2 秒回收子进程，避免无限阻塞。
无法确认退出时，会打印 PID；原始文件保留，可能仍由收到 SIGTERM 的子进程完成写入。

只有成功生成最终文件才删除原始临时 trace。超时、非零退出、导出或合并失败时，保留已经创建的
system trace 和 Anettrace trace（包括空文件），日志打印路径、大小及宽限/停滞阈值。
文件可能不完整，保留不等于验证通过。配置临时文件仍清理；已有用户文件不会被覆盖。

Android 的 system trace 通常保留在 `/data/misc/perfetto-traces/`，其他构建通常位于输出文件旁的
`.system.tmp`；Anettrace 原始部分位于输出文件旁的 `.anettrace.tmp`。以日志中的实际路径为准。
失败后可先复制这些原始文件分析；再次采集使用新的 `--output` 名称，避免覆盖现场。

Perfetto 在结束时会请求数据源刷新缓冲区；这是正常停止的一部分，不能只按进程运行时长判定失败。
参见 [Perfetto 数据流说明](https://perfetto.dev/docs/concepts/buffers)。
