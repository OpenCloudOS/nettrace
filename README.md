# Anettrace

面向 Linux 与 Android 的 eBPF 网络诊断工具：追踪报文与 Socket、定位丢包和延迟、统计线程流量，并将网络事件与系统调度合并为 Perfetto 时间线。

[下载正式版](https://github.com/ron159/Anettrace/releases/latest) · [使用手册](https://github.com/ron159/Anettrace/wiki) · [CLI 参考](https://github.com/ron159/Anettrace/wiki/CLI-Reference) · [问题反馈](https://github.com/ron159/Anettrace/issues)

## 主要功能

- **报文诊断**：IPv4/IPv6、TCP/UDP/ICMP/ARP，地址、端口、UID、TID 等过滤；支持异常路径、内核丢包、RTT 和协议栈延迟分析。
- **流量统计**：按线程与端点统计 TCP/UDP 收发量；交互界面提供速率、累计量、进程汇总和历史回看。
- **Perfetto 采集**：系统与网络联合时间线、精简/极简/详细展示、环形缓冲和自定义配置；支持 Android 仅系统采集。
- **应用链路**：按包名解析 UID，关联 socket / flow / packet / call，按需记录直接唤醒上下文与早期 RX。
- **离线分析**：生成可筛选的 HTML/JSON 性能报告，查看连接、Socket 时序、慢调用和调度，并定位 Perfetto 原始事件；支持独立安装的 AI 分析 Skill。
- **TCP 建连诊断**：主机工具采集 Android 应用连接证据并生成诊断报告。

## 快速开始

### Android arm64

```sh
version=0.10.4
curl -fLO "https://github.com/ron159/Anettrace/releases/download/v${version}/anettrace-${version}-android-arm64-dual"
curl -fLO "https://github.com/ron159/Anettrace/releases/download/v${version}/SHA256SUMS"
grep " anettrace-${version}-android-arm64-dual$" SHA256SUMS | shasum -a 256 -c -
adb push "anettrace-${version}-android-arm64-dual" /data/local/tmp/anettrace
adb shell chmod 0755 /data/local/tmp/anettrace
adb shell /data/local/tmp/anettrace --version
```

在设备 root shell 中采集目标 UID 的网络与系统时间线：

```sh
cd /data/local/tmp
./anettrace --capture-trace --uid 10187 --duration 15 --output app-network.pftrace
```

将 `10187` 换成目标应用 UID，再在主机拉取文件，用 [Perfetto UI](https://ui.perfetto.dev/) 打开：

```sh
adb pull /data/local/tmp/app-network.pftrace .
```

在 Perfetto 中展开目标线程，查看 `<线程名>-network` 子轨道。例如 `NetWorker` 的收发事件在 `NetWorker-network` 上。缺少线程名时显示 `tid 1234-network`。

内置系统配置每秒写盘。长时间采集请预留原始文件和合并文件的空间，留意退出状态与[丢失检查](docs/capture-buffers.md)。
如需保留从开始到结束的全部时间线，使用定时采集。`--ring-buffer` 只保留停止前指定时长的窗口。

### Linux

安装构建依赖后运行（见[编译与设备要求](https://github.com/ron159/Anettrace/wiki/Build-and-Device-Requirements)）：

```sh
git clone https://github.com/ron159/Anettrace.git
cd Anettrace
make -j$(nproc) all
sudo ./src/anettrace --proto icmp --detail
```

### 主机离线分析

在源码仓库中运行，Python 3.10+：

```sh
python3 -m venv .venv
.venv/bin/pip install -r skills/anettrace-analysis/requirements.txt
.venv/bin/python skills/anettrace-analysis/scripts/network_report.py inspect capture.pftrace
.venv/bin/python skills/anettrace-analysis/scripts/network_report.py analyze capture.pftrace --out report --serve --open
```

生成 `report/report.html` 和 `report/report.json`。支持按 UID、流、Socket、协议、端点、调用耗时及时间窗组合筛选；AI 安装与使用见[独立分析 Skill](https://github.com/ron159/Anettrace/wiki/Analysis-Skill)。分析能力随 Skill 更新，无需重新编译采集器。

## 常用命令

以下命令在设备 root shell 中运行：

```sh
# 交互流量：速率、累计量和历史
./anettrace --traffic-ui --proto tcp --uid 10187 --interval 1

# 极简网络标签
./anettrace --capture-trace --trace-tags --uid 10187 --duration 15 --output tags.pftrace

# 同步抓取所有接口的完整包，生成 app.pftrace 和 app.pcapng
./anettrace --capture-trace --tcpdump --uid 10187 --duration 120 --output app.pftrace

# 持续抓取，Ctrl+C 后保存最近 30 秒
./anettrace --capture-trace --ring-buffer --uid 10187 --duration 30 --output recent.pftrace
```

仅系统采集可在有 Perfetto 访问权限的 `adb shell` 中运行，无需 root：

```sh
adb shell /data/local/tmp/anettrace --capture-trace --system-trace-only \
  --duration 10 --output /data/local/tmp/system.pftrace
```

## 同步抓取 tcpdump

设备端联合采集加 `--tcpdump` 后，Anettrace 从 `PATH` 启动 tcpdump，使用 `-i any -s 0` 抓取所有接口的完整报文。**`--uid`、`--tid` 等条件只限制 Anettrace 证据，pcapng 可能含其他应用的数据和敏感内容。** 默认不开启，仅系统模式不支持。

为减少突发流量下的漏包，tcpdump 请求 [256 MiB 抓包缓冲](docs/capture-buffers.md#tcpdump-抓包缓冲)并批量输出。正常停止时预留约 1.2 秒读取尾包，按原始时间戳排除停止后的报文。

NetworkToolbox 只需启动一次 Anettrace。等待 `begin trace...` 后进行测试，定时结束或向 Anettrace 发送 SIGINT / SIGTERM。等待进程退出，再取回 `--output` 指定的轨迹和同名 `.pcapng`。传目录或省略路径时可读取日志中的 `combined trace:` 和 `pcapng:`。两份文件都应使用新路径。环形模式保留最近的时长窗口。退出码非零表示采集未完整成功，即使已有输出也应提示用户检查日志。

停止后设备端按时间和有方向的五元组匹配 TCP/UDP，核对 IP 长度、IPv4 ID 和 TCP 序列号、确认号、标记位。发送端取实际提交线程，接收端沿同一报文实例查找应用复制或释放线程。Wireshark 可用 `frame.comment contains "NetWorker"` 或 `frame.comment contains "tid=1234)"` 过滤。缺少证据显示 `unknown`，多个线程冲突显示 `ambiguous`。未匹配、分片、聚合或其他协议的包仍保留。原始数据只临时写入匿名文件，需预留合并期间的存储空间。

使用默认精简模式或 `--trace-tags` 联合抓包时，支持原始跟踪点的 kprobe 后端还会保留已跟踪报文的 `netif_receive_skb` 时间。如果缺少传输层接收事件，同一报文实例在 1 秒内被应用读取，Perfetto 会在 `Anettrace metadata` 上标出该内核观测点和 CPU。它不会替代线程归属证据，也不会改变 pcapng 中的原包。

## 必要说明

- 所有内置系统配置均采集 CPU 变频事件和每核频率快照。仅系统、联合及滚动抓包均可查看 `cpufreq` 轨道。独立 JSONL 和主机 `none` 通过 sysfs 采样，详见[采集配置与限制](docs/capture-buffers.md)。
- 网络追踪需要 root、BPF 加载/挂载权限及目标内核支持；默认 CO-RE 构建需要 `/sys/kernel/btf/vmlinux`。用 `anettrace -t '?'` 查看可用追踪点。
- `--tid`（兼容旧 `--pid`）按精确线程过滤；主机采集工具的 `--package` 可解析应用 UID。
- 默认网络展示为精简模式；`--trace-tags` 为极简模式，`--trace-detail` 展开可用探针。`--trace-profile`（主机脚本 `--profile`）选择系统数据源，默认为 `oplus`（基于 `ui` 增加 `ftrace_print`/`ftrace/print`，并自动开关 OPPO/ColorOS `/proc/oplus_scheduler/sched_assist/debug_enabled` 以采集进程 `9999` UX 状态；节点不存在或无权限时优雅降级继续抓取），亦支持 `ui`、`sched`、`full`；`--detail` 增加字段。
- 离线报告需要含 Anettrace 网络事件的轨迹；首次运行可能下载 Trace Processor，离线时指定 `--trace-processor`。交互筛选与 Perfetto 定位需本地服务；按 Ctrl+C 停止。
- 流量按成功收发返回量统计，调用耗时含阻塞与调度等待；两者分别区别于线上字节数和网络 RTT。轨迹与报告包含地址、端口及线程等诊断信息。

## 文档

| 主题 | 入口 |
| --- | --- |
| 安装与参数 | [快速开始](https://github.com/ron159/Anettrace/wiki/Quick-Start) · [CLI 参考](https://github.com/ron159/Anettrace/wiki/CLI-Reference) · [构建要求](https://github.com/ron159/Anettrace/wiki/Build-and-Device-Requirements) |
| 实时诊断 | [报文追踪](https://github.com/ron159/Anettrace/wiki/Packet-Tracing-and-Diagnostics) · [流量统计](https://github.com/ron159/Anettrace/wiki/Traffic-Statistics) · [TCP 建连诊断](https://github.com/ron159/Anettrace/wiki/TCP-Connect-Diagnostics) |
| 采集与链路 | [Perfetto 采集](https://github.com/ron159/Anettrace/wiki/Perfetto-Trace-Capture) · [应用链路采集](https://github.com/ron159/Anettrace/wiki/Application-Flow-Capture) · [链路分析](https://github.com/ron159/Anettrace/wiki/Perfetto-Chain-Analysis) |
| 离线报告与 AI | [收发性能报告](https://github.com/ron159/Anettrace/wiki/Network-Performance-Report) · [独立分析 Skill](https://github.com/ron159/Anettrace/wiki/Analysis-Skill) |
| 排障与源码说明 | [常见问题](https://github.com/ron159/Anettrace/wiki/Troubleshooting) · [抓取缓冲区与丢事件](docs/capture-buffers.md) · [启动耗时与 A/B 基准](docs/hook-startup-baseline.md) · [仓库文档](docs/) |

## 来源与许可

推荐使用 `master`；`android-tracing` 为 TRACING-only 实验分支。项目源于 [OpenCloudOS/nettrace](https://github.com/OpenCloudOS/nettrace)，采用 [Mulan PSL v2](LICENSE)。
