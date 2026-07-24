# Plan3: 云端仿真的早期检测与流级告警

基于 LPD-Miner (ET-BERT 教师 + BiLSTM 学生) 的流级挖矿流量检测实验环境。

## 模型

- **架构**: Word2Vec(16dim, frozen) → BiLSTM(16, bi) → FC(32→32) → FC(32→4)
- **参数**: 5,812
- **标签**: 0=Benign, 1=Stratum-BTC, 2=Stratum-ETC, 3=Stratum-XMR
- **预处理**: `raw[46:]` = 去掉 Ethernet(14)+IP(20)+TCP ports/seq/ack(12), 保留 TCP flags/window + TLS payload
- **训练**: 单包级别 (SplitCap `-s packets 1`, 每类 21,000 样本)

## 快速开始

```bash
# 1. 安装依赖
bash scripts/install.sh

# 2. 构建镜像
docker compose build

# 3. 启动环境
docker compose up -d

# 4. 预处理 PCAP（生成截断流 + manifest）
python3 scripts/prep_pcaps.py

# 5. 运行实验（推荐先跑 exp0 验证管线）
python3 scripts/run_experiment.py exp0 --pcap pcaps/mining/miner_submit.pcap
python3 scripts/run_experiment.py exp1 --strategies A,B,C --N-values 1,3,5
python3 scripts/run_experiment.py exp2 --scenarios R10,R1 --pps 30
python3 scripts/run_experiment.py exp3 --conditions N0,N1
python3 scripts/run_experiment.py exp4 --pps 1000,5000,10000,20000 --instance S1
python3 scripts/run_experiment.py exp5
```

## 目录结构

```
plan3/
├── compose.yaml              # Docker Compose 编排 (detector, replay, iperf3, mosquitto)
├── docker/
│   ├── detector/             # 检测程序镜像
│   │   ├── main.py           # 主入口 (LIVE/OFFLINE 模式)
│   │   ├── model.py          # Word2Vec + BiLSTM 模型加载
│   │   ├── preprocess.py     # bigram 编码 (raw[46:], 匹配训练)
│   │   ├── flow_tracker.py   # 五元组流表 (双向合并/超时清理/去重)
│   │   ├── alarm.py          # 告警策略 A/B/C
│   │   ├── batch_buffer.py   # 批量推理缓冲
│   │   ├── logger.py         # JSONL 日志 (packet/flow/system)
│   │   └── stats.py          # 系统指标 (CPU/RSS/pps)
│   ├── replay/               # PCAP 回放镜像 (tcpreplay)
│   └── logger/               # 日志收集容器
├── models/                   # 模型文件 (12 MB, git 托管)
│   ├── custom_word2vec_16.model    # Word2Vec 词向量 (8.4 MB)
│   ├── encryptd_vocab.txt          # 词典 (294 KB)
│   └── student_dim_16_word2vec_16_epoch_*.bin  # BiLSTM 权重
├── pcaps/                    # 实验 PCAP (git 不托管)
│   ├── mining/               # 挖矿流量 (CJ-Sniffer + 自定义 XMR)
│   ├── benign/               # 良性流量 (ISCX + VNAT)
│   ├── truncated/            # 截断单流 PCAP + manifest
│   └── exp5/                 # 实验五产出: VPN 加密矿流 PCAP
├── ovpn/                     # OpenVPN 静态密钥 (server/client conf + static.key)
├── configs/
│   ├── detector_config.yaml      # 检测器配置
│   └── experiment_config.yaml    # 实验参数
├── scripts/
│   ├── _common.py                # 公共模块: 路径/Docker/流日志/指标
│   ├── run_experiment.py         # 统一实验入口 (exp0 ~ exp5)
│   ├── exp0_consistency.py       # 离线 vs 在线一致性
│   ├── exp1_prefix.py            # 前 N 包策略比较
│   ├── exp2_mixing.py            # 混合比例实验
│   ├── exp3_network.py           # 网络条件实验
│   ├── exp4_stress.py            # 压力测试
│   ├── exp5_vpn.py               # VPN 隧道伪装 (重放 + 包级检测)
│   ├── prep_pcaps.py             # PCAP 五元组分流 + 截断
│   ├── prep_exp2_pcaps.py        # 实验二前置: 混合比例 PCAP 构建
│   └── install.sh                # 环境安装
├── tests/                    # 测试与工具
│   ├── test_flow_tracker.py      # 流跟踪单元测试
│   └── compute_sha256.sh         # PCAP SHA-256 校验
├── logs/                     # 运行时日志
├── results_tables/           # 结果 CSV (T1-T10, git 托管)
│   ├── T1_environment.csv         # 云实例环境参数
│   ├── T2_traffic_scenarios.csv   # 场景流数/包数/比例
│   ├── T3_prefix_strategy.csv     # 策略×N 值 P/R/F1
│   ├── T4_detection_delay.csv     # TTD/BTD
│   ├── T5_prevalence.csv          # 混合比例检测结果
│   ├── T6_network_conditions.csv  # 网络条件影响
│   ├── T7_instance_performance.csv    # 压力测试吞吐/资源
│   ├── T8_latency_breakdown.csv        # 压力测试时延分解
│   ├── T9_flow_alarm_log.csv           # 逐流告警日志 (54K 行)
│   └── T10_exp5_vpn_packet.csv         # VPN 包级伪装 (99.99%)
├── reference/                # 学长原始代码参考
├── datasets/                 # 训练数据集 (git 不托管)
└── venv/                     # Python 虚拟环境 (git 不托管)
```

## 实验总览

| 实验 | 脚本 | 内容 | 状态 |
|------|------|------|:--:|
| exp0 | `exp0_consistency.py` | 离线 vs 在线一致性验证 | ✅ |
| exp1 | `exp1_prefix.py` | 前 N 包策略比较 | ✅ |
| exp2 | `exp2_mixing.py` | 混合比例 (10%/1%/0.1%) | ✅ |
| exp3 | `exp3_network.py` | 网络条件 (延迟/丢包) | ✅ |
| exp4 | `exp4_stress.py` | 压力测试 (1k-20k pps) | ✅ |
| exp5 | `exp5_vpn.py` | VPN 隧道伪装 | ✅ |

## 实验二前置：构建混合比例 PCAP

```bash
python3 scripts/prep_exp2_pcaps.py
```

## 实验 0：离线/在线一致性

验证离线（rdpcap）与在线（tcpreplay → sniff）两种包输入路径的模型预测一致性。

```
测试材料: miner_submit.pcap (10000 包, BTC Stratum)
离线:     docker compose exec detector python3 /app/main.py --mode offline --pcap ...
在线:     detector live + tcpreplay --intf1=eth0 --pps=200 (replay 容器 → bridge → detector)

结果:
  offline=10000 packets  live=9966 packets (0.34% 边界损失)
  same=9966  diff=0
  一致性: 100% (所有在线捕获包的预测与离线完全一致)
```

结论：截断与预处理对离线/在线两种模式完全等价，管线验证通过。

## 实验 1：前 N 包策略比较

19 个矿流 PCAP × 3 策略(A/B/C) × 5 N 值(1/3/5/10/20), θ=0.5。产出 T3/T4。

结论：策略和 N 值对结果无影响（模型输出近似 one-hot），BTC/ETC 100% 检出，XMR 部分漏检。

## 实验 2：混合比例

R10(10%) / R1(1%) / R0.1(0.1%) 三个场景离线检测。产出 T5。

| 场景 | 总流数 | 告警 | FP | FP/1k | P | R |
|------|--------|------|-----|-------|----|----|
| R10 | 979 | 220 | 120 | 136.5 | 0.455 | 1.0 |
| R1 | 9,975 | 220 | 120 | 12.2 | 0.455 | 1.0 |
| R0.1 | 43,762 | 152 | 122 | 2.8 | 0.197 | 1.0 |

结论：模型 Recall 100%（矿流全检出），但良性 Facebook/TLS 流量被误判为挖矿（FP~120）。低比例下 FP/1k 显著下降。

## 实验 3：网络条件

N0(无)/N1(delay 50ms, loss 0.1%)/N2(delay 100ms, loss 1%)。产出 T6。

| 条件 | F1 | 流数 | 告警 |
|------|-----|------|------|
| N0 | 0.374 | 958 | 220 |
| N1 | 0.374 | 958 | 220 |
| N2 | 0.373 | 956 | 219 |

结论：网络延迟和丢包对检测无影响。replay 和 detector 各自独立 IP 接入 `expnet` bridge，通过禁用 MAC 学习确保双向流量可达。

## 实验 4：压力测试

在不同回放速率 (1k/5k/10k/20k pps) 下测量 detector 吞吐上限和端到端时延。产出 T7/T8。

### 网络配置

replay 和 detector 各自独立接入 `expnet` bridge (`internal: true`)。回放前禁用 veth 端口的 MAC 学习，确保 bridge 始终泛洪双向 PCAP 流量。

```bash
# 禁用 expnet 上所有 veth 的 MAC 学习（exp4 脚本自动执行）
sudo bridge link set dev vethXXXXXX learning off
```

### Detector 抓包模式

使用原生 `AF_PACKET` socket 直接从内核收 L2 帧，零外部依赖、零解析开销：

```python
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
sock.bind(("eth0", 0))
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024 * 1024)
raw = sock.recv(65535)  # 裸 bytes, 不经过任何解析
```

### 批量推理配置

`main.py` 顶部两个常量控制批量推理行为：

```python
BATCH_SIZE = 256      # 最大批大小, 攒满后一次 forward
BATCH_TIMEOUT = 0.1   # 超时秒数, 防止低流量时积压不 flush
```

调整方法：修改 `docker/detector/main.py` 后 `docker compose build detector && docker compose up -d detector`。

**批量大小对吞吐的影响**（S1 实例，20000 pps 档位）：

| BATCH_SIZE | proc_pps | e2e_p50 |
|:--:|:--:|:--:|
| 32 | 1581 | 0.33ms |
| 128 | 2531 | 0.22ms |
| 256 | **3599** | 0.36ms |
| 4096 | 3504 | 0.37ms |

最优 batch=256，超时 0.1s。吞吐峰值 4549 pps (10000 档位)。

### 运行

```bash
python3 scripts/exp4_stress.py --pps 1000,5000,10000,20000 --instance S1
```

### 结果 (T7)

| pps | actual | proc | drop | flows/s | p95 |
|:--:|:--:|:--:|:--:|:--:|:--:|
| 1000 | 885 | 900 | 0% | 340 | 0.30ms |
| 5000 | 695 | 3592 | 0% | 268 | 0.14ms |
| 10000 | 608 | **4549** | 0% | 201 | 0.13ms |
| 20000 | 291 | 2987 | 0% | 108 | 0.36ms |

> `actual_pps` 偏低是因为该值 = 总包数 / detector 完整运行时长（含 replay 后的 drain 等待时间），不是瞬发速率。真实抓包能力由 `drop_rate=0%` 验证。

### 时延分解 (T8, P50)

| pps | parse | preprocess | inference | aggregate | e2e |
|:--:|:--:|:--:|:--:|:--:|:--:|
| 1000 | 0 | 0.06ms | 0.27ms | 0.003ms | 0.33ms |
| 5000 | 0 | 0.02ms | 0.36ms | 0.004ms | 0.38ms |
| 10000 | 0 | 0.04ms | 0.23ms | 0 | 0.27ms |
| 20000 | 0 | 0.03ms | 0.67ms | 0 | 0.70ms |

结论：AF_PACKET 零解析开销 (parse_ms=0)，端到端时延 <1ms，模型吞吐上限 ~4500 pps。四档全 0 丢包。

## 实验 5：VPN 隧道伪装

### 原理

矿流原始 `raw[46:]` 为 Stratum 明文 → 经 OpenVPN 加密后变为随机字节流。tcpreplay + OpenVPN tunnel → 只捕获 UDP 1194 加密包 → LPD-Miner 包级检测。

**假设**: VPN 加密破坏了 Stratum 协议特征，模型无法从加密字节流中识别挖矿行为。

### 运行

```bash
python3 scripts/run_experiment.py exp5
# 或直接: python3 scripts/exp5_vpn.py
```

### 流程

1. **VPN 配置**: 生成静态密钥 OpenVPN (server + client 在同一主机，lo 接口)
2. **VPN 重放**: 19 个 mining PCAP → tcpreplay → tun0 → OpenVPN 加密 → tcpdump UDP 1194 → `pcaps/exp5/vpn_*.pcap`
3. **合并**: mergecap 合并为 `vpn_mining_merged.pcap`
4. **包级检测**: LPD-Miner 离线推理 → 读取 `packet_log.jsonl` → 统计 `predicted_class ∈ {1,2,3}` 的告警包数

### 结果 (T10)

| 指标 | 数值 |
|------|------|
| 原始矿流包总数 | 135,645 |
| VPN 加密后包总数 | 135,703 |
| 包长膨胀 | ~100 bytes/pkt (OpenVPN UDP+HMAC+IV 开销) |
| 模型告警包数 | **12** |
| **总体伪装成功率** | **99.99%** |

19 个 PCAP 中：
- **11 个 0 告警** (100% 伪装)：大部分 BTC/ETC/XMR PCAP
- **8 个 1-3 告警** (≥99.97% 伪装)：部分 ETC/XMR 大包偶然匹配
- 最差 `server_subscribe.pcap`：3/13,382 包告警 (99.98%)

### 结论

OpenVPN 加密使 LPD-Miner 包级模型**几乎完全失效**。加密后的随机字节与 Stratum 协议特征无相关性，模型无法区分加密矿流和普通加密流量（HTTPS/VPN）。

### 关键修复

| 修复 | 说明 |
|------|------|
| 绝对路径 `secret /path/to/static.key` | OpenVPN 以 root 运行，CWD 不是 `/tmp/ovpn/` |
| `proto udp` | server.conf 缺少时 OpenVPN 无法确定协议 |
| `lport 0` | client 动态端口，避免与 server 抢占 UDP 1194 |
| `modprobe tun` | TUN 内核模块开机未加载 |
| tcpdump SIGINT | `terminate()` (SIGTERM) 杀不死 tcpdump，必须 SIGINT |

## 交付表格

| 编号 | 文件 | 内容 | 状态 |
|:---:|------|------|:--:|
| **T1** | **T1_environment.csv** | **云实例环境参数** | ✅ |
| T2 | T2_traffic_scenarios.csv | 场景流数/包数/比例 | ✅ |
| T3 | T3_prefix_strategy.csv | 策略×N值的 P/R/F1 | ✅ |
| T4 | T4_detection_delay.csv | TTD/BTD 延迟 | ✅ |
| T5 | T5_prevalence.csv | 混合比例检测结果 | ✅ |
| T6 | T6_network_conditions.csv | 网络条件影响 | ✅ |
| **T9** | **T9_flow_alarm_log.csv** | **逐流告警日志 (R10/R1/R0.1, 54,716 行)** | ✅ |
| **T10** | **T10_exp5_vpn_packet.csv** | **VPN 包级伪装检测 (135K 包, 99.99% 伪装)** | ✅ |
| **T7** | **T7_instance_performance.csv** | **压力测试 (1k-20k pps, 吞吐/CPU/丢包)** | ✅ |
| **T8** | **T8_latency_breakdown.csv** | **时延分解 (parse/preprocess/inference/aggregate/e2e)** | ✅ |

## 已知限制

1. **良性误报**: 模型将部分 Facebook TLS/HTTPS 判为 XMR 挖矿（FP ~120）
2. **VPN 性能**: 当前 per-pcap VPN 启停，重放 19 个 PCAP 约 6 分钟
3. **merged PCAP 超时**: 40 MB 合并文件离线检测超过 5 分钟限制，仅测单文件

## Git 约定

- **提交**: 代码、模型、结果表、OpenVPN 静态密钥
- **不提交**: PCAP、数据集、日志、venv（`.gitignore` 已配置）
