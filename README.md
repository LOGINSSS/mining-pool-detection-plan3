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
# 1. 构建镜像
docker compose build

# 2. 启动环境
docker compose up -d

# 3. 运行实验
python3 scripts/run_experiment.py exp0 --pcap pcaps/mining/miner_submit.pcap
python3 scripts/run_experiment.py exp5       # VPN 伪装实验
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
│   │   ├── alarm.py          # 告警策略 A(单包)/B(多数)/C(平均), effective_N 退化
│   │   ├── logger.py         # JSONL 日志
│   │   └── stats.py          # 系统指标
│   ├── replay/               # PCAP 回放镜像 (tcpreplay)
│   └── logger/               # 日志收集
├── models/                   # 模型文件 (~9MB, git 不托管见 .gitignore)
├── pcaps/                    # 实验 PCAP (git 不托管)
│   ├── mining/               # 挖矿流量 (CJ-Sniffer + 自定义 XMR, 19 文件)
│   ├── benign/               # 良性流量 (ISCX + VNAT)
│   └── exp5/                 # 实验五产出: VPN 加密矿流 PCAP
├── ovpn/                     # OpenVPN 静态密钥配置 (static.key 不提交)
├── configs/
│   ├── detector_config.yaml  # 检测器配置 (strategy A/N=1/θ=0.5)
│   └── manifest.csv          # PCAP 清单
├── scripts/
│   ├── _common.py                # 公共模块: 路径/Docker/流日志/指标
│   ├── run_experiment.py         # 统一实验入口 (exp0 ~ exp5)
│   ├── exp0_consistency.py       # 离线 vs 在线一致性
│   ├── exp1_prefix.py            # 前 N 包策略比较
│   ├── exp2_mixing.py            # 混合比例实验
│   ├── exp3_network.py           # 网络条件实验
│   ├── exp4_stress.py            # 压力测试
│   ├── exp5_vpn.py               # VPN 隧道伪装 (重放 + T10)
│   ├── prep_pcaps.py             # PCAP 五元组分流 + 截断 + manifest
│   ├── prep_exp2_pcaps.py        # 实验二前置: 混合比例 PCAP 构建
│   └── install.sh                # 环境安装 (docker, tcpreplay, tshark, openvpn)
├── test/                     # 一次性工具
│   └── compute_sha256.sh
├── logs/                     # 运行时日志
├── results_tables/           # 结果 CSV
│   ├── T10_exp5_vpn_packet.csv   # VPN 包级伪装检测结果
│   ├── T3_prefix_strategy.csv    # 策略×N 值 P/R/F1
│   ├── T4_detection_delay.csv    # TTD/BTD
│   ├── T5_prevalence.csv         # 混合比例
│   └── T6_network_conditions.csv # 网络条件
└── reference/                # 学长原始代码参考
```

## 实验总览

| 实验 | 脚本 | 内容 | 状态 |
|------|------|------|:--:|
| exp0 | `exp0_consistency.py` | 离线 vs 在线一致性验证 | ✅ |
| exp1 | `exp1_prefix.py` | 前 N 包策略比较 | ✅ |
| exp2 | `exp2_mixing.py` | 混合比例 (10%/1%/0.1%) | ✅ |
| exp3 | `exp3_network.py` | 网络条件 (延迟/丢包) | ✅ |
| exp4 | `exp4_stress.py` | 压力测试 (1k-20k pps) | ⬜ |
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

结论：网络延迟和丢包对检测无影响。replay 容器使用 `network_mode: service:detector` 共享 detector 网络栈。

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
| T0 | T0_consistency.csv | 离线/在线一致性 | ✅ |
| T2 | traffic_scenarios.csv | 场景流数/包数/比例 | ✅ |
| T3 | T3_prefix_strategy.csv | 策略×N值的 P/R/F1 | ✅ |
| T4 | T4_detection_delay.csv | TTD/BTD 延迟 | ✅ |
| T5 | T5_prevalence.csv | 混合比例检测结果 | ✅ |
| T6 | T6_network_conditions.csv | 网络条件影响 | ✅ |
| T7/T8 | — | 压力测试(未完成) | ⬜ |
| **T10** | **T10_exp5_vpn_packet.csv** | **VPN 包级伪装检测 (135K 包, 0.01% 检出)** | ✅ |

## 已知限制

1. **良性误报**: 模型将部分 Facebook TLS/HTTPS 判为 XMR 挖矿（FP ~120）
2. **VPN 性能**: 当前 per-pcap VPN 启停，重放 19 个 PCAP 约 6 分钟
3. **merged PCAP 超时**: 40 MB 合并文件离线检测超过 5 分钟限制，仅测单文件

## Git 约定

- **只提交代码**, 不提交 PCAP/数据集/模型/结果 CSV/venv
- `.gitignore` 已配置排除上述目录
- `ovpn/static.key` 不提交（OpenVPN 密钥）
