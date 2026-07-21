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

# 3. LIVE 模式验证 (一个 PCAP)
docker compose exec -T detector python3 /app/main.py --mode live --interface eth0 &
sleep 10  # 等待模型加载
docker compose exec -T replay tcpreplay --intf1=eth0 --multiplier=1.0 /pcaps/mining/miner_submit.pcap
docker compose exec -T detector pkill -INT -f main.py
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
│   ├── mining/               # 挖矿流量 (CJ-Sniffer + 自定义 XMR)
│   └── benign/               # 良性流量 (ISCX + VNAT)
├── configs/
│   ├── detector_config.yaml  # 检测器配置 (strategy A/N=1/θ=0.5)
│   └── topology.md           # 网络拓扑
├── scripts/
│   ├── install.sh                # 环境安装 (docker, tcpreplay, tshark)
│   ├── prep_pcaps.py             # PCAP 五元组分流 + 截断 + manifest
│   ├── prep_exp2_pcaps.py        # 实验二前置: 混合比例 PCAP 构建 (tcprewrite + mergecap)
│   ├── run_experiment.py         # 统一实验入口 (exp0 ~ exp4)
│   ├── run_grid_live.py          # LIVE 网格实验 (多策略多 PCAP)
│   ├── run_grid_v2.py            # LIVE 网格 V2 (增量写入, 断点续跑)
│   ├── replay_mixed_200pps.py    # 混合回放脚本 (200pps)
│   ├── docker_offline_experiment.sh  # Docker 离线实验
│   ├── run_docker_experiment.sh  # Docker 实验启动
│   ├── run_full_experiment.sh    # 全量实验启动
│   └── compute_sha256.sh         # PCAP SHA-256 校验
├── logs/                     # 运行时日志
├── results_tables/           # 结果 CSV (git 不托管)
└── reference/                # 学长原始代码参考
```

## 实验二前置：构建混合比例 PCAP

实验二/三/四共用同一套混合比例回放 PCAP。运行一次即可：

```bash
python3 scripts/prep_exp2_pcaps.py
```

### 做什么

1. 读取 `pcaps/truncated/manifest.csv`，统计可用挖矿/良性流数
2. 对 R10 (10%) / R1 (1%) / R0.1 (0.1%) 三个场景，各选目标挖矿流（默认 100 条）和对应数量的良性流
3. **良性流不足时**，用 `tcprewrite` 循环改写现有良性 PCAP（IP 重映射），生成新流
4. 用 `mergecap` 将每个场景合并为单一 PCAP → `pcaps/exp2/R10.pcap` 等

### 种子与可复现性

| 项目 | 值 | 说明 |
|------|-----|------|
| **种子** | `20260720` | 实验日期，写死在脚本中，不随环境变化 |
| **改写规则** | `--srcipmap=0.0.0.0/0:10.{N}.0.0/16` | 第 N 轮改写时源 IP 映射到 `10.N.0.0/16` |
| | `--dstipmap=0.0.0.0/0:10.{100+N}.0.0/16` | 目的 IP 映射到 `10.{100+N}.0.0/16` |
| **文件选择** | manifest.csv 良性文件按文件名字母序 | 不随机，任何人拿同一份 manifest 结果一致 |

**种子存在的意义**：项目不托管 PCAP 数据，不同机器上放置的良性 PCAP 数量和类型不同。脚本自动判断是否需要改写、改写几轮、改写哪些文件，全部规则记录在 `pcaps/exp2/manifest_exp2.csv`。任何人按 README 放置 PCAP 后运行此脚本即可复现。

### 产出

```
pcaps/exp2/
├── R10.pcap              # ~10% 挖矿混合 PCAP
├── R1.pcap               # ~1% 挖矿混合 PCAP
├── R0.1.pcap             # ~0.1% 挖矿混合 PCAP
├── manifest_exp2.csv     # 各场景的流数、改写轮次、种子
└── _rewritten/           # tcprewrite 生成的改写文件（中间产物）
```

## 实验进度

| 日 | 内容 | 状态 |
|----|------|:---:|
| D1-D3 | 环境搭建 (S1 实例, Docker, compose, 网络) | ✅ |
| D4-D6 | 流表 + 模型接入 + 实验0 管线一致性 | ✅ |
| D7-D10 | **LIVE 实时重放验证** (strategy A/N=1/θ=0.5, `--multiplier=1.0`) | ✅ |
| D11-D13 | 混合比例 (R10/R1/R0.1) | ⬜ |
| D14-D15 | 网络条件 (N1/N2, tc netem) | ⬜ |
| D16-D17 | 压力测试 (S1/S2, 1k-20k pps) | ⬜ |
| D18-D20 | 稳定性 + 报告 | ⬜ |
| 老师要求 | VPN 隧道鲁棒性 (tcpreplay + OpenVPN/WireGuard) | ⬜ |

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

## D7-D10 验证结论

```
实时重放管道: tcpreplay → bridge → detector sniff → 模型推理 → 告警 ✅

miner_submit (BTC):  100% 检出, 0 误报
benign (ISCX):       0 误报
ETC/XMR:             模型在这些协议变体上覆盖率不足 (训练数据未覆盖)

策略选择: A/N=1/θ=0.5 (模型输出 one-hot, 策略无差异)
```

## 已知问题

1. **ETC2 TCP options**: 32 字节 TCP 头，`raw[46:]` 读入 TCP 选项作为 payload → 模型误判
2. **丢包**: miner_submit 天然 ~1400pps, Python scapy sniff ~250pps 极限, 大量丢包
3. **detector 启动慢**: 模型加载 ~6s, 需 `.detector_ready` 文件同步
4. **Docker bridge 3x 捕获**: 同包被 bridge 复制 3 次, 已用 `flow_id:ms` 去重

## Git 约定

- **只提交代码**, 不提交 PCAP/数据集/模型/结果 CSV/venv
- `.gitignore` 已配置排除上述目录
