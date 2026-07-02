# 研究计划三 可行性调研报告

## 云端仿真的早期检测与流级告警 — 代码映射与实现方案

**日期**: 2026-07-02  
**调研人**: longjinhua  
**版本**: v1.0

---

## 一、现有代码全景分析

### 1.1 项目文件结构速览

```
ET-BERT/
├── pre-training/          ← BERT 预训练（BURST 级别语料）
├── fine_tuning/           ← 微调分类器（含 XGBoost/LightGBM/量化变体）
├── distillation/          ← 知识蒸馏：Teacher BERT → Student BiLSTM
├── inference/             ← 离线批量推理（唯一推理入口）
├── data_process/          ← PCAP → TSV 数据管道
├── uer/                   ← 修改版 UER 框架（transformer/rnn/cnn encoder）
├── valid/                 ← 训练/验证/测试 TSV + 外部 PCAP
├── vocab_process/         ← 词表构建
├── *.sh                   ← 训练/测试启动脚本（autodl GPU 容器环境）
├── custom_word2vec_*.model ← 预训练 Word2Vec 词向量（16/32/64/128 维）
├── xgboost_*.json         ← XGBoost 模型文件
└── SplitCap.exe           ← Windows 会话切片工具
```

### 1.2 核心数据流

```
PCAP 文件
  │
  ├─ SplitCap.exe (wine) → 按 TCP 会话切分为单流 PCAP
  │
  ├─ Scapy 逐包读取 → hexlify(payload) → bigram 编码
  │    例: "\x50\x18" → "5018" → "50 01 18" (bigram sliding window)
  │
  ├─ 取每流第一个包的前 N bytes payload → "text_a" 字段
  │
  └─ 输出 TSV:  label\ttext_a
      例:  0\t5018 1800 007e 7e43 43ad ad00 ...
```

**关键发现**: 现有模型以**单个包**的 payload（bigram 编码）为输入，非整条流。这意味着可以直接逐包推理，天然适合研究计划三的"前 N 包"检测场景。

### 1.3 模型家族

| 模型 | 文件 | Encoder | 参数量 | 推理方式 |
|------|------|---------|--------|---------|
| **Teacher (ET-BERT)** | `fine_tuning/run_classifier.py` → `Classifier` | Transformer (12层) | ~110M | GPU |
| **Student (BiLSTM + BERT Emb)** | `distillation/bert_embedding_bilstm.py` → `RNN` | BiLSTM | ~3-10M | CPU/GPU |
| **Student (BiLSTM + Word2Vec)** | `distillation/bash_bilstm_两层分类器_无dropout.py` → `RNN` | BiLSTM | ~1-3M | CPU |
| **XGBoost** | `fine_tuning/myxgboost.py` | GBDT | ~100KB | CPU |

**研究计划适配结论**: 对于 S1 (2vCPU/4GB) 低配实例，**Student (Word2Vec-BiLSTM)** 是唯一可行的选择。Teacher BERT 需要 GPU，不在计划范围。建议默认使用 `custom_word2vec_16.model` + `magic_x=16` 的最轻量配置。

### 1.4 现有推理入口详解

`inference/run_classifier_infer.py` 的流程:

```python
# 1. 读取整个 TSV 文件
dataset = read_dataset(args, args.test_path)
# → [(src_token_ids, seg_ids), ...]

# 2. Batch 推理
for src_batch, seg_batch in batch_loader(batch_size, src, seg):
    _, logits = model(src_batch, None, seg_batch)
    pred = torch.argmax(logits, dim=1)
    prob = nn.Softmax(dim=1)(logits)

# 3. 写入预测文件
f.write(f"{pred[j]}\t{logits}\t{prob}\n")
```

**局限性**:
- 无实时捕获能力（只读 TSV 文件）
- 无流表/flow_id 概念
- 无时序记录（timestamp、preprocessing_ms、inference_ms）
- 无告警策略
- 无网络 I/O（不接收实时流量）

---

## 二、研究计划需求 → 代码能力映射

### 2.1 总体评估

| 研究计划模块 | 现有代码覆盖度 | 需新建工作量 | 风险 |
|-------------|:---:|:---:|------|
| 实验0：离线一致性 | 🟢 90% | 低 | 低 |
| 实验1：前 N 包与策略 | 🔴 5% | **高** | 中 |
| 实验2：混合比例 | 🟡 30% | 中 | 低 |
| 实验3：网络条件 | 🔴 0% | 中 | 低 |
| 实验4：回放速率与实例 | 🔴 0% | **高** | 中 |
| 实验5：背景生成器 | 🔴 0% | 低 | 低 |
| Docker/Compose 拓扑 | 🔴 0% | **高** | 中 |

### 2.2 逐项详细映射

#### 实验0：离线一致性 ✅ 已有基础

**可复用**：`run_classifier_infer.py`、`test_ETBERT.py`、`evaluate()` 函数  
**需新增**：
- `detector/infer.py`：独立推理程序，封装模型加载+单条数据推理
- 一致性对比脚本：比较新 detector 输出与原离线脚本输出
- 输出格式对齐：确保 sample_id 可对应

**工作量**：~1 天

#### 实验1：前 N 包与策略比较 🔴 需大量新建

**现有代码完全没有**：
- 无流跟踪（5-tuple flow_id）
- 无逐包预测累积
- 无告警策略 A/B/C

**需新建核心模块**：

```
detector/
├── infer.py          ← 模型推理（改造自 run_classifier_infer.py）
├── flow_tracker.py   ← 五元组流表（全新）
├── preprocess.py     ← 实时包 → bigram → token_ids（复用 data_process 逻辑）
├── alarm.py          ← 策略 A/B/C 实现（全新）
└── logger.py         ← 逐包/逐流日志记录（全新）
```

**关键设计**：

`flow_tracker.py` 数据结构：
```python
@dataclass
class FlowState:
    flow_id: str          # "srcIP:dstIP:srcPort:dstPort:proto"
    first_seen: float     # 首包时间戳
    last_seen: float      # 末包时间戳
    packets: List[PacketPred]  # 该流所有包的预测结果
    total_bytes: int
    alarmed: bool
    alarm_packet: int     # 第几个包触发告警
    alarm_time: float     # 告警时间

@dataclass  
class PacketPred:
    timestamp: float
    flow_id: str
    packet_index: int     # 流内序号
    packet_len: int
    probs: List[float]    # 各类别概率
    predicted_class: int
    preprocess_ms: float
    inference_ms: float
```

告警策略伪代码：
```python
# 策略 A: 单包
def strategy_A(flow: FlowState, theta: float) -> bool:
    return any(p.probs[mining_class] >= theta for p in flow.packets[-N:])

# 策略 B: 多数投票
def strategy_B(flow: FlowState, N: int) -> bool:
    recent = flow.packets[-N:]
    return sum(1 for p in recent if p.predicted_class == mining_class) > N // 2

# 策略 C: 平均置信度
def strategy_C(flow: FlowState, N: int, theta: float) -> bool:
    recent = flow.packets[-N:]
    avg_conf = sum(p.probs[mining_class] for p in recent) / len(recent)
    return avg_conf >= theta
```

**工作量**：~4 天（D4-D9 的核心工作）

#### 实验2：混合比例 🟡 部分可复用

**可复用**：
- `data_process/main.py` 中的 PCAP 处理流程
- `dataset_generation.py` 中的 `split_cap()`、bigram 编码
- `tcprewrite` 命令（计划已提供参数）
- 现有的 `valid/external_valid/*.pcap` 挖矿流量样本

**需新增**：
- PCAP 混合脚本：按比例混合挖矿/良性 PCAP 文件列表
- `tcpreplay` 回放清单生成（`.pcap` 列表或合并文件）
- 地址改写脚本（用于良性流量不足时的扩增）
- 流级统计验证脚本

**注意**：
- 当前 `valid/external_valid/` 下有 BEAM/CFX/RVN/ae/conflux/ergo 共 6 个挖矿 PCAP
- 需要从 CJ-Sniffer-Dataset 和 ISCX VPN-nonVPN 获取更多 PCAP
- 数据集中的 TSV 已经是采样后的单包数据，不能直接用于流级实验

**工作量**：~2 天

#### 实验3：网络条件 🔴 全新

**需新增**：
- `tc netem` 注入脚本（在 detector 或 replay 容器网卡上）
- 网络条件验证脚本（ping RTT 测量、丢包计数）
- 与实验1/2 相同的实验流程 + netem 配置开关

**注意**：`tc netem` 影响的是容器网卡，对 detector 程序的包接收和处理逻辑无影响，但对丢包后的流表维护有影响（乱序包、丢包导致流不完整）。

**工作量**：~1.5 天

#### 实验4：回放速率与云实例 🔴 需大量新建

**需新增**：
- `tcpreplay` 速率控制脚本（`--pps` 参数阶梯测试）
- 性能监控（CPU/RSS/处理时延 P50/P95/P99）
- detector 内部队列监控（接收包数 vs 处理包数 vs 丢弃包数）
- 自动化阶梯测试脚本

**性能测量点**：
```python
import time, psutil

# 预处理计时
t0 = time.perf_counter()
tokens = tokenizer.tokenize(bigram_encode(payload))
t1 = time.perf_counter()
preprocess_ms = (t1 - t0) * 1000

# 推理计时
t2 = time.perf_counter()
with torch.no_grad():
    logits = model(src_tensor, None, seg_tensor)
t3 = time.perf_counter()
inference_ms = (t3 - t2) * 1000
```

**关键性能预估**（基于 BiLSTM-16 在 2vCPU 上）：
- 单包预处理：~0.5-2ms
- 单包推理：~1-5ms
- 端到端：~2-8ms/packet
- 理论吞吐：~125-500 pps（单核）
- 实验需要 1k-20k pps → **可能需要批处理或降低到 ~500 pps 上限**

这个性能瓶颈需要在 D16 验证，如果单核吞吐不够，需要：
- 使用多 worker 并行处理
- 或明确记录上限并在论文中讨论

**工作量**：~3 天

#### 实验5：背景生成器 🔴 全新但简单

**需新增**：
- Docker Compose 中添加背景流量服务（iperf3、mosquitto、curl 循环）
- 这些是标准容器的配置，非代码开发

**工作量**：~0.5 天

---

## 三、detector 程序架构设计

### 3.1 整体架构

```
                    ┌──────────────────────────────────┐
                    │         Docker: expnet            │
                    │                                   │
┌──────────┐       ┌▼──────────┐    ┌────────────────┐  │
│ replay   │──Pcap─▶│ detector  │───▶│ logger volume  │  │
│ container│  Replay│ container │    │ (logs/ dir)    │  │
└──────────┘       └▲──────────┘    └────────────────┘  │
                    │                                   │
┌──────────┐       ┌│────────────────────────────────┐  │
│background│──HTTP─▶│                                  │  │
│generators│  etc  │                                  │  │
└──────────┘       └──────────────────────────────────┘  │
```

### 3.2 detector 内部流水线

```
eth0 (raw socket/tshark pipe)
  │
  ▼
┌─────────────┐
│ Packet Capture │  ← scapy.sniff() 或 tshark -T fields 管道
│ (scapy/tshark)│
└──────┬──────┘
       │ (raw packet bytes + timestamp)
       ▼
┌─────────────┐
│ Flow Tracker  │  ← 五元组 hash → flow_id
│ 5-tuple hash  │    维护 FlowState 字典
└──────┬──────┘
       │ (packet_bytes, flow_id, packet_index)
       ▼
┌─────────────┐
│ Preprocessor  │  ← hexlify + bigram + tokenize
│ (bigram+tok)  │    复用 data_process 逻辑
└──────┬──────┘
       │ (token_ids tensor)
       ▼
┌─────────────┐
│  Inference    │  ← 冻结模型前向传播
│  (BiLSTM)     │    输出 logits/probabilities
└──────┬──────┘
       │ (probs, predicted_class)
       ▼
┌─────────────┐
│Alarm Engine   │  ← 策略 A/B/C 检查
│               │    更新 FlowState.alarmed
└──────┬──────┘
       │
       ▼
┌─────────────┐
│   Logger     │  ← 逐包 JSON + 逐流 JSON + 系统指标
└──────────────┘
```

### 3.3 detector 主循环伪代码

```python
class Detector:
    def __init__(self, model_path, vocab_path, strategy, N, theta):
        self.model = load_student_model(model_path)
        self.tokenizer = BertTokenizer(vocab_path)
        self.flow_table: Dict[str, FlowState] = {}
        self.strategy = strategy  # 'A', 'B', or 'C'
        self.N = N
        self.theta = theta
        self.stats = SystemStats()

    def process_packet(self, raw_packet, timestamp):
        t0 = time.perf_counter()

        # 1. 提取五元组
        flow_id, payload, packet_len = extract_5tuple_and_payload(raw_packet)

        # 2. 预处理
        bigram_text = bigram_encode(payload)
        tokens = [CLS_ID] + self.tokenizer.convert_tokens_to_ids(
            self.tokenizer.tokenize(bigram_text))
        src = pad_or_truncate(tokens, seq_length=128)
        t1 = time.perf_counter()

        # 3. 推理
        with torch.no_grad():
            logits = self.model(
                torch.LongTensor([src]).to(device),
                None,
                torch.LongTensor([[1]*len(src)]).to(device)
            )
        probs = F.softmax(logits, dim=1).cpu().numpy()[0]
        pred_class = int(np.argmax(probs))
        t2 = time.perf_counter()

        # 4. 流表更新
        if flow_id not in self.flow_table:
            self.flow_table[flow_id] = FlowState(
                flow_id=flow_id,
                first_seen=timestamp,
            )

        flow = self.flow_table[flow_id]
        packet_index = len(flow.packets)
        flow.packets.append(PacketPred(
            timestamp=timestamp,
            flow_id=flow_id,
            packet_index=packet_index,
            packet_len=packet_len,
            probs=probs.tolist(),
            predicted_class=pred_class,
            preprocess_ms=(t1-t0)*1000,
            inference_ms=(t2-t1)*1000,
        ))
        flow.last_seen = timestamp
        flow.total_bytes += packet_len

        # 5. 告警检查
        if not flow.alarmed:
            if self.strategy == 'A':
                flow.alarmed = strategy_A(flow, self.theta, self.N)
            elif self.strategy == 'B':
                flow.alarmed = strategy_B(flow, self.N)
            elif self.strategy == 'C':
                flow.alarmed = strategy_C(flow, self.N, self.theta)

            if flow.alarmed:
                flow.alarm_packet = packet_index
                flow.alarm_time = timestamp

        return flow_id, pred_class, probs

    def cleanup_stale_flows(self, timeout=300):
        """清理超时未活跃的流"""
        now = time.time()
        stale = [fid for fid, f in self.flow_table.items()
                 if now - f.last_seen > timeout]
        for fid in stale:
            self._write_flow_log(self.flow_table[fid])
            del self.flow_table[fid]
```

### 3.4 关键技术决策点

| 决策 | 推荐方案 | 理由 |
|------|---------|------|
| **包捕获方式** | tshark 管道 (`tshark -i eth0 -T fields -e ...`) | 性能优于 scapy.sniff()；无需 root（cap_add: NET_RAW） |
| **模型选择** | Word2Vec-BiLSTM (magic_x=16, word2vec_dim=16) | 可在 2vCPU 上运行；pth 文件 ~2MB |
| **推理后端** | PyTorch CPU-only | 统一框架，无需 ONNX 转换（计划期内优先功能完整） |
| **流表存储** | 内存 dict + 定期刷盘 | 4GB RAM 足够；避免 I/O 瓶颈 |
| **日志格式** | JSON Lines（每行一个 JSON） | 易于解析、追加、与 Python pandas 兼容 |
| **五元组提取** | `scapy.IP` / `scapy.TCP` / `scapy.UDP` 解析 | 已依赖 scapy，无需新增 |
| **序列长度** | 128（与训练时一致） | 不可改变，否则模型不兼容 |

---

## 四、Docker Compose 拓扑设计

```yaml
# compose.yaml
version: "3.8"
services:
  detector:
    build: ./docker/detector
    image: lpd-detector:latest
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - SYS_NICE        # 用于 nice/renice
    volumes:
      - ./logs:/app/logs
      - ./configs:/app/configs:ro
      - ./models:/app/models:ro
      - ./results_tables:/app/results_tables
    networks:
      expnet:
        ipv4_address: 192.168.100.10
    environment:
      - MODEL_PATH=/app/models/student_dim_16_word2vec_16_epoch_100.bin
      - VOCAB_PATH=/app/models/encryptd_vocab.txt
      - STRATEGY=B
      - N=10
      - THETA=0.7
      - SEQ_LENGTH=128
      - LABELS_NUM=4
      - MINING_CLASS=1
    command: ["python", "-u", "main.py"]

  replay:
    image: ubuntu:24.04
    cap_add:
      - NET_ADMIN
      - NET_RAW
    volumes:
      - ./pcaps:/pcaps:ro
    networks:
      - expnet
    command: ["sleep", "infinity"]
    # 手动执行: docker compose exec replay tcpreplay --intf=eth0 ...

  iperf3-server:
    image: networkstatic/iperf3:latest
    networks:
      - expnet
    command: ["-s"]

  mosquitto:
    image: eclipse-mosquitto:2
    networks:
      - expnet
    ports:
      - "1883:1883"

networks:
  expnet:
    driver: bridge
    ipam:
      config:
        - subnet: 192.168.100.0/24
```

---

## 五、与现有代码的接口定义

### 5.1 复用清单

| 源文件 | 复用内容 | 复用方式 |
|--------|---------|---------|
| `fine_tuning/run_classifier.py:26-70` | `Classifier` 类定义 | 复制到 `detector/model.py` |
| `distillation/bash_bilstm_两层分类器_无dropout.py:29-48` | `RNN` (Word2Vec-BiLSTM) | 复制到 `detector/model.py` |
| `data_process/dataset_generation.py:89-136` | `get_burst_feature()` 中的 bigram 编码逻辑 | 提取为 `detector/preprocess.py` |
| `uer/utils/tokenizers.py` | `BertTokenizer` | import 使用 |
| `uer/utils/vocab.py` | `Vocab` | import 使用 |
| `uer/utils/constants.py` | `CLS_TOKEN` 等常量 | import 使用 |
| `custom_word2vec_16.model` | 预训练 Word2Vec | 直接加载 |
| `valid/external_valid/*.pcap` | 挖矿 PCAP 回放源 | 直接使用 |
| `models/encryptd_vocab.txt` | 词表文件 | 直接使用 |

### 5.2 需要从现有代码提取的独立函数

从 `dataset_generation.py` 提取 bigram 编码：
```python
# detector/preprocess.py (从 dataset_generation.py:71-87 提取)
def bigram_encode(hex_string: str) -> str:
    """将 hex 字符串编码为 bigram tokens"""
    result = ''
    for i in range(0, len(hex_string) - 1, 2):
        merge = hex_string[i:i+1] + hex_string[i+1:i+2]
        result += merge + ' '
    return result.strip()

def packet_to_bigram(payload: bytes, max_len: int = 64) -> str:
    """原始 payload bytes → bigram token 字符串"""
    hex_str = binascii.hexlify(payload).decode()[:2*max_len]
    return bigram_encode(hex_str)
```

---

## 六、20 天实现计划与风险分析

### 6.1 日程再评估

| 日 | 计划任务 | 可行性 | 风险/备注 |
|----|---------|:---:|------|
| D1 | 创建云实例、安全组 | ✅ | 纯运维 |
| D2 | 安装工具、下载 PCAP | ✅ | CJ-Sniffer 和 ISCX 数据集可能较大 |
| **D3** | Compose 骨架、回放验证 | ✅ | **关键里程碑**：tshark 确认包可达 detector |
| **D4** | flow_tracker + 五元组 | ⚠️ | 乱序包处理是难点，需双向流合并 |
| **D5** | 接入模型、逐包概率+耗时 | ⚠️ | **关键集成点**：需验证预处理管线与训练时一致 |
| D6 | 实验0 一致性 | ✅ | D5 通过后自然完成 |
| D7-D9 | 策略 A/B/C | ✅ | 纯业务逻辑 |
| D10 | 汇总选择主策略 | ✅ | 数据分析 |
| D11-D13 | 混合比例实验 | ⚠️ | PCAP 数量可能不足，需提前从公开源收集 |
| D14-D15 | 网络条件实验 | ✅ | netem 是成熟工具 |
| D16-D17 | 压力测试 | 🔴 | **高风险**：S1 的 2vCPU 可能无法处理 1k+ pps |
| D18 | 稳定性补跑 | ✅ | |
| D19 | 时延分解、绘图 | ✅ | |
| D20 | README 复现 | ✅ | |

### 6.2 关键风险与缓解

| 风险 | 概率 | 影响 | 缓解措施 |
|------|:---:|------|------|
| **CPU 吞吐不足** (S1 < 1k pps) | 中 | 高 | 提前准备：批处理推理（攒够 N 个包一次 forward）、多 worker、或降低目标 pps |
| **预处理与训练不一致** | 中 | 高 | D5 必须逐位对比离线脚本输出 |
| **公开 PCAP 数量不足** | 低-中 | 中 | 提前下载 CJ-Sniffer + ISCX + 其他公开源；准备 tcprewrite 扩增脚本 |
| **流表内存溢出** (4GB) | 低 | 中 | 设置流超时清理（300s）+ 最大流数上限（10k） |
| **双向流五元组不对称** | 中 | 中 | 实现双向流合并：`(ip1,ip2,port1,port2,proto)` 归一化 key |
| **torch 在 Docker 中 CPU 推理慢** | 低 | 低 | 使用 `torch.set_num_threads(1)` 避免多核竞争；测试 `torch.compile()` |

### 6.3 双向流合并算法

```python
def normalize_flow_key(src_ip, dst_ip, src_port, dst_port, proto):
    """将双向流归一到同一 key"""
    # 按 IP 排序 + port 排序，确保 c→s 和 s→c 落入同一桶
    if src_ip < dst_ip or (src_ip == dst_ip and src_port < dst_port):
        return f"{src_ip}:{dst_ip}:{src_port}:{dst_port}:{proto}"
    else:
        return f"{dst_ip}:{src_ip}:{dst_port}:{src_port}:{proto}"
```

---

## 七、数据表字段映射验证

### 7.1 研究计划要求的 9 张表 vs 代码可产出字段

| 表 | 要求字段 | 代码是否可产出 | 备注 |
|----|---------|:---:|------|
| T1 environment.csv | instance,cloud,region,vcpus,ram,os,docker,model_hash,pcap_hash | ✅ | 手动填写 + model/pcap 的 SHA-256 |
| T2 traffic_scenarios.csv | scenario,mining_flows,benign_flows,packets,bytes,mining_ratio,replay_pps,duration | ✅ | 从回放日志和 detector 统计产出 |
| T3 prefix_strategy.csv | N,strategy,theta,tp,fp,tn,fn,precision,recall,f1 | ✅ | 从逐流告警日志 + ground truth 计算 |
| T4 detection_delay.csv | N,strategy,mean_ttd,p50_ttd,p95_ttd,mean_btd,p50_btd,p95_btd | ✅ | 从 FlowState 的 alarm_packet/alarm_time 计算 |
| T5 prevalence.csv | ratio,strategy,N,theta,false_alarm_flows,false_per_1000_benign,precision,recall | ✅ | 从 T3 派生 |
| T6 network_conditions.csv | condition,actual_delay,actual_loss,f1,ttd_p95,received,processed,dropped | ✅ | 从 ping 验证 + detector 统计产出 |
| T7 instance_performance.csv | instance,target_pps,actual_pps,processed_pps,flows_s,cpu_mean,cpu_peak,rss_peak,p95_ms,drop_rate | ✅ | 从 tcpreplay 统计 + detector SystemStats 产出 |
| T8 latency_breakdown.csv | instance,pps,parse_ms,preprocess_ms,inference_ms,aggregate_ms,end_to_end_ms | ✅ | 从 PacketPred 的计时字段产出 |
| T9 flow_alarm_log.csv | scenario,flow_id,true_label,first_seen,packets,bytes,alarm,alarm_packet,alarm_time,confidence | ✅ | **核心产出**，从 detector logger 直接生成 |

**结论**：9 张表均可从 detector 程序产出，字段定义完整。

---

## 八、推荐的实现优先级

### Phase 1: 核心管线 (D1-D6)
```
1. detector/ 目录创建 + Docker 环境搭建
2. 模型加载 + 预处理管线（离线一致性验证）
3. 包捕获（tshark 管道）→ 预处理 → 推理
4. 流跟踪器 + 五元组哈希
5. 实验0 离线一致性达到 100%
```

### Phase 2: 流级告警 (D7-D10)
```
6. 策略 A/B/C 实现
7. N∈{1,3,5,10,20} 循环实验
8. stream-level 指标计算
```

### Phase 3: 实验矩阵 (D11-D18)
```
9. 混合比例 (R10/R1/R0.1)
10. 网络条件 (N0/N1/N2)
11. 压力测试 (S1/S2)
```

### Phase 4: 报告 (D19-D20)
```
12. 结果表生成 + 论文级图表
13. README + 一键复现
```

---

## 九、总结与建议

### 9.1 核心发现

1. **现有模型可直接用于逐包推理**：数据格式为单包 bigram 编码，天然匹配"前 N 包检测"场景。
2. **模型选择建议 Word2Vec-BiLSTM-16**：这是唯一能在 2vCPU/4GB 云实例上运行的配置。
3. **最大工作量在 detector 核心管线**（D4-D5），需要从零构建流跟踪、实时预处理和在线推理三个模块。
4. **最大风险在 CPU 吞吐能力**（D16-D17），S1 的 2vCPU 可能无法达到 1k+ pps。建议在 D5 完成后立即做一次非正式的吞吐摸底。

### 9.2 可直接复用的资产

| 资产 | 文件 |
|------|------|
| 模型架构代码 | `fine_tuning/run_classifier.py:26-70` (Classifier) |
| BiLSTM 学生模型 | `distillation/bash_bilstm_两层分类器_无dropout.py:29-48` (RNN) |
| Bigram 编码逻辑 | `data_process/dataset_generation.py:71-87` |
| BERT Tokenizer | `uer/utils/tokenizers.py` |
| 预训练权重 | `custom_word2vec_16.model`, `*_epoch_*.bin` |
| 验证 PCAP | `valid/external_valid/*.pcap` |
| 词表 | `models/encryptd_vocab.txt` |

### 9.3 需要从零构建的资产

| 资产 | 预估代码量 |
|------|----------|
| `detector/main.py` — 主循环 | ~200 行 |
| `detector/flow_tracker.py` — 流表 | ~150 行 |
| `detector/preprocess.py` — 实时预处理 | ~80 行 |
| `detector/alarm.py` — 告警策略 | ~80 行 |
| `detector/model.py` — 模型封装 | ~100 行 |
| `detector/logger.py` — 日志模块 | ~100 行 |
| `detector/stats.py` — 系统指标 | ~80 行 |
| `compose.yaml` — Docker 编排 | ~60 行 |
| `docker/detector/Dockerfile` | ~30 行 |
| `scripts/run_experiment_*.sh` — 实验自动化 | ~400 行 |
| `scripts/analyze_results.py` — 结果分析 | ~300 行 |
| **合计** | **~1600 行** |

### 9.4 前置依赖确认清单

在开始编码前需确认：
- [ ] CJ-Sniffer-Dataset 和 ISCX VPN-nonVPN 是否可下载
- [ ] S1 云实例的具体规格和价格
- [ ] `custom_word2vec_16.model` 是否可正常加载（测试 `Word2Vec.load()`）
- [ ] `models/encryptd_vocab.txt` 词表文件是否存在（项目 `.gitignore` 忽略了 models/）
- [ ] Student 模型的 `.bin` 文件是否存在（同样被 gitignore）
- [ ] 训练时使用的 `seq_length`、`labels_num` 和 mining 类别 ID 的确切值
- [ ] 确认包级别的 ground truth 如何标注（当前 TSV 无 flow_id，流级标签需从文件名/P CAP 映射）

---

> **结语**：研究计划三在技术上完全可行。现有代码覆盖了模型和预处理核心逻辑，主要缺口在于**在线推理管道**（包捕获→流跟踪→实时预测→告警）和**实验自动化脚本**。按 20 天计划推进是充分的，唯一需要在 D5 后立即验证的是 S1 实例的 CPU 吞吐是否满足实验设计的 pps 要求。
