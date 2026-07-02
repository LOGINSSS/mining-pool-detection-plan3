# Plan3: 云端仿真的早期检测与流级告警

基于 ET-BERT (LPD-Miner) 的流级挖矿流量检测实验环境。

## 快速开始

```bash
# 1. 构建镜像
docker compose build

# 2. 启动环境
docker compose up -d

# 3. 验证连通性
bash scripts/verify_replay.sh

# 4. 放入 PCAP 文件到 pcaps/mining/ 和 pcaps/benign/

# 5. 运行离线检测 (实验0)
docker compose exec detector python main.py --mode offline --pcap /app/pcaps/mining/test.pcap
```

## 目录结构

```
plan3/
├── compose.yaml              # Docker Compose 编排
├── docker/
│   ├── detector/             # 检测程序镜像
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   ├── main.py           # 主入口
│   │   ├── model.py          # 模型加载与推理
│   │   ├── preprocess.py     # bigram 编码预处理
│   │   ├── flow_tracker.py   # 五元组流表
│   │   ├── alarm.py          # 告警策略 A/B/C
│   │   ├── logger.py         # 日志记录
│   │   └── stats.py          # 系统指标
│   ├── replay/               # PCAP 回放镜像
│   └── logger/               # 日志容器 (可选)
├── pcaps/
│   ├── mining/               # 挖矿流量 PCAP
│   ├── benign/               # 良性流量 PCAP
│   └── mixed/                # 混合回放清单
├── configs/
│   ├── detector_config.yaml  # 检测器配置
│   ├── topology.md           # 网络拓扑图
│   └── manifest.csv          # PCAP 资源清单
├── scripts/
│   ├── install.sh            # 云实例安装脚本
│   └── verify_replay.sh      # D3 回放验证
├── logs/                     # 运行时日志
├── results_tables/           # T1-T8 结果表
├── figures/                  # 论文图表
└── report/
    └── plan3_feasibility_report.md  # 可行性调研报告
```

## 进度

| 日 | 状态 | 产出 |
|----|:---:|------|
| D1 | ✅ | environment.csv, topology.md |
| D2 | ✅ | install.sh, manifest.csv |
| D3 | ✅ | compose.yaml, Dockerfiles, detector 原型, verify_replay.sh |
| D4 | ⬜ | flow_tracker 单元测试 |
| D5 | ⬜ | 模型接入, 离线一致性 |
| D6-D20 | ⬜ | 待实现 |

## 依赖模型文件

以下文件需放入 `models/` 目录（被 .gitignore 忽略）：

- `student_dim_16_word2vec_16_epoch_100.bin` — 训练好的 Student BiLSTM
- `encryptd_vocab.txt` — BERT 词表
- `custom_word2vec_16.model` — 预训练 Word2Vec 词向量
