# Plan3: 云端仿真的早期检测与流级告警

基于 ET-BERT (LPD-Miner) 的流级挖矿流量检测实验环境。

## 快速开始

```bash
# 1. 构建镜像
docker compose build

# 2. 启动环境
docker compose up -d

# 3. D4 流跟踪验证
python3 tests/test_flow_tracker.py

# 4. D5 模型推理验证
python3 scripts/consistency_check.py \
    --model_path models/student_dim_16_word2vec_16_epoch_100.bin \
    --word2vec_path models/custom_word2vec_16.model \
    --vocab_path models/encryptd_vocab.txt \
    --test_tsv ../valid/test_dataset.tsv --max_samples 200

# 5. D6 管线一致性验证
python3 scripts/verify_d6_consistency.py \
    --pcap ../valid/external_valid/ae.pcap \
    --model_path models/student_dim_16_word2vec_16_epoch_100.bin \
    --word2vec_path models/custom_word2vec_16.model \
    --vocab_path models/encryptd_vocab.txt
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
│   │   ├── model.py          # 模型加载与推理 (Word2Vec + BiLSTM)
│   │   ├── preprocess.py     # bigram 编码预处理
│   │   ├── flow_tracker.py   # 五元组流表 (双向合并/超时清理)
│   │   ├── alarm.py          # 告警策略 A/B/C
│   │   ├── logger.py         # JSONL 日志记录
│   │   └── stats.py          # 系统指标
│   └── replay/               # PCAP 回放镜像
├── models/                   # 模型文件 (git 托管, ~3.5MB)
│   ├── student_dim_16_word2vec_16_epoch_*.bin  # BiLSTM 权重 (100 epochs)
│   ├── custom_word2vec_16.model                # Word2Vec 词向量
│   └── encryptd_vocab.txt                      # BERT 词表
├── datasets/                 # 数据集 (git 托管)
│   └── xmr/                  # 挖矿流量 TSV (800 train)
├── tests/
│   └── test_flow_tracker.py  # D4 流跟踪单元测试 (19 tests)
├── pcaps/                    # 实验 PCAP
│   ├── mining/               # 挖矿流量 PCAP
│   ├── benign/               # 良性流量 PCAP
│   └── mixed/                # 混合回放清单
├── configs/
│   ├── detector_config.yaml  # 检测器配置
│   ├── topology.md           # 网络拓扑图
│   └── manifest.csv          # PCAP 资源清单
├── scripts/
│   ├── verify_d4_d5.sh               # D4+D5 联合验证
│   ├── verify_d6_consistency.py      # D6 离线一致性验证
│   ├── consistency_check.py          # D5 逐包概率/耗时验证
│   └── verify_replay.sh              # D3 回放验证
├── reference/                # 学长原始代码参考
│   ├── bash_bilstm_两层分类器_无dropout.py  # 蒸馏训练脚本
│   ├── run_classifier_infer.py             # 原始推理脚本
│   └── dataset_generation.py              # 原始预处理
├── logs/                     # 运行时日志
├── results_tables/           # D5/D6 结果 CSV
├── figures/                  # 论文图表
└── plan3_feasibility_report.md  # 可行性调研报告
```

## 进度

| 日 | 状态 | 产出 |
|----|:---:|------|
| D1 | ✅ | environment.csv, topology.md |
| D2 | ✅ | install.sh, manifest.csv |
| D3 | ✅ | compose.yaml, Dockerfiles, 网络通 |
| D4 | ✅ | 流跟踪器 19/19: 五元组/双向合并/乱序/超时清理 |
| D5 | ✅ | 模型接入: 500条逐包概率 P50=1.96ms, 吞吐 ~404pps |
| D6 | ✅ | 管线一致性: 6 PCAP bigram/tokenize 100% 一致 |
| D7-D9 | ⬜ | 告警策略 A/B/C, N∈{1,3,5,10,20} 循环 |
| D10-D20 | ⬜ | 混合比例/网络条件/压力测试/绘图 |

## D5/D6 验证结果速览

```
D5 — 模型推理 (500 样本)
  预处理 P50: 0.075ms   推理 P50: 1.96ms   吞吐: 404 samples/s

D6 — 新旧管线一致性 (6 挖矿 PCAP)
  BEAM ✅   CFX ✅   RVN ✅   ae ✅   conflux ✅   ergo ✅
  bigram 100%   tokenize 100%
```

详细结果见 `results_tables/consistency_check.csv` 和 `d6_consistency_check.csv`。
