#!/usr/bin/env python3
"""全面验证 preprocess 修复 + 模型预测"""
import sys, torch, torch.nn as nn, torch.nn.functional as F, numpy as np, os
sys.path.insert(0, '/home/ubuntu/mining-pool-detection-plan3/docker/detector')

from scapy.all import rdpcap
from gensim.models import Word2Vec
from preprocess import packet_to_bigram
from main import SimpleTokenizer
from alarm import get_mining_prob
from model import Word2VecEmbedding

CLS_TOKEN = "[CLS]"
names = ["Benign", "Stratum-BTC", "Stratum-ETC", "Stratum-XMR"]

class RNN(nn.Module):
    def __init__(s, wd=16, mx=16, ln=4):
        super().__init__()
        s.emb = nn.Linear(wd, mx)
        s.lstm = nn.LSTM(mx, mx, bidirectional=True, batch_first=True)
        s.fc1 = nn.Linear(mx*2, mx*2)
        s.fc2 = nn.Linear(mx*2, ln)
        s.softmax = nn.Softmax(dim=1)
        s.log_softmax = nn.LogSoftmax(dim=1)
    def forward(s, x):
        e = torch.tanh(s.emb(x))
        o, _ = s.lstm(e)
        h = F.relu(s.fc1(o[:,-1,:]))
        h = s.fc2(h)
        return s.softmax(h), s.log_softmax(h)

print("Loading model...")
model = torch.load("/home/ubuntu/mining-pool-detection-plan3/models/student_dim_16_word2vec_16_epoch_100.bin",
                   map_location="cpu", weights_only=False)
model.eval()
w2v = Word2Vec.load("/home/ubuntu/mining-pool-detection-plan3/models/custom_word2vec_16.model")
emb = Word2VecEmbedding(w2v, 16, torch.device("cpu"))
tok = SimpleTokenizer("/home/ubuntu/mining-pool-detection-plan3/models/encryptd_vocab.txt")

d = "/home/ubuntu/mining-pool-detection-plan3/pcaps/mining"
test_files = [
    "miner_submit.pcap",
    "ETC2.pcap",
    "xmr2_1.pcap",
    "xmr2_2.pcap",
]

print("\n=== Per-Packet Prediction Test ===\n")
for fname in test_files:
    pkts = rdpcap(d + "/" + fname)
    mining_count = 0
    results = []
    for i in range(min(50, len(pkts))):
        raw = bytes(pkts[i])
        bg = packet_to_bigram(raw, 64, True)
        tokens = [CLS_TOKEN] + tok.tokenize(bg)
        src = tok.convert_tokens_to_ids(tokens)[:128]
        while len(src) < 128: src.append(0)
        emb_t = emb.lookup(torch.LongTensor([src]))
        with torch.no_grad():
            p, _ = model(emb_t)
            cls = int(torch.argmax(p, 1)[0])
            mp = get_mining_prob(p.numpy()[0].tolist())
            if mp >= 0.5: mining_count += 1
            if i < 3:
                results.append("pkt%d: cls=%d %s mp=%.4f" % (i, cls, names[cls], mp))

    print("%s:" % fname)
    for r in results: print("  " + r)
    print("  => %d/%d mining (first 50 pkts)" % (mining_count, min(50, len(pkts))))
    print()

# Also test benign
print("=== Benign Test ===\n")
for fname in ["facebook_audio1a.pcap"]:
    path = "/home/ubuntu/mining-pool-detection-plan3/pcaps/benign/ISCX/NonVPN-PCAPs-01/" + fname
    pkts = rdpcap(path)
    fp_count = 0
    for i in range(min(50, len(pkts))):
        raw = bytes(pkts[i])
        bg = packet_to_bigram(raw, 64, True)
        tokens = [CLS_TOKEN] + tok.tokenize(bg)
        src = tok.convert_tokens_to_ids(tokens)[:128]
        while len(src) < 128: src.append(0)
        emb_t = emb.lookup(torch.LongTensor([src]))
        with torch.no_grad():
            p, _ = model(emb_t)
            mp = get_mining_prob(p.numpy()[0].tolist())
            if mp >= 0.5: fp_count += 1
    print("%s: %d/%d false positives" % (fname, fp_count, min(50, len(pkts))))
