#!/usr/bin/env python3
"""Quick debug: verify model outputs on TSV vs PCAP data"""
import sys, os, csv
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'docker', 'detector'))

from model import DetectorModel, StudentRNN
RNN = StudentRNN
from preprocess import packet_to_bigram, tokenize_bigram
from scapy.all import rdpcap, IP, TCP, UDP, Raw
import numpy as np

BASE = os.path.join(os.path.dirname(__file__), '..')

class T:
    def __init__(self, p):
        self.vocab = {}
        with open(p) as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i
    def tokenize(self, t):
        return t.strip().split(' ')
    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(x, 0) for x in tokens]

tokenizer = T(os.path.join(BASE, 'models', 'encryptd_vocab.txt'))

print("Loading model...")
model = DetectorModel(
    os.path.join(BASE, 'models', 'student_dim_16_word2vec_16_epoch_100.bin'),
    os.path.join(BASE, 'models', 'custom_word2vec_16.model'),
    16, 16, 4, 128, "cpu")

# === Test 1: TSV samples ===
print("\n=== Test 1: TSV samples ===")
tsv_path = os.path.join(BASE, 'datasets', 'xmr', 'train_dataset.tsv')
with open(tsv_path) as f:
    r = csv.DictReader(f, delimiter='\t')
    labels_seen = set()
    for i, row in enumerate(r):
        if i >= 10:
            break
        label = int(row['label'])
        labels_seen.add(label)
        text_a = row['text_a']
        src, seg = tokenize_bigram(text_a, tokenizer, "[CLS]", 128)
        probs, pred, _, _ = model.predict(src)
        mining_conf = float(probs[1])
        print(f"  TSV[{i}] label={label} pred={pred} "
              f"mining_conf={mining_conf:.4f} probs={[round(float(x),4) for x in probs]}")

print(f"  Labels seen: {labels_seen}")

# === Test 2: PCAP samples - full probability dump ===
print("\n=== Test 2: PCAP mining packets ===")
pcaps = sorted([f for f in os.listdir(os.path.join(BASE, 'pcaps', 'mining'))
                if f.endswith('.pcap') and 'xmr' in f.lower()])[:3]

for pcap_name in pcaps:
    path = os.path.join(BASE, 'pcaps', 'mining', pcap_name)
    pkts = rdpcap(path)
    all_probs = []
    count = 0
    for pkt in pkts:
        if count >= 5:
            break
        if not pkt.haslayer(IP):
            continue
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            continue
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        payload = bytes(transport.payload) if pkt.haslayer(Raw) else b""
        if len(payload) < 10:
            continue
        bigram = packet_to_bigram(payload, 64)
        src, seg = tokenize_bigram(bigram, tokenizer, "[CLS]", 128)
        probs, pred, _, _ = model.predict(src)
        all_probs.append(probs)
        print(f"  {pcap_name}[{count}] pred={pred} "
              f"probs={[round(float(x),4) for x in probs]} "
              f"payload_len={len(payload)} hex={payload[:20].hex()}")
        count += 1

    if all_probs:
        avg = np.mean([p[1] for p in all_probs])
        print(f"  -> Avg mining conf: {avg:.4f}")
