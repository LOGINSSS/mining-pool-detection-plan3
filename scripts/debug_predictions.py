#!/usr/bin/env python3
"""Quick debug: check model predictions on first 10 packets of each PCAP"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'docker', 'detector'))

from model import DetectorModel, StudentRNN
RNN = StudentRNN
from preprocess import packet_to_bigram, tokenize_bigram
from scapy.all import rdpcap, IP, TCP, UDP, Raw
import numpy as np

class T:
    def __init__(self, vocab_path):
        self.vocab = {}
        with open(vocab_path) as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i
    def tokenize(self, t):
        return t.strip().split(' ')
    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(x, 0) for x in tokens]

BASE = os.path.join(os.path.dirname(__file__), '..')

model = DetectorModel(
    os.path.join(BASE, 'models', 'student_dim_16_word2vec_16_epoch_100.bin'),
    os.path.join(BASE, 'models', 'custom_word2vec_16.model'),
    16, 16, 4, 128, "cpu")
tokenizer = T(os.path.join(BASE, 'models', 'encryptd_vocab.txt'))

pcaps = sorted([f for f in os.listdir(os.path.join(BASE, 'pcaps', 'mining'))
                if f.endswith('.pcap')])

for pcap_name in pcaps[:5]:
    path = os.path.join(BASE, 'pcaps', 'mining', pcap_name)
    pkts = rdpcap(path)
    preds = []
    count = 0
    for pkt in pkts:
        if count >= 10:
            break
        if not pkt.haslayer(IP):
            continue
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            continue
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        payload = bytes(transport.payload) if pkt.haslayer(Raw) else b""
        if len(payload) == 0:
            continue
        bigram = packet_to_bigram(payload, 64)
        src, seg = tokenize_bigram(bigram, tokenizer, "[CLS]", 128)
        probs, pred, _, _ = model.predict(src)
        preds.append((pred, float(probs[1])))
        count += 1
    if preds:
        classes = [p[0] for p in preds]
        confs = [p[1] for p in preds]
        print(f"{pcap_name}: classes={classes} mining_conf={[round(c,3) for c in confs]} avg={np.mean(confs):.3f}")
    else:
        print(f"{pcap_name}: no payload packets")
