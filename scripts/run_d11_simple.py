#!/usr/bin/env python3
"""D11: Mixed ratio experiment — simplified container version."""
import sys, os, time, json, csv
import numpy as np
from collections import defaultdict

# Run from /app in container
sys.path.insert(0, '/app')
from preprocess import packet_to_bigram, tokenize_bigram
from flow_tracker import FlowTable, extract_5tuple, extract_payload_len, PacketPred
from model import DetectorModel, StudentRNN

CLS_TOKEN = "[CLS]"

class SimpleTokenizer:
    def __init__(self, vocab_path):
        self.vocab = {}
        with open(vocab_path, 'r', encoding='utf-8') as f:
            for i, line in enumerate(f):
                self.vocab[line.strip()] = i
    def tokenize(self, t):
        return t.strip().split(' ')
    def convert_tokens_to_ids(self, tokens):
        return [self.vocab.get(x, 0) for x in tokens]


def infer_pcap(pcap_path, model, tokenizer):
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    flow_table = FlowTable(timeout_seconds=600, max_flows=100000, bidirectional=True)
    packets = rdpcap(pcap_path)
    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        if not (pkt.haslayer(TCP) or pkt.haslayer(UDP)):
            continue
        transport = pkt[TCP] if pkt.haslayer(TCP) else pkt[UDP]
        payload = bytes(transport.payload) if pkt.haslayer(Raw) else b""
        if len(payload) == 0:
            continue
        timestamp = float(pkt.time)
        ip_layer = pkt[IP]
        five_tuple = (ip_layer.src, ip_layer.dst,
                       transport.sport, transport.dport,
                       6 if pkt.haslayer(TCP) else 17)
        flow = flow_table.get_or_create(five_tuple, timestamp)
        bigram = packet_to_bigram(payload, 64, False)
        src_ids, seg_ids = tokenize_bigram(bigram, tokenizer, CLS_TOKEN, 128)
        probs, pred_class, _, inf_ms = model.predict(src_ids)
        pred = PacketPred(
            timestamp=timestamp, flow_id=flow.flow_id, packet_index=0,
            packet_len=len(payload), probs=probs.tolist(),
            predicted_class=pred_class, preprocess_ms=0, inference_ms=inf_ms)
        flow_table.add_packet(flow.flow_id, pred)
    all_flows = flow_table.get_all_flows()
    all_flows += flow_table.cleanup_stale(time.time(), force=True)
    return all_flows


def main():
    print("=" * 70)
    print("D11: Mixed Ratio Experiment")
    print("=" * 70)

    # Load model
    print("\nLoading model...")
    model = DetectorModel(
        '/app/models/student_dim_16_word2vec_16_epoch_100.bin',
        '/app/models/custom_word2vec_16.model',
        16, 16, 4, 128, "cpu")
    tokenizer = SimpleTokenizer('/app/models/encryptd_vocab.txt')
    print("Model loaded.")

    # Process each mixed PCAP
    mixed_dir = '/app/logs/d11_mixed_pcaps'
    pcaps = sorted([f for f in os.listdir(mixed_dir) if f.endswith('.pcap')])

    results = []
    for pcap_file in pcaps:
        pcap_path = os.path.join(mixed_dir, pcap_file)
        size_mb = os.path.getsize(pcap_path) / 1024 / 1024
        print(f"Processing: {pcap_file} ({size_mb:.1f}MB)...", end=' ', flush=True)
        t0 = time.time()
        try:
            flows = infer_pcap(pcap_path, model, tokenizer)
        except Exception as e:
            print(f"ERROR: {e}")
            continue
        dt = time.time() - t0

        total_pkts = sum(len(f.packets) for f in flows)

        # Classify flows
        high_conf, suspected, benign_like = 0, 0, 0
        alarmed_A = 0
        alarmed_C = 0
        flow_stats = []

        for f in flows:
            mining_probs = []
            for p in f.packets:
                mp = p.probs[1] + p.probs[2] + p.probs[3]
                mining_probs.append(mp)
            if not mining_probs:
                continue

            avg_mp = np.mean(mining_probs)
            max_mp = max(mining_probs)
            pkt_ratio = sum(1 for mp in mining_probs if mp >= 0.5) / len(mining_probs)

            if avg_mp >= 0.8:
                high_conf += 1
            elif avg_mp >= 0.5:
                suspected += 1
            else:
                benign_like += 1

            # Strategy A: single packet >= 0.5
            if any(mp >= 0.5 for mp in mining_probs):
                alarmed_A += 1

            # Strategy C: average >= 0.7
            if avg_mp >= 0.7:
                alarmed_C += 1

            flow_stats.append({
                'flow_id': f.flow_id,
                'num_packets': len(mining_probs),
                'avg_mining_prob': round(float(avg_mp), 4),
                'max_mining_prob': round(float(max_mp), 4),
                'mining_pkt_ratio': round(float(pkt_ratio), 4),
            })

        results.append({
            'pcap': pcap_file,
            'size_mb': round(size_mb, 1),
            'num_flows': len(flows),
            'num_packets': total_pkts,
            'high_conf': high_conf,
            'suspected': suspected,
            'benign_like': benign_like,
            'alarmed_A_N1_t05': alarmed_A,
            'alarmed_C_N1_t07': alarmed_C,
            'alarm_rate_A': round(alarmed_A / max(len(flows), 1), 4),
            'alarm_rate_C': round(alarmed_C / max(len(flows), 1), 4),
            'inference_time_s': round(dt, 1),
        })

        print(f"{len(flows)} flows, {total_pkts} pkts, "
              f"high={high_conf}, susp={suspected}, benign={benign_like}, "
              f"alarmed_A={alarmed_A}, alarmed_C={alarmed_C} ({dt:.1f}s)")

    # Save CSV
    csv_path = '/app/logs/d11_mixed_ratio_results.csv'
    with open(csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print(f"\nResults saved to {csv_path}")

    # Summary table
    print(f"\n{'='*70}")
    print("D11 Results Summary")
    print(f"{'='*70}")
    print(f"{'Scenario':<25} {'Flows':>6} {'Pkts':>7} {'High':>6} {'Susp':>6} "
          f"{'Benign':>7} {'A-Alarm':>8} {'A-Rate':>7}")
    print("-" * 75)
    for r in results:
        print(f"  {r['pcap']:<23} {r['num_flows']:>6} {r['num_packets']:>7} "
              f"{r['high_conf']:>6} {r['suspected']:>6} {r['benign_like']:>7} "
              f"{r['alarmed_A_N1_t05']:>8} {r['alarm_rate_A']:>6.1%}")

    print("\nDone!")


if __name__ == "__main__":
    main()
