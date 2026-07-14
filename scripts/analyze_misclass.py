
import json, os
from collections import Counter

d = "/app/logs/param_grid"

# facebook_chat_4a - worst benign misclassification
print("=== facebook_chat_4a (BENIGN, 64% misclassified) ===")
pkts = []
with open(f"{d}/benign_facebook_chat_4a_packets.jsonl") as f:
    for l in f: pkts.append(json.loads(l))
c = Counter(p["predicted_class"] for p in pkts)
print(f"Total: {len(pkts)}, class dist: {dict(c)}")
mining = [p for p in pkts if p["predicted_class"] in [1,2,3]]
benign = [p for p in pkts if p["predicted_class"] == 0]
print(f"Misclassified as mining: {len(mining)} ({100*len(mining)/len(pkts):.1f}%)")
print(f"Correctly benign: {len(benign)} ({100*len(benign)/len(pkts):.1f}%)")
print("Misclassified samples:")
for p in mining[:3]:
    print(f"  probs={[round(x,4) for x in p['probs']]} mining_sum={sum(p['probs'][1:4]):.4f} len={p['packet_len']}")
print("Correct benign samples:")
for p in benign[:3]:
    print(f"  probs={[round(x,4) for x in p['probs']]} len={p['packet_len']}")

print()

# miner_submit - perfect mining detection
print("=== miner_submit (MINING, 100% detected) ===")
pkts2 = []
with open(f"{d}/mining_miner_submit_packets.jsonl") as f:
    for l in f: pkts2.append(json.loads(l))
c2 = Counter(p["predicted_class"] for p in pkts2)
print(f"Total: {len(pkts2)}, class dist: {dict(c2)}")
print("Mining samples:")
for p in pkts2[:3]:
    print(f"  probs={[round(x,4) for x in p['probs']]} mining_sum={sum(p['probs'][1:4]):.4f} len={p['packet_len']}")

print()

# email2a - also bad
print("=== email2a (BENIGN, 36% misclassified) ===")
pkts3 = []
with open(f"{d}/benign_email2a_packets.jsonl") as f:
    for l in f: pkts3.append(json.loads(l))
c3 = Counter(p["predicted_class"] for p in pkts3)
print(f"Total: {len(pkts3)}, class dist: {dict(c3)}")
mining3 = [p for p in pkts3 if p["predicted_class"] in [1,2,3]]
benign3 = [p for p in pkts3 if p["predicted_class"] == 0]
print(f"Misclassified: {len(mining3)} ({100*len(mining3)/len(pkts3):.1f}%)")
print("Misclassified samples:")
for p in mining3[:3]:
    print(f"  probs={[round(x,4) for x in p['probs']]} mining_sum={sum(p['probs'][1:4]):.4f} len={p['packet_len']}")
