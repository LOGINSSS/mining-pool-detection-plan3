"""Analyze D11 mixed ratio experiment results."""
import json, os
import numpy as np

results_dir = '/app/logs/d11_results'
scenarios = ['mixed_pure_mining', 'mixed_1-1', 'mixed_1-5', 'mixed_1-10', 'mixed_pure_benign']

header = f"{'Scenario':<25} {'Flows':>7} {'Pkts':>7} {'Alarmed':>8} {'AlarmRt':>8} {'AvgConf':>9} {'MiningFlows':>11}"
print(header)
print('-' * 80)

for s in scenarios:
    flow_file = os.path.join(results_dir, f'{s}_flows.jsonl')
    packet_file = os.path.join(results_dir, f'{s}_packets.jsonl')

    if not os.path.exists(flow_file):
        print(f'  {s:<23} MISSING')
        continue

    flows = []
    with open(flow_file) as f:
        for line in f:
            if line.strip():
                flows.append(json.loads(line))

    alarmed = sum(1 for fl in flows if fl.get('alarmed', False))
    confidences = [fl.get('alarm_confidence', 0) for fl in flows if fl.get('alarmed', False)]
    avg_conf = np.mean(confidences) if confidences else 0
    pkt_count = sum(1 for _ in open(packet_file))
    alarm_rate = alarmed / max(len(flows), 1)

    mining_protos = {138, 145}
    mining_flows = sum(1 for fl in flows if fl['proto'] in mining_protos)

    print(f'  {s:<23} {len(flows):>7} {pkt_count:>7} {alarmed:>8} {alarm_rate:>7.1%} {avg_conf:>9.4f} {mining_flows:>11}')

# Detail for each scenario
print()
for s in scenarios:
    flow_file = os.path.join(results_dir, f'{s}_flows.jsonl')
    if not os.path.exists(flow_file):
        continue
    flows = []
    with open(flow_file) as f:
        for line in f:
            if line.strip():
                flows.append(json.loads(line))

    mining_protos = {138, 145}
    mining_f = [fl for fl in flows if fl['proto'] in mining_protos]
    benign_f = [fl for fl in flows if fl['proto'] not in mining_protos]
    alarmed_benign = [fl for fl in benign_f if fl['alarmed']]
    alarmed_mining = sum(1 for fl in mining_f if fl['alarmed'])

    print(f'--- {s} ---')
    print(f'  Mining: {len(mining_f)} flows, Alarmed: {alarmed_mining}/{len(mining_f)}')
    print(f'  Benign: {len(benign_f)} flows, Alarmed: {len(alarmed_benign)}/{len(benign_f)}')
    if alarmed_benign:
        fp_confs = [fl['alarm_confidence'] for fl in alarmed_benign[:5]]
        fp_protos = set(fl['proto'] for fl in alarmed_benign)
        print(f'  Benign FP confidences (top5): {fp_confs}')
        print(f'  Benign FP protos: {fp_protos}')
    else:
        print(f'  Benign: zero false positives!')
