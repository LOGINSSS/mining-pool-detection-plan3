#!/usr/bin/env python3
"""
D12: 网络条件实验 — PPS 扫描

核心问题: 不同重放速率下检测器性能如何变化？吞吐上限在哪里？

实验方法:
  1. 使用 Docker live replay 模式
  2. 对 miner_submit.pcap 按不同 PPS 重放
  3. 测量: 捕获率、检测准确率、推理延迟、CPU 使用率

PPS 扫描: 100, 200, 500, 1000, 2000, 5000
Mining PCAP: miner_submit.pcap (10,000 pkts, 100% 检出)
告警策略:   Strategy A, N=1, θ=0.5 (推荐配置)

产出:
  logs/d12_pps_sweep_results.csv
  logs/d12_pps_sweep_detail.json

用法 (在服务器上):
  python3 scripts/run_experiment_d12.py
"""
import sys, os, time, json, csv, subprocess, shutil
import numpy as np
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PLAN3_DIR = os.path.dirname(SCRIPT_DIR)


def run_docker_cmd(cmd, timeout=120):
    """在 plan3 目录下运行 docker compose 命令"""
    result = subprocess.run(
        ['docker', 'compose'] + cmd,
        capture_output=True, text=True, timeout=timeout,
        cwd=PLAN3_DIR)
    return result


def run_detector_live(config_path, timeout=10):
    """启动 detector 在线模式 (后台)"""
    cmd = ['docker', 'compose', 'exec', '-d', 'detector',
           'bash', '-c',
           f'nohup python3 /app/main.py --mode live --interface eth0 '
           f'--config {config_path} > /app/logs/detector_stdout.log 2>&1 &']
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=PLAN3_DIR)


def stop_detector():
    """停止 detector"""
    run_docker_cmd(['exec', '-T', 'detector', 'pkill', '-f', 'main.py'], timeout=10)


def clean_logs():
    """清理容器内日志"""
    run_docker_cmd(['exec', '-T', 'detector', 'bash', '-c',
                     'rm -f /app/logs/packet_log.jsonl /app/logs/flow_log.jsonl '
                     '/app/logs/system_log.jsonl /app/logs/detector_stdout.log'], timeout=10)


def get_packet_log():
    """获取 packet log 内容"""
    result = run_docker_cmd(['exec', '-T', 'detector', 'cat',
                              '/app/logs/packet_log.jsonl'], timeout=30)
    return result.stdout.strip().split('\n') if result.stdout.strip() else []


def get_system_log():
    """获取 system log 内容"""
    result = run_docker_cmd(['exec', '-T', 'detector', 'cat',
                              '/app/logs/system_log.jsonl'], timeout=30)
    return result.stdout.strip().split('\n') if result.stdout.strip() else []


def run_replay(pcap_container_path, pps):
    """运行 tcpreplay"""
    cmd = ['docker', 'compose', 'exec', '-T', 'replay',
           'tcpreplay', f'--intf1=eth0', f'--pps={pps}',
           pcap_container_path]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=PLAN3_DIR)
    return result


def analyze_results(packet_lines, mining_class=0):
    """分析 packet log 结果"""
    packets = []
    for line in packet_lines:
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            packets.append(d)
        except json.JSONDecodeError:
            continue

    if not packets:
        return {'error': 'no packets captured', 'captured': 0}

    # 基础统计
    total_captured = len(packets)
    flow_ids = set(p.get('flow_id', 'unknown') for p in packets)
    num_flows = len(flow_ids)

    # 分类统计
    mining_sum_probs = []
    class_dist = defaultdict(int)
    for p in packets:
        probs = p.get('probs', [0, 0, 0, 0])
        mining_sum = probs[1] + probs[2] + probs[3] if len(probs) >= 4 else 0
        mining_sum_probs.append(mining_sum)
        pred_class = p.get('predicted_class', -1)
        class_dist[pred_class] += 1

    # Mining 检测统计
    mining_detected = sum(1 for mp in mining_sum_probs if mp >= 0.5)
    mining_detection_rate = mining_detected / total_captured if total_captured > 0 else 0

    # 按流聚合
    flow_packets = defaultdict(list)
    for p in packets:
        flow_packets[p.get('flow_id', 'unknown')].append(p)

    # 流级告警 (Strategy A, N=1, θ=0.5)
    alarmed_flows = 0
    flow_mining_ratios = []
    for fid, pkts in flow_packets.items():
        flow_mining_count = 0
        for p in pkts:
            probs = p.get('probs', [0, 0, 0, 0])
            mining_sum = probs[1] + probs[2] + probs[3] if len(probs) >= 4 else 0
            if mining_sum >= 0.5:  # Strategy A: any single packet ≥ 0.5
                alarmed_flows += 1
                break

    # 流中 mining 包占比
    for fid, pkts in flow_packets.items():
        flow_mining_count = sum(1 for p in pkts
                                if (p.get('probs', [0]*4)[1] +
                                    p.get('probs', [0]*4)[2] +
                                    p.get('probs', [0]*4)[3]) >= 0.5)
        flow_mining_ratios.append(flow_mining_count / len(pkts))

    # 推理延迟
    inf_times = [p.get('inference_ms', 0) for p in packets if p.get('inference_ms', 0) > 0]
    pre_times = [p.get('preprocess_ms', 0) for p in packets if p.get('preprocess_ms', 0) > 0]

    return {
        'captured': total_captured,
        'flows': num_flows,
        'mining_detected_pkts': mining_detected,
        'mining_detection_rate': round(mining_detection_rate, 4),
        'alarmed_flows': alarmed_flows,
        'class_distribution': dict(class_dist),
        'avg_mining_prob': round(np.mean(mining_sum_probs), 4) if mining_sum_probs else -1,
        'median_mining_prob': round(np.percentile(mining_sum_probs, 50), 4) if mining_sum_probs else -1,
        'avg_flow_mining_ratio': round(np.mean(flow_mining_ratios), 4) if flow_mining_ratios else -1,
        'inf_p50_ms': round(np.percentile(inf_times, 50), 3) if inf_times else -1,
        'inf_p95_ms': round(np.percentile(inf_times, 95), 3) if inf_times else -1,
        'inf_mean_ms': round(np.mean(inf_times), 3) if inf_times else -1,
        'pre_mean_ms': round(np.mean(pre_times), 3) if pre_times else -1,
    }


def main():
    print("=" * 70)
    print("D12: 网络条件实验 — PPS 扫描")
    print(f"时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

    # ---- 配置 ----
    pcap_container = '/app/pcaps/mining/miner_submit.pcap'
    pps_values = [100, 200, 500, 1000, 2000, 5000]
    config_container = '/app/configs/detector_config.yaml'

    # 检查本地 PCAP 存在
    local_pcap = os.path.join(PLAN3_DIR, 'pcaps', 'mining', 'miner_submit.pcap')
    if not os.path.exists(local_pcap):
        print(f"  ❌ PCAP 不存在: {local_pcap}")
        sys.exit(1)
    pcap_pkts = 10000  # miner_submit.pcap 已知包数
    print(f"  PCAP: miner_submit.pcap ({pcap_pkts} 包)")

    # ---- 检查容器状态 ----
    print("\n[1/4] 检查容器状态...")
    result = run_docker_cmd(['ps', '--format', '{{.Name}}:{{.Status}}'])
    if 'plan3-detector' not in result.stdout or 'plan3-replay' not in result.stdout:
        print("  ⚠️ 容器未运行，尝试启动...")
        run_docker_cmd(['up', '-d'], timeout=60)
        time.sleep(3)
        result = run_docker_cmd(['ps', '--format', '{{.Name}}:{{.Status}}'])
    print(f"  {result.stdout.strip()}")

    # ---- 运行 PPS 扫描 ----
    print(f"\n[2/4] PPS 扫描 ({len(pps_values)} 个速率)...")
    all_results = {}
    output_dir = os.path.join(PLAN3_DIR, 'logs')
    os.makedirs(output_dir, exist_ok=True)

    for pps in pps_values:
        print(f"\n  --- PPS={pps} ---")

        # 清理旧日志
        clean_logs()

        # 启动 detector
        print(f"    启动 detector...")
        stop_detector()  # 确保之前没有残留
        time.sleep(1)

        run_detector_live(config_container, timeout=10)
        time.sleep(3)

        # 验证 detector 启动
        check_result = run_docker_cmd(['exec', '-T', 'detector', 'pgrep', '-f', 'main.py'], timeout=10)
        if not check_result.stdout.strip():
            # 重试一次
            print(f"    ⚠️ detector 启动失败，重试...")
            time.sleep(2)
            run_detector_live(config_container, timeout=10)
            time.sleep(3)
            check_result = run_docker_cmd(['exec', '-T', 'detector', 'pgrep', '-f', 'main.py'], timeout=10)
            if not check_result.stdout.strip():
                print(f"    ❌ detector 无法启动，跳过 PPS={pps}")
                all_results[f'pps_{pps}'] = {'error': 'detector failed to start'}
                continue

        # 重放
        print(f"    tcpreplay --pps={pps}...")
        t0 = time.time()
        replay_result = run_replay(pcap_container, pps)
        replay_duration = time.time() - t0

        print(f"    重放完成 ({replay_duration:.1f}s)")
        if replay_result.stderr:
            # tcpreplay 输出到 stderr
            for line in replay_result.stderr.strip().split('\n'):
                if 'Actual' in line or 'packets' in line.lower():
                    print(f"    {line.strip()}")

        # 等待 detector 处理完积压
        wait_time = max(3, replay_duration * 0.5)
        time.sleep(wait_time)

        # 停止 detector
        stop_detector()
        time.sleep(1)

        # 获取日志
        packet_lines = get_packet_log()
        system_lines = get_system_log()

        # 分析
        analysis = analyze_results(packet_lines)
        analysis['pps'] = pps
        analysis['replay_duration_s'] = round(replay_duration, 2)
        analysis['capture_rate'] = round(analysis['captured'] / pcap_pkts, 4) if pcap_pkts > 0 else 0

        all_results[f'pps_{pps}'] = analysis

        print(f"    捕获: {analysis['captured']}/{pcap_pkts} "
              f"({analysis['capture_rate']:.1%})")
        print(f"    流数: {analysis['flows']}, "
              f"告警流: {analysis.get('alarmed_flows', 'N/A')}")
        print(f"    mining检出率: {analysis['mining_detection_rate']:.1%}")
        print(f"    推理P50: {analysis['inf_p50_ms']}ms, "
              f"推理P95: {analysis['inf_p95_ms']}ms")

    # ---- 保存 CSV ----
    print(f"\n[3/4] 保存结果...")
    csv_path = os.path.join(output_dir, 'd12_pps_sweep_results.csv')
    with open(csv_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['pps', 'captured', 'capture_rate', 'flows',
                         'mining_detected_pkts', 'mining_detection_rate',
                         'alarmed_flows', 'avg_mining_prob', 'avg_flow_mining_ratio',
                         'inf_p50_ms', 'inf_p95_ms', 'inf_mean_ms', 'pre_mean_ms',
                         'replay_duration_s'])
        for pps in pps_values:
            key = f'pps_{pps}'
            if key in all_results:
                r = all_results[key]
                if 'error' in r:
                    writer.writerow([pps, 'ERROR', r['error']])
                else:
                    writer.writerow([
                        pps,
                        r.get('captured', 0),
                        r.get('capture_rate', 0),
                        r.get('flows', 0),
                        r.get('mining_detected_pkts', 0),
                        r.get('mining_detection_rate', 0),
                        r.get('alarmed_flows', 0),
                        r.get('avg_mining_prob', 0),
                        r.get('avg_flow_mining_ratio', 0),
                        r.get('inf_p50_ms', -1),
                        r.get('inf_p95_ms', -1),
                        r.get('inf_mean_ms', -1),
                        r.get('pre_mean_ms', -1),
                        r.get('replay_duration_s', 0),
                    ])

    # 保存 JSON detail
    detail_path = os.path.join(output_dir, 'd12_pps_sweep_detail.json')
    with open(detail_path, 'w') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)

    # ---- 汇总输出 ----
    print(f"\n{'='*70}")
    print("D12 PPS 扫描实验结果")
    print(f"{'='*70}")
    print(f"{'PPS':>6} {'捕获率':>8} {'流数':>6} {'告警流':>7} "
          f"{'mining%':>8} {'InfP50':>8} {'InfP95':>8} {'耗时':>7}")
    print("-" * 70)
    for pps in pps_values:
        key = f'pps_{pps}'
        if key in all_results and 'error' not in all_results[key]:
            r = all_results[key]
            print(f"  {pps:>5} {r['capture_rate']:>7.1%} {r['flows']:>6} "
                  f"{r.get('alarmed_flows', 0):>7} {r['mining_detection_rate']:>7.1%} "
                  f"{r['inf_p50_ms']:>7}ms {r['inf_p95_ms']:>7}ms {r['replay_duration_s']:>6.1f}s")
        else:
            print(f"  {pps:>5} {'ERROR':>8}")

    print(f"\n✅ D12 实验完成")
    print(f"  CSV:  {csv_path}")
    print(f"  JSON: {detail_path}")


if __name__ == "__main__":
    main()
