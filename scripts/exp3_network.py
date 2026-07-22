#!/usr/bin/env python3
"""
exp3: 网络条件实验
在 replay 容器上注入 tc-netem 延迟/丢包，验证检测鲁棒性

用法:
  python3 scripts/exp3_network.py --conditions N0,N1,N2
"""
import time, argparse
from _common import *
from typing import List, Dict

NETEM_SPEC = {
    "N0": None,
    "N1": "delay 50ms loss 0.1%",
    "N2": "delay 100ms 10ms loss 1%",
}


def apply_netem(container: str, condition: str):
    """在容器接口上应用 tc netem"""
    spec = NETEM_SPEC.get(condition)
    if spec is None:
        subprocess.run(
            ["docker", "compose", "exec", "-T", container,
             "tc", "qdisc", "del", "dev", "eth0", "root"],
            cwd=str(P), capture_output=True, timeout=10
        )
        return

    subprocess.run(
        ["docker", "compose", "exec", "-T", container,
         "tc", "qdisc", "del", "dev", "eth0", "root"],
        cwd=str(P), capture_output=True, timeout=10
    )
    subprocess.run(
        ["docker", "compose", "exec", "-T", container,
         "tc", "qdisc", "add", "dev", "eth0", "root", "netem"] + spec.split(),
        cwd=str(P), capture_output=True, timeout=10, check=True
    )


def verify_netem(condition: str) -> Dict:
    """用 ping 验证实际延迟和丢包"""
    if condition == "N0":
        return {"delay_ms": 0, "loss_pct": 0}
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "replay",
         "ping", "-c", "20", "-q", "192.168.100.10"],
        cwd=str(P), capture_output=True, text=True, timeout=30
    )
    actual_delay, actual_loss = 0.0, 0.0
    for line in result.stdout.split("\n"):
        if "avg" in line:
            parts = line.split("/")
            if len(parts) >= 5:
                actual_delay = float(parts[4])
        if "loss" in line:
            pct = line.split("%")[0].split()[-1]
            actual_loss = float(pct)
    return {"delay_ms": actual_delay, "loss_pct": actual_loss}


def main(conditions: List[str] = None, pcap_name: str = None):
    if conditions is None:
        conditions = list(NETEM_SPEC.keys())

    test_pcap = f"truncated/mining/{pcap_name}" if pcap_name else "exp2/R10.pcap"

    print(f"\n{'='*60}")
    print(f"Experiment 3: Network Conditions")
    print(f"  PCAP: {test_pcap}")
    print(f"  Conditions: {conditions}")
    print(f"{'='*60}")

    t6_rows = []

    for cond in conditions:
        print(f"\n--- {cond}: {NETEM_SPEC.get(cond, 'no injection')} ---")

        apply_netem("replay", cond)
        time.sleep(1)

        actual = verify_netem(cond)
        print(f"  Actual: delay={actual['delay_ms']}ms loss={actual['loss_pct']}%")

        detector_down()
        det = detector_up("A", 1, 0.5, mode="live")

        stdout, stderr, elapsed = replay_live(test_pcap, pps=200)
        time.sleep(10)
        detector_down()
        try:
            det.wait(timeout=5)
        except subprocess.TimeoutExpired:
            det.kill()

        flows = parse_flow_log()
        m = compute_metrics(flows)

        t6_rows.append({
            "condition": cond,
            "target_delay": NETEM_SPEC.get(cond, "none"),
            "actual_delay": actual["delay_ms"],
            "actual_loss": actual["loss_pct"],
            "f1": m["f1"],
            "ttd_p95": m["p95_ttd"],
            "total_flows": m["total_flows"],
            "alarmed": m["alarmed"],
        })

        print(f"  => flows={m['total_flows']} alarmed={m['alarmed']} "
              f"F1={m['f1']:.3f} TTD_p95={m['p95_ttd']}ms")

    apply_netem("replay", "N0")

    save_csv(RESULTS / "T6_network_conditions.csv", t6_rows, [
        "condition", "target_delay", "actual_delay", "actual_loss",
        "f1", "ttd_p95", "total_flows", "alarmed",
    ])
    print(f"\nT6: {RESULTS / 'T6_network_conditions.csv'}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="exp3: 网络条件实验")
    p.add_argument("--conditions", default="N0,N1,N2")
    p.add_argument("--pcap", default=None, help="测试 PCAP 名")
    args = p.parse_args()
    main([c.strip() for c in args.conditions.split(",")], args.pcap)
