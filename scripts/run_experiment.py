#!/usr/bin/env python3
"""
run_experiment.py — Plan3 统一实验入口

用法:
  python3 scripts/run_experiment.py exp0 --pcap pcaps/mining/miner_submit.pcap
  python3 scripts/run_experiment.py exp1 --strategies A,B --N-values 1,3,5
  python3 scripts/run_experiment.py exp2 --scenarios R10,R1 --pps 30
  python3 scripts/run_experiment.py exp3 --conditions N0,N1
  python3 scripts/run_experiment.py exp4 --pps 1000,5000
  python3 scripts/run_experiment.py exp5

产出:
  results_tables/T0_consistency.csv     (exp0)
  results_tables/T3_prefix_strategy.csv (exp1)
  results_tables/T4_detection_delay.csv (exp1)
  results_tables/T5_prevalence.csv      (exp2)
  results_tables/T6_network_conditions.csv (exp3)
  results_tables/T7_instance_performance.csv (exp4)
  results_tables/T10_exp5_vpn_packet.csv (exp5)
  pcaps/exp5/vpn_*.pcap                (exp5)
"""
import argparse
from _common import P, RESULTS


def main():
    parser = argparse.ArgumentParser(
        description="Plan3 统一实验入口",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python3 scripts/run_experiment.py exp0 --pcap pcaps/mining/miner_submit.pcap
  python3 scripts/run_experiment.py exp1 --strategies A,B --N-values 1,3,5
  python3 scripts/run_experiment.py exp2 --scenarios R10,R1 --pps 30
  python3 scripts/run_experiment.py exp3 --conditions N0,N1
  python3 scripts/run_experiment.py exp4 --pps 1000,5000,10000
        """,
    )
    sub = parser.add_subparsers(dest="experiment", help="实验编号")

    # exp0
    p0 = sub.add_parser("exp0", help="离线一致性验证")
    p0.add_argument("--pcap", required=True, help="PCAP 文件路径")

    # exp1
    p1 = sub.add_parser("exp1", help="前N包策略比较")
    p1.add_argument("--strategies", default="A,B,C")
    p1.add_argument("--N-values", default="1,3,5,10,20")
    p1.add_argument("--theta", type=float, default=0.5)

    # exp2
    p2 = sub.add_parser("exp2", help="混合比例实验")
    p2.add_argument("--scenarios", default="R10,R1,R0.1")
    p2.add_argument("--pps", type=int, default=30)

    # exp3
    p3 = sub.add_parser("exp3", help="网络条件实验")
    p3.add_argument("--conditions", default="N0,N1,N2")
    p3.add_argument("--pcap", default=None, help="统一使用的 PCAP 名")

    # exp4
    p4 = sub.add_parser("exp4", help="压力测试")
    p4.add_argument("--pps", default="1000,5000,10000,20000")
    p4.add_argument("--instance", default="S1", choices=["S1", "S2"])

    # exp5
    p5 = sub.add_parser("exp5", help="VPN隧道伪装实验")

    args = parser.parse_args()

    if args.experiment == "exp0":
        from exp0_consistency import main as run
        run(args.pcap)

    elif args.experiment == "exp1":
        from exp1_prefix import main as run
        run(
            [s.strip() for s in args.strategies.split(",")],
            [int(n) for n in args.N_values.split(",")],
            args.theta,
        )

    elif args.experiment == "exp2":
        from exp2_mixing import main as run
        run([s.strip() for s in args.scenarios.split(",")], args.pps)

    elif args.experiment == "exp3":
        from exp3_network import main as run
        conds = [c.strip() for c in args.conditions.split(",")]
        run(conds, args.pcap)

    elif args.experiment == "exp4":
        from exp4_stress import main as run
        run([int(x) for x in args.pps.split(",")], args.instance)

    elif args.experiment == "exp5":
        from exp5_vpn import main as run
        run()

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
