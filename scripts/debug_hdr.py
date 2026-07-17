#!/usr/bin/env python3
"""Debug TCP header offset in plan3 preprocess"""
from scapy.all import rdpcap, IP, TCP
import binascii

d = '/home/ubuntu/mining-pool-detection-plan3/pcaps/mining'

for fname in ['miner_submit.pcap', 'ETC2.pcap', 'xmr2_1.pcap']:
    pkts = rdpcap(d + '/' + fname)
    pkt = pkts[0]
    raw = bytes(pkt)
    eth = 14
    ip_h = pkt[IP].ihl * 4 if IP in pkt else 20
    tcp_h = pkt[TCP].dataofs * 4 if TCP in pkt else 20
    real_hdr = eth + ip_h + tcp_h
    plan3_bytes = raw[54:][:64]
    real_bytes = raw[real_hdr:][:64]
    print(fname)
    print('  Total len=%d Eth=14 IP=%d TCP=%d' % (len(raw), ip_h, tcp_h))
    print('  Real header=%d  Plan3 assumes=54' % real_hdr)
    print('  Real payload=%d bytes  Plan3 payload=%d bytes' % (len(raw)-real_hdr, len(raw)-54))
    print('  Plan3 reads:  ' + binascii.hexlify(plan3_bytes).decode()[:70])
    print('  Correct reads: ' + binascii.hexlify(real_bytes).decode()[:70])
    print('  MATCH: ' + ('YES' if plan3_bytes[:len(real_bytes)] == real_bytes else 'NO'))
    print()
