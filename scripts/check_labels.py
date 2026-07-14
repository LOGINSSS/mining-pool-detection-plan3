#!/usr/bin/env python3
"""Check label distributions in TSV datasets + determine correct mining_class"""
import csv, os
from collections import Counter

BASE = os.path.join(os.path.dirname(__file__), '..')

for name in ['train', 'valid', 'test', 'nolabel_test']:
    path = os.path.join(BASE, 'datasets', 'xmr', f'{name}_dataset.tsv')
    if not os.path.exists(path):
        print(f"{name}: not found")
        continue
    labels = Counter()
    total = 0
    with open(path) as f:
        r = csv.DictReader(f, delimiter='\t')
        cols = r.fieldnames
        for row in r:
            total += 1
            labels[int(row['label'])] += 1
    print(f"{name} ({total} rows) cols={cols}: labels={dict(labels)}")

# Also check old valid/ directory if it exists
old_valid = os.path.join(BASE, '..', 'valid', 'test_dataset.tsv')
if os.path.exists(old_valid):
    print(f"\nold valid/test_dataset.tsv labels:")
    labels = Counter()
    with open(old_valid) as f:
        r = csv.DictReader(f, delimiter='\t')
        for row in r:
            labels[int(row['label'])] += 1
    print(f"  {dict(labels)}")
