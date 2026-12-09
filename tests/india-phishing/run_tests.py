#!/usr/bin/env python3
"""Score india_phish_detector against the labelled corpus."""
import json
import sys
import time
sys.path.insert(0, ".")
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
from india_phish_detector import classify

path = sys.argv[1] if len(sys.argv) > 1 else "tests/corpus.jsonl"
rows = [json.loads(l) for l in open(path) if l.strip()]
t0 = time.time()
tp = fp = fn = tn = 0
per_rule = {}
errors = []
for r in rows:
    v = classify(r)
    pred_mal = v["verdict"] == "MALICIOUS"
    actual_mal = r["label"] == "malicious"
    for h in v["hits"]:
        per_rule.setdefault(h["rule"], {"tp": 0, "fp": 0})
        per_rule[h["rule"]]["tp" if actual_mal else "fp"] += 1
    if pred_mal and actual_mal:
        tp += 1
    elif pred_mal and not actual_mal:
        fp += 1
        errors.append(("FP", r["id"], v["hits"]))
    elif not pred_mal and actual_mal:
        fn += 1
        errors.append(("FN", r["id"], v["verdict"], v["hits"]))
    else:
        tn += 1
dt = time.time() - t0
prec = tp / (tp + fp) if tp + fp else 0
rec = tp / (tp + fn) if tp + fn else 0
f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
print(f"samples={len(rows)} malicious={sum(1 for r in rows if r['label']=='malicious')} benign={sum(1 for r in rows if r['label']=='benign')}")
print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
print(f"precision={prec:.3f} recall={rec:.3f} f1={f1:.3f} fp_rate={fp/(fp+tn):.3f}")
print(f"runtime={dt:.3f}s ({dt/len(rows)*1000:.2f} ms/msg)")
for rid in sorted(per_rule):
    print(f"{rid}: tp_hits={per_rule[rid]['tp']} fp_hits={per_rule[rid]['fp']}")
for e in errors:
    print("ERR", e)
