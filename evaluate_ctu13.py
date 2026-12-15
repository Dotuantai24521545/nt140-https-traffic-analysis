"""Offline defensive evaluation on CTU-13 scenario 11 Argus flows."""
import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from analyze_extensions import DATA, digest

DATASET = DATA / "ctu13"


def counts(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if row["Proto"] != "tcp" or not row["Dport"].isdigit():
                continue
            total = int(row["TotBytes"])
            sent = int(row["SrcBytes"])
            if not 0 <= sent <= total or not total:
                continue
            timestamp = datetime.fromisoformat(row["StartTime"].replace("/", "-"))
            yield (timestamp, (row["DstAddr"], int(row["Dport"])), sent / total, row["Label"])


def score(path):
    rows = list(counts(path))
    low = min(x[0] for x in rows)
    high = max(x[0] for x in rows)
    split = low + (high - low) * .4
    baseline = Counter(dest for at, dest, _, _ in rows if at < split)
    rules = {"rare": Counter(), "outbound_share": Counter(), "combined": Counter()}
    excluded = 0
    for time, dest, share, label in rows:
        if time < split:
            continue
        if label.startswith("flow=From-Botnet"):
            positive = True
        elif label.startswith("flow=From-Normal"):
            positive = False
        else:
            excluded += 1
            continue
        rare = baseline[dest] <= 2
        outbound = share >= .8
        for name, alarm in (("rare", rare), ("outbound_share", outbound), ("combined", rare and outbound)):
            rules[name][("TP" if positive else "FP") if alarm else ("FN" if positive else "TN")] += 1

    results = {}
    for name, tally in rules.items():
        tp, fp, fn, tn = (tally[key] for key in ("TP", "FP", "FN", "TN"))
        results[name] = dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=tp/(tp+fp) if tp+fp else None,
                             recall=tp/(tp+fn), false_positive_rate=fp/(fp+tn))
    return dict(source_sha256=digest(path), scenario=11, selected_tcp_rows=len(rows), cutoff=split.isoformat(),
                baseline_rows=baseline.total(), test_unscored=excluded, rules=results)


if __name__ == "__main__":
    results = score(DATASET / "scenario11.binetflow")
    result_text = json.dumps(results, indent=2)
    (DATASET / "evaluation.json").write_text(result_text + "\n", encoding="utf-8")
    print(result_text)
