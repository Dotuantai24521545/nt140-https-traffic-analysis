"""Reproduce checks on NT140 and the external Tcpreplay test capture."""
import csv
import hashlib
import ipaddress
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path

from analyze_pcap import frames, write_table

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "du_lieu"
RESEARCH = DATA / "research-main"
OUTPUT = DATA / "da-dich"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def csv_rows(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def audit_research():
    ledger = [json.loads(line) for line in (RESEARCH / "collection-ledger.jsonl")
              .read_text(encoding="utf-8-sig").splitlines()]
    selected = {row["block"]: row for row in ledger if row["result"] == "collected"}
    assert len(selected) == 24
    hashes, threshold = [], {}
    for block, row in selected.items():
        folder = RESEARCH / row["folder"]
        audit = load_json(folder / "audit.json")
        assert audit["capture"]["reported_dropped"] == audit["capture"]["truncated"] == 0
        for name, expected in audit["source_sha256"].items():
            path = folder / name
            assert digest(path) == expected, path
            hashes.append({"file": path.relative_to(ROOT).as_posix(), "sha256": expected})
        for case in csv_rows(folder / "burst_sensitivity.csv"):
            value = case["cv"]
            flag = None if int(case["intervals"]) < 8 or not value else float(value) < .05
            threshold[block, case["source_port"], int(case["threshold_ms"])] = flag
    assert len(hashes) == 144
    for name in ("blocks.csv", "mixed.csv", "paired_iqr.csv", "transfers.csv",
                 "availability.csv", "summary.json"):
        path = DATA / "research-results" / name
        hashes.append({"file": path.relative_to(ROOT).as_posix(), "sha256": digest(path)})
    trials = []
    for row in csv_rows(DATA / "research-results" / "blocks.csv"):
        if row["phase"] != "holdout" or row["mixed"] == "True" or row["case"] not in ("E", "F"):
            continue
        flags = [threshold[row["block"], row["port"], ms] for ms in (20, 50, 100)]
        assert flags[1] == (row["periodic_flag"] == "True")
        decision = "uncertain" if None in flags or len(set(flags)) > 1 else ("flag" if flags[1] else "no_flag")
        trials.append(dict(block=row["block"], case=row["case"], port=row["port"],
                           cv20=flags[0], cv50=flags[1], cv100=flags[2], decision=decision))
    assert Counter(x["case"] for x in trials) == {"E": 12, "F": 12}
    write_table(OUTPUT / "source_hashes.csv", hashes)
    write_table(OUTPUT / "defense_thresholds.csv", trials)
    return {case: dict(Counter(x["decision"] for x in trials if x["case"] == case))
            for case in ("E", "F")}, dict(Counter(x["result"] for x in ledger))


def summarize_destinations(path, seconds=30):
    """Count TCP opening SYNs, with one opening per 5-tuple and initial sequence."""
    destinations = {}
    seen = set()
    windows = defaultdict(Counter)
    packet_count = 0
    start = None
    for timestamp, _, _, packet in frames(path.read_bytes()):
        packet_count += 1
        if start is None:
            start = timestamp
        if len(packet) < 54 or packet[12:14] != b"\x08\x00" or packet[23] != 6:
            continue
        transport = 14 + (packet[14] & 15) * 4
        if len(packet) < transport + 20 or packet[transport + 13] & 0x12 != 2:
            continue
        if struct.unpack_from("!H", packet, 20)[0] & 0x1fff:
            continue
        src, dst = packet[26:30], packet[30:34]
        if ipaddress.ip_address(dst).is_multicast:
            continue
        sport, dport, sequence = struct.unpack_from("!HHI", packet, transport)
        key = src, dst, sport, dport, sequence
        if key in seen:
            continue
        seen.add(key)
        alias = destinations.setdefault(dst, f"D{len(destinations)+1:02d}")
        windows[int((timestamp - start) // seconds)][alias, dport] += 1
    detail, summary, prior = [], [], set()
    for window, counts in sorted(windows.items()):
        by_ip = Counter()
        for (alias, port), count in sorted(counts.items()):
            detail.append(dict(window=window, destination=alias, tcp_port=port, openings=count))
            by_ip[alias] += count
        current = set(by_ip)
        summary.append(dict(window=window, seconds_from_start=window*seconds, addresses=len(current),
                            services=len(counts), openings=by_ip.total(), new=len(current-prior),
                            returning=len(current & prior), max_opening_share=round(max(by_ip.values())/by_ip.total(), 5)))
        prior |= current
    write_table(OUTPUT / "destinations_windows.csv", summary)
    write_table(OUTPUT / "destinations_services.csv", detail)
    return dict(sha256=digest(path), frames=packet_count, openings=len(seen),
                addresses=len(destinations), services=len({(x["destination"], x["tcp_port"]) for x in detail}),
                populated_windows=len(summary), window_seconds=seconds)


if __name__ == "__main__":
    defense, ledger = audit_research()
    summary = dict(verified_blocks=24, verified_input_hashes=144, ledger=ledger, defense=defense,
                   external=summarize_destinations(OUTPUT / "smallFlows.pcap"))
    rendered = json.dumps(summary, indent=2)
    (OUTPUT / "summary.json").write_text(rendered+"\n", encoding="utf-8")
    print(rendered)

