"""Show compact, reproducible source evidence for the NT140 defense."""
import argparse
import json
from collections import Counter
from pathlib import Path

from analyze_extensions import DATA, RESEARCH, audit_research, csv_rows, digest
from analyze_pcap import extract


def main(case):
    ledger = [json.loads(line) for line in (RESEARCH / "collection-ledger.jsonl")
              .read_text(encoding="utf-8-sig").splitlines()]
    folder = next(row["folder"] for row in reversed(ledger)
                  if row["block"] == "D03B08" and row["result"] == "collected")
    block = RESEARCH / folder
    summary = json.loads((DATA / "research-results/summary.json").read_text())
    print(f"NT140 | {case} | offline source inspection")
    if case == "H03":
        path = DATA / "nguon/demo-https-close-check.pcapng"
        _, cap = extract(path)
        print(path.name, cap["sha256"])
        print("Filter: TCP port 8443 |", cap["tcp8443"], "frames | FIN", cap["fin"], "| RST", cap["rst"])
        print("Frame length:", cap["frame_min"], "to", cap["frame_max"], "B")
        print("Frame bytes to/from Windows:", cap["to_server_frame_bytes"], "/", cap["from_server_frame_bytes"])
    elif case == "H04":
        packets, cap = extract(block / "window.pcapng")
        aligned = next(r for r in csv_rows(block / "request_capture_alignment.csv")
                       if r["port"] == "47626" and r["request_seq"] == "2")
        packet = next(p for p in packets if p["frame"] == 19)
        print(folder, cap["file"], "| TCP", packet["src_port"], "->", packet["dst_port"])
        print("Frame", packet["frame"], "| full frame:", packet["frame_bytes"], "| TCP payload:", packet["tcp_payload_bytes"])
        print("Request", aligned["request_seq"], "| delta ms", round(float(aligned["alignment_ms"]), 3))
        for file, predicate in [
            ("client.jsonl", lambda x: x.get("source_port") == 47626 and x.get("seq") == 2),
            ("server.jsonl", lambda x: x.get("peer_port") == 47626 and x.get("event") == "/heartbeat"),
        ]:
            hits = [x for line in (block / file).read_text().splitlines() if predicate(x := json.loads(line))]
            print(file, "| HTTP", hits[0 if file.startswith("client") else 1]["status"])
    elif case == "H05":
        _, ledger_counts = audit_research()
        report = json.loads((DATA / "da-dich/summary.json").read_text())
        print("Verified blocks:", report["verified_blocks"], "| source hashes:", report["verified_input_hashes"])
        print("Ledger:", ledger_counts)
        print("Paired IQR (D-A) in seconds:", round(summary["primary_median_s"], 3))
        print("Full result: du_lieu/research-results/summary.json")
    elif case == "H06":
        rows = csv_rows(Path("direction_300.csv"))
        row = next(x for x in rows if x["block"] == "D03B08" and x["port"] == "47626")
        packets, _ = extract(block / "window.pcapng")
        for side, key in [("to_8443", "up"), ("from_8443", "down")]:
            subset = [p for p in packets if p["direction"] == side and 47626 in (p["src_port"], p["dst_port"])]
            measured = sum(p["tcp_payload_bytes"] for p in subset)
            assert measured == int(row[key])
            print(folder, side, "| frames:", len(subset), "| TCP payload B:", measured)
        print("Matched flow:", row["port"], "->", row["destination"], row["service"], "| total flow rows:", len(rows))
    elif case == "H07":
        transfers = csv_rows(DATA / "research-results/transfers.csv")
        valid = [row for row in transfers if row["verified"] == row["log_verified"] == "True"]
        row = next(x for x in valid if x["block"] == "D03B08" and x["size"] == "1048576")
        print("Verified log pairs:", len(valid), "/", len(transfers))
        print("D03B08 transfers.csv | bytes:", row["size"], "| port:", row["port"])
        print("SHA-256:", row["digest"])
    elif case == "H08":
        health = csv_rows(DATA / "research-results/availability.csv")
        for mode in ("control", "http503"):
            subset = [x for x in health if x["mode"] == mode]
            print(mode, "503 / probes:", sum(int(x["http503"]) for x in subset), "/",
                  sum(int(x["probes"]) for x in subset), "| verified blocks:", sum(x["logs_match"] == "True" for x in subset))
        print("Source: du_lieu/research-results/availability.csv")
    elif case == "H09":
        rows = csv_rows(DATA / "research-results/blocks.csv")
        print("D03B08 mixed-window ports:",
              [(x["case"], x["port"]) for x in rows if x["block"] == "D03B08" and x["mixed"] == "True"])
        print("Held-out E/F decisions at 20, 50, 100 ms:")
        print(audit_research()[0])
        print("Source: du_lieu/da-dich/defense_thresholds.csv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=("H03","H04","H05","H06","H07","H08","H09"))
    main(parser.parse_args().case)
