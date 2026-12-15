import csv
import hashlib
import html
import io
import json
import subprocess
from pathlib import Path

ROOT = Path.cwd()
PROOF = ROOT / "Minh_chung_goc"
TSHARK = ROOT / ".tools/WiresharkPortable64/App/Wireshark/tshark.exe"
CAPTURE = ROOT / "du_lieu/research-main/D03B08-083512/window.pcapng"
CLOSE = ROOT / "du_lieu/nguon/demo-https-close-check.pcapng"


def run(*args):
    return subprocess.run([str(TSHARK), *args], check=True, capture_output=True, text=True,
                          encoding="utf-8").stdout


def read_fields(path, filter_text, names):
    fields = [part for name in names for part in ("-e", name)]
    return list(csv.DictReader(io.StringIO(run("-n", "-r", str(path), "-Y", filter_text,
                                              "-T", "fields", "-E", "header=y", "-E",
                                              "separator=,", *fields))))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


frame_fields = ["frame.number", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
                "frame.len", "tcp.len"]
rows = read_fields(CAPTURE, "frame.number == 19", frame_fields)
assert len(rows) == 1
assert [rows[0][field] for field in ("frame.number","tcp.srcport","tcp.dstport","frame.len","tcp.len")] == ["19","47626","8443","188","122"]
close_rows = read_fields(CLOSE, "tcp.port == 8443", ["frame.number","tcp.flags.fin","tcp.flags.reset"])
fin = sum(row["tcp.flags.fin"].lower() in ("1", "true") for row in close_rows)
rst = sum(row["tcp.flags.reset"].lower() in ("1", "true") for row in close_rows)
assert (len(close_rows), fin, rst) == (76, 2, 0)
data = {
    "version": run("-v").splitlines()[0],
    "frame_source": CAPTURE.relative_to(ROOT).as_posix(),
    "frame_sha256": sha(CAPTURE),
    "frame_filter": "frame.number == 19",
    "frame": rows[0],
    "close_source": CLOSE.relative_to(ROOT).as_posix(),
    "close_sha256": sha(CLOSE),
    "close_filter": "tcp.port == 8443",
    "frames": len(close_rows),
    "fin": fin,
    "rst": rst,
}
(PROOF / "tshark-verified.json").write_text(json.dumps(data, indent=2)+"\n", encoding="utf-8")
headers = ["Frame", "IP nguồn", "Cổng nguồn", "IP đích", "Cổng đích", "Toàn frame", "Tải TCP"]
table = "<tr>"+"".join(f"<th>{name}</th>" for name in headers)+"</tr><tr>" + "".join(
    f"<td>{html.escape(value)}</td>" for value in rows[0].values())+"</tr>"
page = f'''<!doctype html><html lang="vi"><meta charset="utf-8"><title>NT140 · Đối chiếu bằng TShark</title>
<style>body{{max-width:1050px;margin:28px auto;padding:0 20px;background:#f0f5fa;color:#173450;font:19px/1.45 system-ui}}section{{background:#fff;padding:15px 24px;margin:16px 0;border-left:5px solid #08766c}}h1{{margin-bottom:0}}h2{{margin:0 0 10px}}p{{margin:8px 0}}code{{overflow-wrap:anywhere;font-size:15px}}td,th{{padding:8px 13px;text-align:left;border-bottom:1px solid #bacbd7}}table{{width:100%;border-collapse:collapse}}strong{{color:#086b63}}</style>
<h1>Đối chiếu PCAP bằng TShark</h1><p>{html.escape(data['version'])} · Đọc ngoại tuyến</p>
<section><h2>D03B08 · frame 19</h2><p><code>{data['frame_source']}</code></p>
<p>Bộ lọc <code>{data['frame_filter']}</code></p><table>{table}</table>
<p><strong>188 byte</strong> toàn frame và <strong>122 byte</strong> tải TCP.</p>
<p>SHA-256 <code>{data['frame_sha256']}</code></p></section>
<section><h2>Phiên ECHO lịch sử · close-check</h2><p><code>{data['close_source']}</code></p>
<p>Bộ lọc <code>{data['close_filter']}</code></p>
<p><strong>{data['frames']} frame</strong> phù hợp bộ lọc · {data['fin']} FIN · {data['rst']} RST.</p>
<p>SHA-256 <code>{data['close_sha256']}</code></p></section></html>'''
(PROOF/"H14-tshark.html").write_text(page, encoding="utf-8")
print(json.dumps(data, indent=2))

