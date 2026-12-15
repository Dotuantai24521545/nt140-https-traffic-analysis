"""Offline metadata extractor for the three NT140 Ethernet IPv4 captures."""
import argparse
import csv
import hashlib
import json
import socket
import struct
from pathlib import Path

def frames(raw):
    pcap_magic = {bytes.fromhex('d4c3b2a1'):('<',1e-6),bytes.fromhex('a1b2c3d4'):('>',1e-6),bytes.fromhex('4d3cb2a1'):('<',1e-9),bytes.fromhex('a1b23c4d'):('>',1e-9)}
    if raw[:4] in pcap_magic:
        endian, unit = pcap_magic[raw[:4]]
        if struct.unpack_from(endian+'I',raw,20)[0] != 1:
            raise ValueError('Expected Ethernet PCAP')
        pos = 24
        while pos < len(raw):
            sec, fraction, cap, wire = struct.unpack_from(endian+'4I',raw,pos)
            pos += 16
            if pos+cap > len(raw):
                raise ValueError('Truncated packet')
            yield sec+fraction*unit, cap, wire, raw[pos:pos+cap]
            pos += cap
        return
    pos, endian, interfaces = 0, '<', []
    while pos < len(raw):
        if raw[pos:pos+4]==bytes.fromhex('0a0d0d0a'):
            endian = '<' if raw[pos+8:pos+12]==bytes.fromhex('4d3c2b1a') else '>'
            interfaces = []
        typ, length = struct.unpack_from(endian+'2I',raw,pos)
        if length<12 or pos+length>len(raw) or struct.unpack_from(endian+'I',raw,pos+length-4)[0]!=length:
            raise ValueError('Invalid PCAPNG block')
        if typ==1:
            link = struct.unpack_from(endian+'H',raw,pos+8)[0]
            unit, off = 1e-6, pos+16
            while off+4<=pos+length-4:
                kind, count = struct.unpack_from(endian+'2H',raw,off)
                off += 4
                if not kind:
                    break
                if kind==9 and count==1:
                    value=raw[off]
                    unit = 2**(-(value&127)) if value&128 else 10**(-value)
                off += (count+3)&~3
            interfaces.append((link,unit))
        if typ==6:
            iface, high, low, cap, wire = struct.unpack_from(endian+'5I',raw,pos+8)
            link,unit=interfaces[iface]
            if link!=1 or pos+28+cap>pos+length-4:
                raise ValueError('Unsupported or truncated PCAPNG frame')
            yield ((high<<32)|low)*unit, cap, wire, raw[pos+28:pos+28+cap]
        pos += length

def extract(path, include_epoch=False):
    raw=path.read_bytes()
    packets=[]
    total=truncated=0
    baseline=None
    for timestamp,cap,wire,data in frames(raw):
        total+=1
        truncated+=cap<wire
        if len(data)<54 or data[12:14]!=b'\x08\x00' or data[23]!=6:
            continue
        start=14+4*(data[14]&15)
        if len(data)<start+20 or struct.unpack_from('!H',data,20)[0]&0x1fff:
            continue
        sp,dp=struct.unpack_from('!2H',data,start)
        if 8443 not in (sp,dp):
            continue
        baseline=timestamp if baseline is None else baseline
        payload=max(0,struct.unpack_from('!H',data,16)[0]-(start-14)-4*(data[start+12]>>4))
        packets.append(dict(frame=total, time_s=timestamp-baseline, src=socket.inet_ntoa(data[26:30]), dst=socket.inet_ntoa(data[30:34]), src_port=sp, dst_port=dp, direction='to_8443' if dp==8443 else 'from_8443', frame_bytes=wire, tcp_payload_bytes=payload, syn=bool(data[start+13]&2), ack=bool(data[start+13]&16), fin=bool(data[start+13]&1), rst=bool(data[start+13]&4)))
        if include_epoch:
            packets[-1]['epoch'] = timestamp
    flows={(p['src'],p['src_port'],p['dst'],p['dst_port']) if p['dst_port']==8443 else (p['dst'],p['dst_port'],p['src'],p['src_port']) for p in packets}
    return packets, dict(file=path.name,sha256=hashlib.sha256(raw).hexdigest(),frames=total,truncated=truncated,tcp8443=len(packets),duration_s=packets[-1]['time_s'] if packets else None,fin=sum(p['fin'] for p in packets),rst=sum(p['rst'] for p in packets),syn=sum(p['syn'] and not p['ack'] for p in packets),syn_ack=sum(p['syn'] and p['ack'] for p in packets),payload_frames=sum(p['tcp_payload_bytes']>0 for p in packets),frame_min=min((p['frame_bytes'] for p in packets),default=None),frame_max=max((p['frame_bytes'] for p in packets),default=None),to_server_frame_bytes=sum(p['frame_bytes'] for p in packets if p['direction']=='to_8443'),from_server_frame_bytes=sum(p['frame_bytes'] for p in packets if p['direction']=='from_8443'),flows=sorted(flows))

def write_table(path, rows):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        if rows:
            writer=csv.DictWriter(f,fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('captures',nargs='+',type=Path)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    summary=[]
    for path in args.captures:
        rows,result=extract(path)
        write_table(args.output/f'{path.stem}.csv',rows)
        summary.append(result)
    (args.output/'pcap_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    write_table(args.output/'pcap_summary.csv',summary)
