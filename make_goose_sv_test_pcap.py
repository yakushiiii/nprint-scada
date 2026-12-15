#!/usr/bin/env python3
"""Generate small synthetic captures with known contents.

goose_test.pcap : 5 GOOSE, 2 SV, 2 IPv4/TCP, 1 ARP  (10 packets)
goose_vlan.pcap : 3 VLAN-tagged GOOSE               (3 packets)
"""
import struct

DST_GOOSE = '01:0c:cd:01:00:01'
DST_SV = '01:0c:cd:04:00:01'

def mac(s):
    return bytes.fromhex(s.replace(':', ''))

def write_pcap(path, frames):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack('<IIII', 1000 + i, 0, len(fr), len(fr)))
            f.write(fr)

def goose_body(appid, seq):
    # APPID, Length (includes this 8-byte header), Reserved1, Reserved2, then PDU
    pdu = bytes([0x61, 0x1e]) + bytes([seq]) * 30
    return struct.pack('>HHHH', appid, 8 + len(pdu), 0, 0) + pdu

def goose_frame(src, seq):
    return mac(DST_GOOSE) + mac(src) + b'\x88\xb8' + goose_body(0x0001 + seq, seq)

def goose_vlan_frame(src, seq):
    return (mac(DST_GOOSE) + mac(src) + b'\x81\x00' + struct.pack('>H', 0x8001)
            + b'\x88\xb8' + goose_body(0x0100 + seq, seq))

def sv_frame(src, seq):
    return mac(DST_SV) + mac(src) + b'\x88\xba' + goose_body(0x4000 + seq, seq)

def ipv4_tcp_frame(src, seq):
    data = b'MODBUS-TEST-' + bytes([seq]) * 8
    tcp = struct.pack('>HHIIBBHHH', 40000 + seq, 502, 1000 + seq, 0,
                      5 << 4, 0x18, 8192, 0, 0) + data
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     bytes([192, 168, 1, 10 + seq]), bytes([10, 0, 0, 1]))
    return mac('ff:ff:ff:ff:ff:ff') + mac('00:11:22:33:44:55') + b'\x08\x00' + ip + tcp

def arp_frame(src, seq):
    arp = struct.pack('>HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, mac(src),
                      bytes([192, 168, 1, 20 + seq]), b'\x00' * 6,
                      bytes([192, 168, 1, 1]))
    return mac('ff:ff:ff:ff:ff:ff') + mac(src) + b'\x08\x06' + arp

def main():
    src_goose = ['00:1b:0c:00:00:%02x' % i for i in range(1, 6)]
    frames = []
    for i, s in enumerate(src_goose):
        frames.append(goose_frame(s, i))
    for i in range(2):
        frames.append(sv_frame('00:1b:0c:00:01:%02x' % (i + 1), i))
    for i in range(2):
        frames.append(ipv4_tcp_frame('00:1b:0c:00:02:%02x' % (i + 1), i))
    frames.append(arp_frame('00:1b:0c:00:03:01', 0))
    write_pcap('goose_test.pcap', frames)

    vlan = [goose_vlan_frame('00:1b:0c:00:04:%02x' % (i + 1), i) for i in range(3)]
    write_pcap('goose_vlan.pcap', vlan)

    print('wrote goose_test.pcap (10 packets) and goose_vlan.pcap (3 packets)')

if __name__ == '__main__':
    main()