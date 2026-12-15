#!/usr/bin/env python3
"""Write one synthetic pcap per protocol into protocol_tests/."""
import os, struct

OUT = 'protocol_tests'
SRC = '00:1b:0c:00:aa:01'
DST = '00:1b:0c:00:aa:02'

def mac(s):
    return bytes.fromhex(s.replace(':', ''))

def write_pcap(name, frames):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + '.pcap'), 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack('<IIII', 1000 + i, 0, len(fr), len(fr)))
            f.write(fr)

def eth(etype, body):
    return mac(DST) + mac(SRC) + struct.pack('>H', etype) + body

def ipv4(proto, l4):
    hdr = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0,
                      bytes([192, 168, 1, 10]), bytes([10, 0, 0, 1]))
    return eth(0x0800, hdr + l4)

def ipv6(nh, l4):
    addr = lambda last: bytes([0xfe, 0x80] + [0] * 13 + [last])
    hdr = struct.pack('>IHBB', 0x60000000, len(l4), nh, 64) + addr(1) + addr(2)
    return eth(0x86DD, hdr + l4)

def tcp(dport, data):
    return struct.pack('>HHIIBBHHH', 40000, dport, 1, 0, 5 << 4, 0x18, 8192, 0, 0) + data

def udp(dport, data):
    return struct.pack('>HHHH', 50000, dport, 8 + len(data), 0) + data

def icmp(seq):
    return struct.pack('>BBHHH', 8, 0, 0, 1, seq) + b'PING' + bytes([seq]) * 4

def iec104_u(ctl):
    # APCI: start byte 0x68, length 4, then a 4-byte control field (U-format)
    return bytes([0x68, 0x04, ctl, 0, 0, 0])

def c37118(soc):
    # Data frame: sync 0xAA01, frame size 16, idcode, SOC, FRACSEC, CRC
    return struct.pack('>HHHII', 0xAA01, 16, 1, soc, 0) + b'\x00\x00'

def goose(appid, seq, etype=0x88B8):
    pdu = bytes([0x61, 0x1e]) + bytes([seq]) * 30
    body = struct.pack('>HHHH', appid, 8 + len(pdu), 0, 0) + pdu
    return eth(etype, body)

def main():
    S = {}
    S['icmp']     = [ipv4(1, icmp(i)) for i in range(4)]
    S['udp4']     = [ipv4(17, udp(5000, b'UDPDATA' + bytes([i]))) for i in range(3)]
    S['tcp4']     = [ipv4(6, tcp(80, b'HTTP-TEST' + bytes([i]))) for i in range(3)]
    S['ipv6_udp'] = [ipv6(17, udp(5000, b'V6UDP' + bytes([i]))) for i in range(3)]
    S['ipv6_tcp'] = [ipv6(6, tcp(80, b'V6TCP' + bytes([i]))) for i in range(3)]
    S['iec104']   = [ipv4(6, tcp(2404, iec104_u(c))) for c in (0x07, 0x0B, 0x13, 0x43)]
    S['c37118']   = [ipv4(17, udp(4712, c37118(1000 + i))) for i in range(4)]
    S['goose']    = [goose(0x0001 + i, i) for i in range(3)]
    S['sv']       = [goose(0x4000 + i, i, etype=0x88BA) for i in range(3)]
    S['dropped']  = [eth(0x0806, bytes(28)), eth(0x88CC, bytes(20))]  # ARP, LLDP

    kept = ['icmp', 'udp4', 'tcp4', 'ipv6_udp', 'ipv6_tcp',
            'iec104', 'c37118', 'goose', 'sv']
    S['mixed'] = [f for n in kept for f in S[n]] + S['dropped']

    for name, frames in S.items():
        write_pcap(name, frames)

    # Edge cases: nprint must not crash on these
    write_pcap('edge_truncated', [b'\x00' * 10, eth(0x0800, bytes(5)), goose(0x0001, 0)])
    write_pcap('edge_empty', [])

    print('wrote %d captures to %s/' % (len(S) + 2, OUT))

if __name__ == '__main__':
    main()