#!/usr/bin/env python3
"""Check nprint CSV output against the packets it was built from.

Usage: python3 check_protocols.py capture.pcap out.csv [more pairs...]

For each packet nprint should keep, the matching row must:
  - have the source address (IPv4 or MAC) in its index column,
  - be filled in exactly the column groups for the layers present,
  - hold the packet's payload bytes in the payload columns.
Packets nprint should drop must produce no row.
"""
import csv, struct, sys
from check_goose import read_packets

KEEP_ETHERTYPES = {0x88B8, 0x88BA}   # GOOSE, SV
KEEP_IPV4 = {1, 6, 17}               # ICMP, TCP, UDP
KEEP_IPV6 = {6, 17}                  # TCP, UDP (ICMPv6 not handled)
LAYERS = ('eth', 'ipv4', 'ipv6', 'tcp', 'udp', 'icmp')

def l4(proto, data):
    if proto == 6:
        return 'tcp', data[(data[12] >> 4) * 4:]
    if proto == 17:
        return 'udp', data[8:]
    return 'icmp', data[8:]

def describe(p):
    if len(p) < 14:
        return None
    et = struct.unpack('>H', p[12:14])[0]
    if et in KEEP_ETHERTYPES:
        return p[6:12].hex(':'), {'eth'}, p[14:]
    if et == 0x0800 and len(p) >= 34 and p[14] >> 4 == 4:
        proto = p[23]
        if proto not in KEEP_IPV4:
            return None
        ihl = (p[14] & 0xF) * 4
        total = struct.unpack('>H', p[16:18])[0]
        name, pay = l4(proto, p[14 + ihl:14 + total])
        return '.'.join(map(str, p[26:30])), {'eth', 'ipv4', name}, pay
    if et == 0x86DD and len(p) >= 54:
        nh = p[20]
        if nh not in KEEP_IPV6:
            return None
        plen = struct.unpack('>H', p[18:20])[0]
        name, pay = l4(nh, p[54:54 + plen])
        return None, {'eth', 'ipv6', name}, pay
    return None

def check(pcap, out):
    kept = [d for d in map(describe, read_packets(pcap)) if d]
    with open(out) as f:
        rd = csv.reader(f)
        hdr = next(rd)
        rows = list(rd)

    groups = {}
    for i, h in enumerate(hdr):
        groups.setdefault(h.split('_')[0], []).append(i)
    pcols = groups.get('payload', [])
    fails = []

    if len(rows) != len(kept):
        fails.append('row count %d, expected %d' % (len(rows), len(kept)))
    widths = {len(r) for r in rows} | {len(hdr)}
    if len(widths) > 1:
        fails.append('ragged rows, widths %s' % sorted(widths))

    for n, (r, (index, layers, pay)) in enumerate(zip(rows, kept)):
        if index is not None and r[0].lower() != index.lower():
            fails.append('row %d: index %s, expected %s' % (n, r[0], index))
        for name in LAYERS:
            cols = groups.get(name, [])
            filled = any(int(r[i]) != -1 for i in cols)
            if name in layers and not filled:
                fails.append('row %d: %s blank but layer present' % (n, name))
            if name not in layers and filled:
                fails.append('row %d: %s filled but layer absent' % (n, name))

        bits = [int(r[i]) for i in pcols]
        first_neg = next((k for k, b in enumerate(bits) if b == -1), len(bits))
        if any(b != -1 for b in bits[first_neg:]):
            fails.append('row %d: data after -1 padding' % n)
        got = bytes(int(''.join(map(str, bits[k:k + 8])), 2)
                    for k in range(0, first_neg - first_neg % 8, 8))
        if got != pay[:len(pcols) // 8]:
            fails.append('row %d: payload bytes differ' % n)

    label = {}
    for _, layers, _ in kept:
        key = '+'.join(sorted(layers - {'eth'})) or 'L2'
        label[key] = label.get(key, 0) + 1
    print('%s  %s  rows=%d  expected=%d  %s' % (
        'FAIL' if fails else 'PASS', pcap, len(rows), len(kept), label))
    for msg in fails[:5]:
        print('      ' + msg)
    if len(fails) > 5:
        print('      ... %d more' % (len(fails) - 5))
    return 1 if fails else 0

if __name__ == '__main__':
    args = sys.argv[1:]
    if len(args) < 2 or len(args) % 2:
        sys.exit(__doc__)
    bad = sum(check(p, o) for p, o in zip(args[::2], args[1::2]))
    print('\nALL FILES PASSED' if not bad else '\n%d FILE(S) FAILED' % bad)
    sys.exit(1 if bad else 0)