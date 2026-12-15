#!/usr/bin/env python3
"""Check nprint output against the raw capture for GOOSE frames.

Usage:  python3 check_goose_output.py capture.pcapng nprint_out.csv

Run nprint with -e and -p N (any N) so the Ethernet and payload columns exist.
Works on both the GOOSE-only output (-f "ether proto 0x88b8") and the full output.
"""
import csv, struct, sys

def read_packets(path):
    d = open(path, 'rb').read(); pk = []
    if d[:4] == b'\x0a\x0d\x0d\x0a':                        # pcapng
        off = 0
        while off < len(d):
            t, l = struct.unpack_from('<II', d, off); body = d[off + 8:off + l - 4]
            if t == 6:
                cap = struct.unpack_from('<I', body, 12)[0]; pk.append(body[20:20 + cap])
            elif t == 3:
                pk.append(body[4:])
            off += l
    elif d[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):  # pcap, little-endian
        off = 24
        while off + 16 <= len(d):
            cap = struct.unpack_from('<I', d, off + 8)[0]; pk.append(d[off + 16:off + 16 + cap]); off += 16 + cap
    else:
        sys.exit('unsupported capture format')
    return pk

def bits_to_int(bits):
    return int(''.join(str(b) for b in bits), 2)

def main(pcap, out):
    fails = []
    def check(name, ok, detail=''):
        print(('PASS  ' if ok else 'FAIL  ') + name + (('  -> ' + detail) if detail and not ok else ''))
        if not ok: fails.append(name)

    raw = [p for p in read_packets(pcap) if len(p) > 14]
    goose_raw = [p for p in raw if struct.unpack('>H', p[12:14])[0] == 0x88B8]

    with open(out) as f:
        hdr = next(csv.reader(f))
    rows = []
    with open(out) as f:
        rd = csv.reader(f); next(rd)
        for r in rd: rows.append([r[0]] + [int(x) for x in r[1:]])

    et = [i for i, h in enumerate(hdr) if h.startswith('eth_ethertype_')]
    pl = [i for i, h in enumerate(hdr) if h.startswith('payload_bit_')]
    if not et or not pl:
        sys.exit('Need Ethernet and payload columns: run nprint with -e and -p N')
    P = len(pl) // 8
    print('rows: %d   payload window: %d bytes   index column: %s\n' % (len(rows), P, hdr[0]))

    labelled = []
    for r in rows:
        t = bits_to_int(r[i] for i in et)
        labelled.append({0x88B8: 'GOOSE', 0x0800: 'IPv4', 0x86DD: 'IPv6'}.get(t, '0x%04x' % t))
    counts = {k: labelled.count(k) for k in sorted(set(labelled))}
    print('labels from the EtherType columns:', counts, '\n')

    check('every GOOSE frame in the capture produced a row', labelled.count('GOOSE') == len(goose_raw),
          'capture has %d, output has %d' % (len(goose_raw), labelled.count('GOOSE')))

    grows = [r for r, l in zip(rows, labelled) if l == 'GOOSE']
    ok_idx = ok_pay = ok_tail = ok_hdr = True; bad = []
    for n, (r, p) in enumerate(zip(grows, goose_raw)):
        if r[0].lower() != p[6:12].hex(':'):
            ok_idx = False; bad.append('row %d index %s != src MAC %s' % (n, r[0], p[6:12].hex(':')))
        pay = [r[i] for i in pl]
        real = [b for b in pay if b != -1]
        first_neg = next((k for k, b in enumerate(pay) if b == -1), len(pay))
        if any(b != -1 for b in pay[first_neg:]):
            ok_tail = False; bad.append('row %d has real bits after -1 padding' % n)
        got = bytes(bits_to_int(pay[k:k + 8]) for k in range(0, first_neg - first_neg % 8, 8))
        want = p[14:14 + P]
        if got != want:
            ok_pay = False; bad.append('row %d payload differs from the capture (%d vs %d bytes)' % (n, len(got), len(want)))
        if len(want) >= 8 and got[:8] != want[:8]:
            ok_hdr = False
    check('index column is the frame\'s source MAC', ok_idx)
    check('payload bytes equal the raw frame bytes after the Ethernet header', ok_pay)
    check('APPID, Length and Reserved fields (first 8 payload bytes) intact', ok_hdr)
    check('-1 padding only at the end of each payload', ok_tail)
    for b in bad[:5]: print('      ' + b)

    non = [l for l in labelled if l != 'GOOSE']
    if non:
        print('\nnote: %d non-GOOSE rows present (%s). Expected for an unfiltered run.' % (len(non), ', '.join(sorted(set(non)))))
    print('\n%s' % ('ALL CHECKS PASSED' if not fails else 'FAILED: ' + '; '.join(fails)))
    sys.exit(1 if fails else 0)

if __name__ == '__main__':
    if len(sys.argv) != 3: sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])