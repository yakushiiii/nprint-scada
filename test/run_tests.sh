#!/bin/bash
# Run nprint on the synthetic captures and check the results.
NPRINT=./nprint

python3 make_test_pcap.py || exit 1

echo "=== TEST 1: untagged GOOSE/SV/IPv4/ARP ==="
$NPRINT -e -p 250 -P goose_test.pcap -W test_out.csv 2> test_err.txt
echo "lines: $(wc -l < test_out.csv)   expect 10 (header + 5 GOOSE + 2 SV + 2 IPv4; ARP dropped)"
echo "first column (index):"
cut -d, -f1 test_out.csv | tail -n +2 | sort | uniq -c
python3 check_goose.py goose_test.pcap test_out.csv

echo
echo "=== TEST 2: VLAN-tagged GOOSE ==="
$NPRINT -e -p 250 -P goose_vlan.pcap -W vlan_out.csv 2> vlan_err.txt
echo "lines: $(wc -l < vlan_out.csv)   expect 4 (header + 3 GOOSE rows)"
echo "first column (index):"
cut -d, -f1 vlan_out.csv | tail -n +2 | sort | uniq -c
echo "(check_goose.py is not VLAN-aware, so it is not run for this file)"

echo
echo "=== stderr from test 1 ==="
cat test_err.txt