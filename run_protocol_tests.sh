#!/bin/bash
# Build synthetic captures, run nprint with default flags, and check the output.
NPRINT=./nprint
OUT=protocol_tests
REAL=../scada-data/rw_capture_first_200.pcapng
fail=0

python3 make_protocol_tests.py || exit 1

pairs=()
for p in $OUT/*.pcap; do
  name=$(basename "$p" .pcap)
  case "$name" in edge_*) continue ;; esac
  $NPRINT -P "$p" -W "$OUT/$name.csv" 2> "$OUT/$name.err"
  if [ $? -ne 0 ]; then echo "ERROR  $name (see $OUT/$name.err)"; fail=1; fi
  pairs+=("$p" "$OUT/$name.csv")
done

$NPRINT -P "$REAL" -W "$OUT/real.csv" 2> "$OUT/real.err"
if [ $? -ne 0 ]; then echo "ERROR  real capture (see $OUT/real.err)"; fail=1; fi
pairs+=("$REAL" "$OUT/real.csv")

echo
echo "== edge cases (must not crash) =="
for p in $OUT/edge_*.pcap; do
  name=$(basename "$p" .pcap)
  $NPRINT -P "$p" -W "$OUT/$name.csv" 2> "$OUT/$name.err"
  rc=$?
  if [ $rc -ge 128 ]; then echo "CRASH  $name (signal $((rc - 128)))"; fail=1
  else echo "ok     $name (exit $rc)"; fi
done

echo
echo "== row checks =="
python3 check_protocols.py "${pairs[@]}" || fail=1
exit $fail