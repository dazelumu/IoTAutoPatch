#!/bin/bash
# usage: ac10v1_probe.sh "<cmd1>" "<cmd2>" ...
W=/home/lumu/tmp/ac10v1-probe
BEFORE=$(stat -c %s $W/console.log 2>/dev/null || echo 0)
MARK="PM$RANDOM$RANDOM"
for c in "$@"; do echo "$c" >> $W/cmd.txt; done
echo "echo ${MARK}_DONE" >> $W/cmd.txt
for i in $(seq 1 30); do sleep 1; tail -c +$((BEFORE+1)) $W/console.log | grep -q "${MARK}_DONE" && break; done
tail -c +$((BEFORE+1)) $W/console.log | grep -v -E '^\[ *[0-9.]+\] (firmadyne:|do_page_fault|epc =|ra  = 0|potentially|CPU:|task:|\$|Hi  |Lo  |Status|Cause|PrId|BadVA)'
