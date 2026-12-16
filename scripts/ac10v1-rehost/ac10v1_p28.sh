#!/bin/bash
T=/home/lumu/tmp/ac10v1-probe; U=http://127.0.0.1:18107
try(){ rm -f $T/cj.txt; r=$(curl -s -m 12 -c $T/cj.txt -o /dev/null -w '%{redirect_url}' -d "username=admin&password=$1" $U/login/Auth); echo "pw=$1 -> $r | cookie=$(grep -v '^#' $T/cj.txt 2>/dev/null | awk '{print $6"="$7}' | tr '\n' ' ')"; }
try 12345678
try 25d55ad283aa400af464c76d713c07ad
echo "== cfm view"; bash /mnt/d/IoT/scripts/ac10v1-rehost/ac10v1_probe.sh "cfm get sys.userpass" | grep -a -E '^[0-9a-f]{32}$|^12345678$'
