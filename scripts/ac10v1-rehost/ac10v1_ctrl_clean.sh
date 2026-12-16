#!/bin/bash
# Control group: repeat (login + legal-IP POST) until the handler provably runs (errCode in body).
T=/home/lumu/tmp/ac10v1-probe; U=http://127.0.0.1:18107
RES=$T/ctrl_clean.txt; : > $RES
PW=$(echo -n 12345678)
one(){ # field payload -> echoes RAN if errCode seen
  rm -f $T/cj.txt
  curl -s -m 12 -c $T/cj.txt -o /dev/null -d "username=admin&password=$PW" $U/login/Auth
  local BEFORE=$(stat -c %s $T/console.log)
  local args=(--data-urlencode "serverEn=1" --data-urlencode "mppe=0")
  if [ "$1" = startIp ]; then args+=(--data-urlencode "startIp=$2" --data-urlencode "endIp=192.168.0.200"); else args+=(--data-urlencode "startIp=192.168.0.100" --data-urlencode "endIp=$2"); fi
  curl -s -m 12 -b $T/cj.txt -o $T/r.txt "${args[@]}" $U/goform/SetPptpServerCfg
  sleep 3
  local NEW=$(tail -c +$((BEFORE+1)) $T/console.log)
  local fatal=$(echo "$NEW" | grep -a -c 'potentially unexpected fatal signal 11')
  local body=$(head -c 40 $T/r.txt | tr -d '\r\n\t')
  echo "fatal=$fatal body=[$body]"
}
trial(){ # label field payload
  local n=0 out=""
  while [ $n -lt 10 ]; do
    n=$((n+1)); out=$(one "$2" "$3")
    echo "$out" | grep -q 'errCode' && break
    echo "$out" | grep -q 'fatal=[1-9]' && break
  done
  echo "$1 tries=$n $out" | tee -a $RES
}
for i in 1 2 3; do trial "CONTROL_STARTIP_$i" startIp 192.168.0.100; done
for i in 1 2 3; do trial "CONTROL_ENDIP_$i" endIp 192.168.0.200; done
A300=$(printf 'A%.0s' $(seq 1 300))
trial "SHORT300_STARTIP" startIp "$A300"
echo "== DONE"
