#!/bin/bash
# POST header matrix: one login, then try different header combos with the same cookie.
T=/home/lumu/tmp/ac10v1-probe; U=http://127.0.0.1:18107
PW=$(echo -n 12345678)
rm -f $T/cj.txt
curl -s -m 12 -c $T/cj.txt -o /dev/null -d "username=admin&password=$PW" $U/login/Auth
CK=$(grep password $T/cj.txt | awk '{print $7}')
echo "cookie=$CK"
BODY='serverEn=1&startIp=192.168.0.100&endIp=192.168.0.200&mppe=0'
t(){ local label=$1; shift; local out=$(curl -s -m 12 -H "Cookie: password=$CK" "$@" -d "$BODY" $U/goform/SetPptpServerCfg | head -c 60 | tr -d '\r\n\t'); echo "$label -> $out"; }
t plain
t referer_ip -H 'Referer: http://192.168.0.1/main.html'
t referer_host -H "Referer: http://127.0.0.1:18107/main.html"
t xhr -H 'X-Requested-With: XMLHttpRequest' -H 'Referer: http://192.168.0.1/main.html'
t origin -H 'Origin: http://192.168.0.1' -H 'Referer: http://192.168.0.1/main.html'
t ua -H 'User-Agent: Mozilla/5.0' -H 'Referer: http://192.168.0.1/main.html' -H 'X-Requested-With: XMLHttpRequest'
echo "== GET with cookie"
curl -s -m 8 -H "Cookie: password=$CK" $U/goform/GetPptpServerCfg | head -c 80; echo
