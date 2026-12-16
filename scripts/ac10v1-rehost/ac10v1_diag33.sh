#!/bin/bash
python3 - <<'PY'
d=open('/mnt/d/IoT/dataAnalysis/2-firmware-data/tenda-patch-targets/extracted-expansion-batch2/42_AC10/binwalk/_US_AC10V1.0RTL_V15.03.06.23_multi_TD01.bin.extracted/squashfs-root-0/bin/httpd','rb').read()
def cstr(v):
    o=v-0x400000; e=d.index(b'\x00',o); return d[o:e].decode('latin1')
for off in (30756,30764,30788,30800,30812,30820):
    print(off, hex(0x500000+off), repr(cstr(0x500000+off)))
PY
echo "== callers of check_password: search GOT-based indirect (la a0, check_password) - find the login handler by '/login/Auth' xref via gp-relative"
O=/home/lumu/tmp/ac10v1-probe
grep -n -E '0x50(69c8|7370)' $O/httpd_full.asm 2>/dev/null | head -5
echo "== find function that references string 0x5069c8 via lui/addiu pairs: lui v?,0x50 ; addiu ?,v?,-0x9638"
grep -n -B3 -A1 -E 'addiu\s+a[01],v[01],-27192|addiu\s+a[01],v[01],-27176' $O/httpd_full.asm 2>/dev/null | head -30
