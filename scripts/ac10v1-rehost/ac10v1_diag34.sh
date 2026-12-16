#!/bin/bash
R=/mnt/d/IoT/dataAnalysis/2-firmware-data/tenda-patch-targets/extracted-expansion-batch2/42_AC10/binwalk/_US_AC10V1.0RTL_V15.03.06.23_multi_TD01.bin.extracted/squashfs-root-0
H=$R/bin/httpd
python3 - <<'PY'
import subprocess,re
H='/mnt/d/IoT/dataAnalysis/2-firmware-data/tenda-patch-targets/extracted-expansion-batch2/42_AC10/binwalk/_US_AC10V1.0RTL_V15.03.06.23_multi_TD01.bin.extracted/squashfs-root-0/bin/httpd'
gp=0x437fa0+0x10de90
out=subprocess.run(['readelf','-rW',H],capture_output=True,text=True).stdout
rel={}
for line in out.splitlines():
    m=re.match(r'^([0-9a-f]{8})\s+(\S+)\s+(\S+)',line)
    if m: rel[int(m.group(1),16)]=line.strip()
for name,off in (('memset',-28100),('strlen',-28968),('printf',-28876),('GetString',-28776),('decode?',-31656),('printf2',-28424),('strcmp',-28084)):
    a=gp+off
    print(name, hex(a), rel.get(a,'(none)'))
PY
echo "== also check what symbol is at GOT via objdump -R"
mipsel-linux-gnu-objdump -R $H | grep -i -E '53e288|53e930' | head
