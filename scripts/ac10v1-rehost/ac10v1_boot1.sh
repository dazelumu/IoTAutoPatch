#!/bin/bash
set -u
T=/home/lumu/tmp/ac10v1-probe
R=/mnt/d/IoT/dataAnalysis/2-firmware-data/tenda-patch-targets/extracted-expansion-batch2/42_AC10/binwalk/_US_AC10V1.0RTL_V15.03.06.23_multi_TD01.bin.extracted/squashfs-root-0
S=/mnt/d/IoT/scripts/ac10v1-rehost
cd /home/lumu/tools/FirmAE && source ./firmae.config
PORT=18107
pkill -f 'ac10v1-probe' 2>/dev/null; sleep 2
[ -s $T/build/image.raw ] || { echo "run ac10v1_build.sh first"; exit 1; }
OUT=$T/boot1; rm -rf $OUT; mkdir -p $OUT
cp --reflink=auto $T/build/image.raw $OUT/image.raw
dd if=$OUT/image.raw of=$OUT/part.ext4 bs=512 skip=2048 conv=sparse status=none
P=$OUT/part.ext4
debugfs -R "dump /webroot_ro/default.cfg $OUT/default.cfg.orig" $P >/dev/null 2>&1
debugfs -R "dump /bin/httpd $OUT/httpd.stock" $P >/dev/null 2>&1
sed -e "s#^sys.userpass=.*#sys.userpass=12345678#" $OUT/default.cfg.orig > $OUT/default.cfg
cp $R/lib/libcommon.so $OUT/libcommon.so.mod
cp $R/lib/libCfm.so $OUT/libCfm.so.mod
cp $R/bin/cfmd $OUT/cfmd.mod
python3 - <<PY
p='$OUT/libcommon.so.mod'; d=bytearray(open(p,'rb').read())
assert d[0xd654:0xd658]==bytes.fromhex('03001c3c'), d[0xd654:0xd658].hex()
d[0xd654:0xd65c]=bytes.fromhex('04000224'+'0800e003')
assert d[0x13bb0:0x13bb4]==bytes.fromhex('03001c3c'), d[0x13bb0:0x13bb4].hex()
d[0x13bb0:0x13bb8]=bytes.fromhex('01000224'+'0800e003')
open(p,'wb').write(d)
p='$OUT/libCfm.so.mod'; d=bytearray(open(p,'rb').read())
d[0xcf04:0xcf0c]=bytes.fromhex('00000224'+'0800e003')
open(p,'wb').write(d)
p='$OUT/cfmd.mod'; d=bytearray(open(p,'rb').read())
assert d[0xb0fc:0xb100]==bytes.fromhex('01001c3c'), d[0xb0fc:0xb100].hex()
d[0xb0fc:0xb104]=bytes.fromhex('00000224'+'0800e003')
open(p,'wb').write(d)
print("libs patched")
PY
cat > $OUT/ac10v1net.sh <<'EOS'
#!/firmadyne/sh
B=/firmadyne/busybox
i=0; while [ $i -lt 30 ]; do $B ifconfig eth0 >/dev/null 2>&1 && break; $B sleep 1; i=$((i+1)); done
$B brctl addbr br0 2>/dev/null
$B brctl addif br0 eth0 2>/dev/null
$B ifconfig eth0 0.0.0.0 up 2>/dev/null
$B ifconfig br0 192.168.0.1 netmask 255.255.255.0 up
$B route add -host 10.0.2.2 dev br0 2>/dev/null
while true; do
  $B ifconfig br0 | $B grep -q '192.168.0.1' || { echo AC10V1_NET_REPIN; $B ifconfig br0 192.168.0.1 netmask 255.255.255.0; }
  $B route -n | $B grep -q '10.0.2.2' || $B route add -host 10.0.2.2 dev br0 2>/dev/null
  $B sleep 1
done
EOS
printf '#!/bin/sh\nexec /firmadyne/busybox sleep 36000\n' > $OUT/dhttpd.neutral
printf '#!/bin/sh\nexec /firmadyne/busybox sleep 36000\n' > $OUT/netctrl.neutral
cat > $OUT/rcS.mod <<'EOS'
#! /bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin/
export PATH
echo AC10V1_MIN_RCS_START
mount -t ramfs none /var/
mkdir -p /var/etc /var/media /var/webroot /var/etc/iproute /var/run /var/ppp /dev/pts /sys /proc /tmp /etc/udhcpc
cp -rf /etc_ro/* /etc/
/firmadyne/busybox rm -f /webroot; mkdir -p /var/webroot; ln -sfn /var/webroot /webroot
cp -rf /webroot_ro/* /webroot/
/firmadyne/busybox mount -t proc proc /proc 2>/dev/null
/firmadyne/busybox mount -t sysfs sysfs /sys 2>/dev/null
/firmadyne/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || /firmadyne/busybox mount -t tmpfs tmpfs /dev 2>/dev/null
/firmadyne/busybox mknod /dev/null c 1 3 2>/dev/null; /firmadyne/busybox mknod /dev/console c 5 1 2>/dev/null
/firmadyne/busybox mknod /dev/ttyS0 c 4 64 2>/dev/null; /firmadyne/busybox mknod /dev/tty c 5 0 2>/dev/null
/firmadyne/busybox mknod /dev/ptmx c 5 2 2>/dev/null; /firmadyne/busybox mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null
/firmadyne/busybox ifconfig lo 127.0.0.1 up
i=0; while [ $i -lt 11 ]; do /firmadyne/busybox mknod /dev/mtd$i c 90 $((i*2)) 2>/dev/null; /firmadyne/busybox mknod /dev/mtdblock$i c 31 $i 2>/dev/null; i=$((i+1)); done
sh /etc_ro/ac10v1net.sh >/dev/null 2>&1 &
unset LD_PRELOAD
cfmd >/dev/null 2>&1 &
echo AC10V1_MIN_RCS_CFMD
(i=0; while [ $i -lt 60 ]; do [ -S /var/cfm_socket ] && break; /firmadyne/busybox sleep 1; i=$((i+1)); done; /firmadyne/busybox sleep 3; httpd >/dev/null 2>&1) &
echo AC10V1_MIN_RCS_DONE
EOS
cat > $OUT/inittab.mod <<'EOS'
::sysinit:/etc_ro/init.d/rcS
ttyS0::respawn:/bin/sh
::ctrlaltdel:/bin/umount -a -r
EOS
for src in rcS.mod:/etc_ro/init.d/rcS ac10v1net.sh:/etc_ro/ac10v1net.sh libCfm.so.mod:/lib/libCfm.so libcommon.so.mod:/lib/libcommon.so cfmd.mod:/bin/cfmd dhttpd.neutral:/bin/dhttpd netctrl.neutral:/bin/netctrl default.cfg:/webroot_ro/default.cfg inittab.mod:/etc_ro/inittab; do
  s=${src%%:*}; dst=${src#*:}
  debugfs -w -R "rm $dst" $P >/dev/null 2>&1
  debugfs -w -R "write $OUT/$s $dst" $P >/dev/null 2>&1
  debugfs -w -R "sif $dst mode 0100755" $P >/dev/null 2>&1
done
dd if=$P of=$OUT/image.raw bs=512 seek=2048 conv=notrunc status=none
rm -f $P
Q=$(get_qemu mipsel); M=$(get_qemu_machine mipsel); K=$(get_kernel mipsel false); D=$(get_qemu_disk mipsel)
rm -f $T/serial.sock $T/console.log $T/cmd.txt
setsid $Q -m 256 -M $M -kernel $K -drive if=ide,format=raw,file=$OUT/image.raw \
  -append "root=$D console=ttyS0 nandsim.parts=64,64,64,64,64,64,64,64,64,64 rdinit=/firmadyne/preInit.sh rw print-fatal-signals=1 FIRMAE_NET=false FIRMAE_NVRAM=false FIRMAE_KERNEL=false FIRMAE_ETC=false firmadyne.syscall=0" \
  -serial unix:$T/serial.sock,server,nowait -display none \
  -device e1000,netdev=net0 -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-192.168.0.1:80 \
  -monitor unix:$T/mon.sock,server,nowait < /dev/null > $T/qemu.log 2>&1 &
sleep 2
setsid python3 $S/ax9_seriald.py $T $T/serial.sock < /dev/null > $T/seriald.log 2>&1 &
for i in $(seq 1 20); do sleep 3; curl -s -m 3 -o /dev/null http://127.0.0.1:$PORT/ && break; done
curl -s -m 5 -o /dev/null -w 'httpd %{http_code}\n' http://127.0.0.1:$PORT/
echo "== identity check (expect md5 of sha 5c6330ab... httpd)"
bash $S/ac10v1_probe.sh "/firmadyne/busybox md5sum /bin/httpd" 2>/dev/null | grep -a -E '^[0-9a-f]{32}' | head -1
echo "expected md5: $(md5sum $OUT/httpd.stock | cut -c1-32)"
echo "== serial markers"; grep -a -E 'AC10V1_|Comm:|cfmd|fatal|segv|Segmentation' $T/console.log | grep -v -E 'firmadyne:' | tail -12
