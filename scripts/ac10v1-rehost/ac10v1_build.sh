#!/bin/bash
# Build an AC10 V1.0 (15.03.06.23) rehost image: IID 36 (AC9 V3) image as the FirmAE-helper base,
# vendor tree replaced by the AC10 squashfs-root.
set -u
T=/home/lumu/tmp/ac10v1-probe; mkdir -p $T
R=/mnt/d/IoT/dataAnalysis/2-firmware-data/tenda-patch-targets/extracted-expansion-batch2/42_AC10/binwalk/_US_AC10V1.0RTL_V15.03.06.23_multi_TD01.bin.extracted/squashfs-root-0
cd /home/lumu/tools/FirmAE
[ -s $T/base36.raw ] || cp --reflink=auto scratch/36/image.raw $T/base36.raw
OUT=$T/build; rm -rf $OUT; mkdir -p $OUT $OUT/mnt
cp --reflink=auto $T/base36.raw $OUT/image.raw
LOOP=$(losetup -Pf --show $OUT/image.raw)
echo "LOOP=$LOOP"
for i in 1 2 3 4 5; do [ -b ${LOOP}p1 ] && break; sleep 1; done
mount ${LOOP}p1 $OUT/mnt
for d in $OUT/mnt/*; do
  n=$(basename $d)
  case "$n" in firmadyne|lost+found) ;; *) rm -rf "$d" ;; esac
done
cp -a $R/. $OUT/mnt/
mkdir -p $OUT/mnt/var/run $OUT/mnt/var/lock
echo "== after inject"; ls $OUT/mnt
sync; umount $OUT/mnt; losetup -d $LOOP
sha256sum $OUT/image.raw
