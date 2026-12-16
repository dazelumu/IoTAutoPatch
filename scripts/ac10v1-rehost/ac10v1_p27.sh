#!/bin/bash
P=/mnt/d/IoT/scripts/ac10v1-rehost/ac10v1_probe.sh
bash $P "cfm get sys.userpass 2>&1; echo RC=\$?" "cfm get sys.baseuserpass 2>&1; echo RC=\$?" "ls /bin/cfm /sbin/cfm 2>&1" "/firmadyne/busybox grep -a -E 'userpass|baseuserpass' /webroot/apmib.cfg" "/firmadyne/busybox grep -a -E 'userpass|baseuserpass' /webroot_ro/apmib.cfg" | grep -a -v -E 'GetPortLink|check_phy_link|modprobe|Bad_Sig|init_core|^$' | tail -20
