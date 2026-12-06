#!/bin/sh
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
/bin/mount -t proc proc /proc 2>/dev/null || true
/bin/mount -t sysfs sysfs /sys 2>/dev/null || true
/bin/mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/chown -R 0:0 /etc/systemd/system /opt/dim /state /packages
/bin/echo R1020_GUEST_INITIAL_PID1_HANDOFF_TO_REAL_SYSTEMD
exec /usr/lib/systemd/systemd --system --unit=dim-r1020.target
