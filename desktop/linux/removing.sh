#!/bin/sh
# Before the desktop app's package is removed (not on an upgrade: dpkg says
# "upgrade", rpm says how many versions stay). Networks stay connected.
case "$1" in
    upgrade | 1) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl disable --now weft-service.service || true
fi
