#!/bin/sh
# After the desktop app's package installs or upgrades: the service has to
# run for the app to work. Networks are units of their own (weft@<name>):
# a restart of the service doesn't interrupt them.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable weft-service.service || true
    systemctl restart weft-service.service || true
fi
