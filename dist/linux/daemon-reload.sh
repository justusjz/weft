#!/bin/sh
# After the .deb or .rpm installs, upgrades or removes weft@.service (see
# nfpm.yaml): let systemd see the change. Nodes that are running keep
# running the old binary until they are restarted
# (systemctl restart weft@<network>): an upgrade doesn't interrupt them.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
