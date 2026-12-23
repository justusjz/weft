#!/bin/sh
# The desktop app's packages in a container with systemd: they install with
# weft-vpn's, the service runs, and stops when they're removed. In Debian
# with the .deb, in Fedora with the .rpm. Needs podman and a network.
#
#   scripts/e2e/desktop-package.sh <directory with the four packages>
set -eu
ASSETS=$(realpath "$1")
HERE=$(dirname "$(realpath "$0")")
C=
trap '[ -z "$C" ] || podman kill "$C" >/dev/null' EXIT

check() { # image, install, remove
  C=$(podman run -d --rm --systemd=always --privileged -v "$ASSETS:/assets:ro" -v "$HERE:/e2e:ro" "$1")
  inside() { podman exec "$C" sh -ec "$1"; }
  for _ in $(seq 50); do inside 'systemctl is-system-running --wait' >/dev/null 2>&1 && break; sleep 0.2; done
  inside "$2" >/dev/null
  inside 'for _ in $(seq 50); do [ -S /run/weft-service/service.sock ] && break; sleep 0.2; done
    systemctl is-enabled weft-service >/dev/null && systemctl is-active weft-service >/dev/null ||
      { journalctl -u weft-service; echo "FAIL: the service does not run"; exit 1; }
    systemd-analyze verify /usr/lib/systemd/system/weft-service.service
    python3 -I /e2e/service_request.py "{\"command\": \"networks\"}" "r[\"networks\"]"
    weft-desktop --version
    ldd /usr/bin/weft-desktop | grep "not found" && exit 1
    desktop-file-validate /usr/share/applications/dev.nefario.weft.desktop
    test -f /usr/share/polkit-1/actions/dev.nefario.weft.policy'
  inside "$3" >/dev/null
  inside '! systemctl is-active -q weft-service && [ ! -e /usr/bin/weft-desktop ]' ||
    { echo "FAIL: it is still there"; exit 1; }
  podman kill "$C" >/dev/null
  C=
}

podman build -q -t weft-package-deb - >/dev/null <<'IMAGE'
FROM docker.io/library/debian:12
RUN apt-get update -q && apt-get install -qy systemd systemd-sysv dbus python3 desktop-file-utils
CMD ["/sbin/init"]
IMAGE
check weft-package-deb \
  'apt-get install -qy /assets/weft-vpn_*.deb /assets/weft-vpn-desktop_*.deb' \
  'apt-get remove -qy weft-vpn-desktop'
echo "Debian: ok"
podman build -q -t weft-package-rpm - >/dev/null <<'IMAGE'
FROM docker.io/library/fedora:43
RUN dnf -y -q install systemd python3 desktop-file-utils && dnf clean all
CMD ["/sbin/init"]
IMAGE
check weft-package-rpm \
  'dnf -y -q install --nogpgcheck /assets/weft-vpn-[0-9]*.rpm /assets/weft-vpn-desktop-*.rpm' \
  'dnf -y -q remove weft-vpn-desktop'
echo "Fedora: ok"
