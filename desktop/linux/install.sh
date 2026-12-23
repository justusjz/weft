#!/bin/sh
# Install the desktop app from a build, without a package (as root; or into
# a directory for a package):
#
#   cargo build --release
#   cargo build --release --manifest-path desktop/Cargo.toml
#   sudo desktop/linux/install.sh [--no-weft] [<directory>]
#
# --no-weft: weft itself comes from its own package. Networks that are
# connected keep running the weft they started with.
set -eu
cd "$(dirname "$0")/../.."
weft=1
[ "${1:-}" != --no-weft ] || { weft=; shift; }
dir=${1:-}
[ -n "$dir" ] || [ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
if [ -n "$weft" ]; then
  install -Dm755 target/release/weft "$dir/usr/bin/weft"
  install -Dm644 dist/systemd/weft@.service -t "$dir/usr/lib/systemd/system/"
  install -dm700 "$dir/etc/weft" "$dir/var/lib/weft"
fi
install -Dm755 desktop/target/release/weft-desktop "$dir/usr/bin/weft-desktop"
install -Dm644 dist/systemd/weft-service.service -t "$dir/usr/lib/systemd/system/"
install -Dm644 dist/linux/dev.nefario.weft.policy -t "$dir/usr/share/polkit-1/actions/"
install -Dm644 desktop/linux/dev.nefario.weft.desktop -t "$dir/usr/share/applications/"
install -Dm644 desktop/linux/dev.nefario.weft.tray.desktop -t "$dir/etc/xdg/autostart/"
install -Dm644 desktop/linux/dev.nefario.weft.svg -t "$dir/usr/share/icons/hicolor/scalable/apps/"
if [ -z "$dir" ]; then
  desktop/linux/installed.sh
  # so that links and the icon work without logging in again
  ! command -v update-desktop-database >/dev/null || update-desktop-database -q || true
  ! command -v gtk-update-icon-cache >/dev/null ||
    gtk-update-icon-cache -qtf /usr/share/icons/hicolor || true
  echo "Installed. Start it with weft-desktop, or from the menu."
fi
