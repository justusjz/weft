#!/bin/bash
# Build the macOS installer, assets/weft-desktop-<version>-macos.pkg: the app
# in /Applications, and weft, which the service runs as root, where only root
# can write (unlike /Applications, which the group admin can). Not signed:
# macOS only opens it after its quarantine attribute is removed
# (xattr -d com.apple.quarantine <file>).
#
#   package.sh <version> <weft> <weft-desktop>
set -euo pipefail
version=$1 weft=$(realpath "$2") desktop=$(realpath "$3")
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
app="$work/root/Applications/Weft.app/Contents"
installed="/Library/Application Support/Weft"
umask 022
mkdir -p "$app/MacOS" "$app/Resources" "$work/root$installed" "$work/scripts" assets
install -m755 "$weft" "$work/root$installed/weft"
ln -s "$installed/weft" "$app/MacOS/weft"
install -m755 "$desktop" "$app/MacOS/weft-desktop"
cp LICENSE desktop/assets/fonts/LICENSE.txt "$app/Resources/"
# the numbers alone, as Apple wants them
numbers=${version%%-*}
cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>dev.nefario.weft</string>
  <key>CFBundleName</key><string>Weft</string>
  <key>CFBundleDisplayName</key><string>Weft</string>
  <key>CFBundleExecutable</key><string>weft-desktop</string>
  <key>CFBundleIconFile</key><string>weft</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$numbers</string>
  <key>CFBundleVersion</key><string>$numbers</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
# the icon, drawn from the .svg by Quick Look
qlmanage -t -s 1024 -o "$work" desktop/linux/dev.nefario.weft.svg >/dev/null
mkdir "$work/weft.iconset"
for size in 16 32 128 256 512; do
    sips -z $size $size "$work/dev.nefario.weft.svg.png" \
        --out "$work/weft.iconset/icon_${size}x$size.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$work/dev.nefario.weft.svg.png" \
        --out "$work/weft.iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Resources/weft.icns" "$work/weft.iconset"
cat > "$work/scripts/postinstall" <<'SCRIPT'
#!/bin/sh
exec "/Library/Application Support/Weft/weft" service install
SCRIPT
chmod 755 "$work/scripts/postinstall"
# always there, not wherever another copy of the app is
pkgbuild --analyze --root "$work/root" "$work/components.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool false "$work/components.plist"
pkgbuild --root "$work/root" --component-plist "$work/components.plist" \
    --scripts "$work/scripts" --identifier dev.nefario.weft --version "$numbers" \
    --ownership recommended "assets/weft-desktop-$version-macos.pkg"
rm -r "$work"
