#!/bin/sh
# The desktop app on a screen (Xvfb's) and a D-Bus, with its imitated
# service: the window opens, a second start hands its invite to it, and the
# icon in the panel has a menu that connects networks.
#
#   xvfb-run -a dbus-run-session -- scripts/e2e/desktop.sh <weft-desktop>
set -eu
APP=$(realpath "$1")
WORK=$(mktemp -d)
export XDG_RUNTIME_DIR="$WORK/run" HOME="$WORK/home"
mkdir -m700 "$XDG_RUNTIME_DIR" "$HOME"
WINDOW= TRAY=
trap 'kill $WINDOW $TRAY 2>/dev/null || true; rm -r "$WORK"' EXIT
fail() { echo "FAIL: $*"; cat "$WORK"/*.log; exit 1; }
wait_for() {
  what=$1; shift
  for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "$what"
}

"$APP" --demo >"$WORK/window.log" 2>&1 &
WINDOW=$!
wait_for "no window" xdotool search --name '^Weft$'
sleep 2
kill -0 $WINDOW || fail "the window ended"
timeout 5 "$APP" --demo 'weft://enroll?server=https://friends.example.net' ||
  fail "a second start doesn't end"
[ "$(xdotool search --name '^Weft$' | wc -l)" = 1 ] || fail "a second window"
kill -0 $WINDOW || fail "the window ended with an invite"

"$APP" --demo --tray >"$WORK/tray.log" 2>&1 &
TRAY=$!
call() { # object, method, arguments
  gdbus call --session --dest "$ITEM" --object-path "$@"
}
names() {
  gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
    --method org.freedesktop.DBus.ListNames | tr ',' '\n' |
    sed -n "s/.*'\(org.kde.StatusNotifierItem[^']*\)'.*/\1/p"
}
there() { ITEM=$(names); [ -n "$ITEM" ]; }
wait_for "no icon" there
timeout 5 "$APP" --demo --tray || fail "a second icon"
tip() {
  call /StatusNotifierItem --method org.freedesktop.DBus.Properties.Get \
    org.kde.StatusNotifierItem ToolTip
}
says() { tip | grep -q "'$1'"; }
wait_for "it doesn't say what's connected" says "Connected: Home"
menu() { call /MenuBar --method com.canonical.dbusmenu.GetLayout 0 -- -1 '[]'; }
id=$(menu | grep -o "([0-9]*, {[^}]*'label': <'Home'>" | grep -o '^([0-9]*' | tr -d '(')
[ -n "$id" ] || fail "Home isn't in the menu: $(menu)"
call /MenuBar --method com.canonical.dbusmenu.Event "$id" clicked "<''>" 0 >/dev/null
wait_for "a click doesn't disconnect it" says "Not connected"
echo PASS
