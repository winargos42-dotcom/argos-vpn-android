#!/usr/bin/env bash
# Run only on a fresh throwaway CI emulator, never on a personal device.
set -euo pipefail
cd "$(dirname "$0")/../.."
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test -z "$(adb shell pm list packages win.argosssss.vpn | tr -d '\r')" || exit 1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The public APK is installed on its own first. release.sh verifies the
# pinned SHA-256 and APK signature before allowing any device operation.
url=https://github.com/winargos42-dotcom/argos-vpn-android/releases/download/v0.1.3-alpha/ARGOS-VPN-0.1.3-alpha.apk
curl -fsSL --retry 2 --max-time 120 --proto '=https' --proto-redir '=https' \
    "$url" -o "$tmp/release.apk"
bash tests/device/release.sh "$tmp/release.apk"
# Pairing uses the original profile allowlist and removes its test APK before
# the independent tunnel test below builds a different, loopback-only APK.
bash tests/device/pairing.sh
ARGOS_SOURCE="$PWD" bash tests/device/tunnel/run.sh
test -z "$(adb shell pm list packages win.argosssss.vpn | tr -d '\r')" || exit 1
cp -R app licenses build.sh "$tmp/"
cp tests/device/DeviceCheck.java "$tmp/app/src/main/java/win/argosssss/vpn/"
export XRAY_CACHE="$PWD/../buildtools"
cd "$tmp"
# Replace only the endpoint allowlist in this disposable copy. No external VMess host is contacted.
python3 - <<'PY'
from pathlib import Path
src=Path('app/src/main')
p=src/'java/win/argosssss/vpn/Profiles.java'
s=p.read_text()
assert s.count('"162.35.34.118"')==1
p.write_text(s.replace('"162.35.34.118"', '"127.0.0.1"'))
m=src/'AndroidManifest.xml'
s=m.read_text()
m.write_text(s.replace('</manifest>','<instrumentation android:name=".DeviceCheck" android:targetPackage="win.argosssss.vpn"/></manifest>'))
PY
bash build.sh
adb install -g out/ARGOS-VPN-0.1.3-alpha.apk
adb shell wm dismiss-keyguard
timeout 85 adb shell am instrument -w win.argosssss.vpn/.DeviceCheck | tee result.log
grep -F 'INSTRUMENTATION_CODE: -1' result.log
grep -F 'xray=TLS_CLIENT_HELLO' result.log
grep -F 'tun=PASS' result.log
grep -F 'negative=PASS' result.log
