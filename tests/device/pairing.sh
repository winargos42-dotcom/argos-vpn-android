#!/usr/bin/env bash
# Only for a throwaway emulator. Never sign this build with the release key.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$PWD
serial=$(adb get-serialno | tr -d '\r')
[[ "$serial" =~ ^emulator-[0-9]+$ ]]
export ANDROID_SERIAL="$serial"
avd=$(adb emu avd name | tr -d '\r' | head -n1)
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    [[ "$avd" == argos-test ]]
else
    [[ "$avd" =~ ^argospair[0-9]*$ ]]
fi
[[ "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
[[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" == 1 ]]
pkg=win.argosssss.vpn
existing=$(adb shell pm list packages "$pkg" | tr -d '\r')
[[ -z "$existing" ]] || { echo "Refusing to replace existing installation"; exit 1; }
tmp=$(mktemp -d)
pid=
reverse=
installed=
cleanup() {
    local status=$?
    trap - EXIT INT TERM
    set +e
    if [[ -n "$installed" ]]; then adb uninstall "$pkg" || status=1; fi
    if [[ -n "$reverse" ]]; then adb reverse --remove "$reverse" || status=1; fi
    if [[ -n "$pid" ]]; then
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    fi
    if [[ -f "$tmp/server.log" ]]; then cat "$tmp/server.log"; fi
    rm -rf -- "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
mkdir "$tmp"/{home,project,state}
cp -R app licenses build.sh "$tmp/project/"
src=$tmp/project/app/src/main
cp tests/device/PairingCheck.java "$src/java/win/argosssss/vpn/"
mkdir -p "$src/res/raw" "$src/res/xml"

# A new CA for the test APK only. The Android system trust store is untouched.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 -subj '/CN=ARGOS Disposable Lab' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$tmp/ca.key" -out "$src/res/raw/pairing_ca.pem" 2>"$tmp/openssl.log"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout "$tmp/peer.key" -out "$tmp/peer.csr" 2>>"$tmp/openssl.log"
cat > "$tmp/peer.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
openssl x509 -req -in "$tmp/peer.csr" -CA "$src/res/raw/pairing_ca.pem" \
    -CAkey "$tmp/ca.key" -set_serial 2 -days 1 -sha256 -extfile "$tmp/peer.ext" \
    -out "$tmp/peer.pem"
rm "$tmp/ca.key"
python3 -B tests/device/pairing_server.py --cert "$tmp/peer.pem" --key "$tmp/peer.key" \
    --state "$tmp/state" >"$tmp/server.log" 2>&1 &
pid=$!
for _ in {1..100}; do
    kill -0 "$pid"
    if [[ -s "$tmp/state/port" ]]; then break; fi
    sleep .1
done
port=$(cat "$tmp/state/port")
[[ "$port" =~ ^[0-9]+$ ]]
adb reverse --no-rebind "tcp:$port" "tcp:$port"
reverse=tcp:$port
cat > "$src/res/xml/pairing_trust.xml" <<'XML'
<network-security-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="false">localhost</domain>
        <trust-anchors><certificates src="@raw/pairing_ca" /></trust-anchors>
    </domain-config>
</network-security-config>
XML
python3 - "$src" "$port" <<'PY'
import sys
from pathlib import Path
src, port = Path(sys.argv[1]), int(sys.argv[2])
def edit(path, old, new):
    s = path.read_text()
    if s.count(old) != 1:
        raise SystemExit("Unexpected app source, refusing to build test")
    path.write_text(s.replace(old, new))
edit(src/'java/win/argosssss/vpn/Pairing.java', '"https://vpn-app.argosssss.win/"',
     f'"https://localhost:{port}/"')
manifest = src/'AndroidManifest.xml'
edit(manifest, '<application ', '<application android:networkSecurityConfig="@xml/pairing_trust" ')
edit(manifest, '</manifest>', '<instrumentation android:name=".PairingCheck" '
     'android:targetPackage="win.argosssss.vpn"/></manifest>')
PY
(
    unset ARGOS_KEYSTORE ARGOS_KEY_ALIAS ARGOS_STORE_PASS ARGOS_KEY_PASS ARGOS_UNSIGNED_ONLY
    export HOME="$tmp/home" XRAY_CACHE="${XRAY_CACHE:-$root/../buildtools}"
    if [[ -f "$root/../buildtools/android-35/android.jar" && ! -f "${ANDROID_SDK_ROOT:-}/platforms/android-35/android.jar" ]]; then
        ln -s "$root/../buildtools" "$tmp/buildtools"
        unset ANDROID_HOME ANDROID_SDK_ROOT ANDROID_NDK_HOME
    fi
    bash "$tmp/project/build.sh"
)
timeout -k 5 330 adb install --no-streaming -g "$tmp/project/out/ARGOS-VPN-0.1.12-test.apk"
installed=yes
adb shell wm dismiss-keyguard
for phase in enroll reopen extended; do
    timeout 110 adb shell am instrument -w -e phase "$phase" "$pkg/.PairingCheck" | tee "$tmp/result"
    grep -Fq 'INSTRUMENTATION_CODE: -1' "$tmp/result"
    grep -Fq "pairing=${phase^^}_PASS" "$tmp/result"
    adb shell am force-stop "$pkg"
done
grep -Fx 'PASS active=200,503,202,200 replay=410 revoked=200,503,202,403 revoked_replay=410 same_verifier=true extended=12 extended_replay=410 key_reads=9' "$tmp/state/pass"
