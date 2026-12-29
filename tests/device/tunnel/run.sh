#!/usr/bin/env bash
# Local --build-only needs both cached Xray Android archives and the Linux Xray executable.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
source_dir=$here/../../..
if [[ -f "$here/../argos-android/app/src/main/java/win/argosssss/vpn/Profiles.java" ]]; then
    source_dir=$here/../argos-android
fi
root=$(cd "${ARGOS_SOURCE:-$source_dir}" && pwd)
[[ -f "$root/app/src/main/java/win/argosssss/vpn/Profiles.java" ]] || exit 2
mode=${1:-device}
pkg=win.argosssss.vpn
probe=win.argosssss.tunprobe
if [[ $mode == device ]]; then
    [[ $# == 0 && ${GITHUB_ACTIONS:-} == true ]]
    serial=$(adb get-serialno |tr -d '\r')
    [[ $serial =~ ^emulator-[0-9]+$ ]]
    export ANDROID_SERIAL="$serial"
    [[ $(adb emu avd name|tr -d '\r'|head -1) == argos-test ]]
    [[ $(adb shell getprop ro.kernel.qemu|tr -d '\r') == 1 ]]
    [[ $(adb shell getprop ro.build.version.sdk|tr -d '\r') == 35 ]]
    [[ $(adb shell getprop sys.boot_completed|tr -d '\r') == 1 ]]
    for p in "$pkg" "$probe"; do
        listed=$(adb shell pm list packages -u "$p"|tr -d '\r')
        [[ -z "$listed" ]]
    done
else
    [[ $mode == --build-only && $# == 2 && -x "$2" ]]
fi
unset ARGOS_KEYSTORE ARGOS_KEY_ALIAS ARGOS_STORE_PASS ARGOS_KEY_PASS ARGOS_UNSIGNED_ONLY
tmp=$(mktemp -d)
server=
reverse=
vinstalled=
pinstalled=
cleanup(){
    status=$?
    trap - EXIT INT TERM
    set +e
    if [[ -n $vinstalled ]];then adb uninstall "$pkg" || status=1;fi
    if [[ -n $pinstalled ]];then adb uninstall "$probe" || status=1;fi
    if [[ -n $reverse ]];then adb reverse --remove "$reverse" || status=1;fi
    if [[ -n $server ]];then kill "$server" 2>/dev/null; wait "$server";fi
    rm -rf "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
export HOME="$tmp/home" XRAY_CACHE="${XRAY_CACHE:-$root/../buildtools}"
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [[ -f "$sdk/platforms/android-35/android.jar" ]];then
    jar=$sdk/platforms/android-35/android.jar
    bt=$sdk/build-tools/35.0.0
else
    ln -s "$root/../buildtools" "$tmp/buildtools"
    jar=$tmp/buildtools/android-35/android.jar
    bt=$tmp/buildtools/android-15
    unset ANDROID_SDK_ROOT ANDROID_HOME ANDROID_NDK_HOME
fi
if [[ $mode == --build-only ]]; then
    for z in Xray-android-amd64.zip Xray-android-arm64-v8a.zip;do test -s "$XRAY_CACHE/$z";done
fi
mkdir -p "$tmp"/{project,home,web,classes,dex}
cp -R "$root"/{app,licenses,build.sh} "$tmp/project/"
src=$tmp/project/app/src/main
mkdir -p "$src"/res/{xml,raw}
if [[ $mode == --build-only ]]; then
    python3 -B "$here/fixture.py" "$tmp/web" --verify-linux "$2"
else
    python3 -B "$here/fixture.py" "$tmp/web" &
    server=$!
    for _ in {1..120};do kill -0 "$server";[[ -s "$tmp/web/port" ]] && break;sleep .1;done
    port=$(cat "$tmp/web/port")
    [[ $port =~ ^[0-9]+$ ]]
    adb reverse --no-rebind "tcp:$port" "tcp:$port"
    reverse=tcp:$port
fi
cp "$tmp/web/ca.pem" "$src/res/raw/labca.pem"
cp "$tmp/web/peer.json" "$src/res/raw/peer.json"
cat >"$src/res/xml/trust.xml" <<'XML'
<network-security-config>
 <base-config cleartextTrafficPermitted="false">
  <trust-anchors><certificates src="@raw/labca"/></trust-anchors>
 </base-config>
</network-security-config>
XML
python3 -B - "$src" "$here" "$tmp/web" <<'PY'
from pathlib import Path
import json,sys,uuid
src,here,web=map(Path,sys.argv[1:])
java=src/'java/win/argosssss/vpn'
def edit(path,a,b):
 s=path.read_text()
 assert s.count(a)==1,a
 path.write_text(s.replace(a,b))
p=java/'Profiles.java'
edit(p,'"162.35.34.118"','"127.0.0.1"')
anchor=json.dumps((web/'ca.pem').read_text().splitlines())
edit(p,'JSONObject tls = new JSONObject().put("serverName", host);',
     'JSONObject tls = new JSONObject().put("serverName", host).put("disableSystemRoot",true).put("certificates",new JSONArray().put(new JSONObject().put("usage","verify").put("certificate",new JSONArray('+json.dumps(anchor)+'))));')
edit(java/'ConnectionProbe.java','"vpn-app.argosssss.win"','"edge.argos.test"')
edit(java/'ConnectionProbe.java','"www.google.com"','"edge.argos.test"')
check='void check() throws Exception {'
edit(java/'Core.java',check,check+'\n        PositiveCheck.beforeCheck();')
launch='pid=launch(path,tun,'
edit(java/'Core.java',launch,'PositiveCheck.localPorts(config);\n        '+launch)
edit(java/'Tunnel.java','HEALTH_INTERVAL=30, RETRY_INTERVAL=5','HEALTH_INTERVAL=2, RETRY_INTERVAL=1')
m=src/'AndroidManifest.xml'
edit(m,'<application ', '<uses-permission android:name="win.argosssss.tunprobe.TEST"/><queries><provider android:authorities="win.argosssss.tunprobe"/></queries><application android:networkSecurityConfig="@xml/trust" ')
edit(m,'</manifest>','<instrumentation android:name=".PositiveCheck" android:targetPackage="win.argosssss.vpn"/></manifest>')
instrumentation=(here/'PositiveCheck.java').read_text()
for transport in ('tcp','h2','h3'):
    value=str(uuid.UUID((web/('id-'+transport)).read_text()))
    instrumentation=instrumentation.replace('@UUID_'+transport.upper()+'@',value)
assert '@UUID' not in instrumentation
(java/'PositiveCheck.java').write_text(instrumentation)
PY
bash "$tmp/project/build.sh"
cp "$here/ProbeManifest.xml" "$tmp/AndroidManifest.xml"
mkdir -p "$tmp/res"/{raw,xml}
cp "$src/res/raw/labca.pem" "$tmp/res/raw/"
cp "$src/res/xml/trust.xml" "$tmp/res/xml/"
"$bt/aapt2" compile --dir "$tmp/res" -o "$tmp/proberes.zip"
"$bt/aapt2" link -I "$jar" --manifest "$tmp/AndroidManifest.xml" -o "$tmp/provider-raw.apk" "$tmp/proberes.zip"
java com.sun.tools.javac.Main -source 8 -target 8 -Xlint:-options -encoding UTF-8 \
    -bootclasspath "$jar:$bt/core-lambda-stubs.jar" -d "$tmp/classes" "$here/Probe.java"
"$bt/d8" --release --min-api 28 --lib "$jar" --output "$tmp/dex" "$tmp/classes"/win/argosssss/tunprobe/*.class
python3 -B - "$tmp" <<'PY'
import zipfile,sys,pathlib
tmp=pathlib.Path(sys.argv[1])
with zipfile.ZipFile(tmp/'provider-raw.apk','a') as z:z.write(tmp/'dex/classes.dex','classes.dex')
PY
"$bt/zipalign" -f 4 "$tmp/provider-raw.apk" "$tmp/provider-aligned.apk"
dev=$HOME/.local/share/argos-vpn
"$bt/apksigner" sign --ks "$dev/android-dev.p12" --ks-pass "file:$dev/android-dev.pass" --out "$tmp/probe.apk" "$tmp/provider-aligned.apk"
apks=("$tmp/project"/out/ARGOS-VPN-*.apk)
[[ ${#apks[@]} == 1 ]]
signer(){ "$bt/apksigner" verify --print-certs "$1" | grep -F 'Signer #1 certificate SHA-256 digest:'; }
sig=$(signer "${apks[0]}")
[[ $sig == "$(signer "$tmp/probe.apk")" ]]
echo 'PASS two temporary APKs built and signed with one temporary test certificate'
if [[ $mode == --build-only ]];then exit 0;fi
adb install --no-streaming "$tmp/probe.apk"
pinstalled=yes
adb install --no-streaming -g "${apks[0]}"
vinstalled=yes
adb shell wm dismiss-keyguard
timeout 240 adb shell am instrument -w "$pkg/.PositiveCheck" | tee "$tmp/tunnel.log"
grep -F 'INSTRUMENTATION_CODE: -1' "$tmp/tunnel.log"
grep -F 'cycle1=HTTPS_AND_DISCONNECT_PASS' "$tmp/tunnel.log"
grep -F 'cycle2=HTTPS_AND_DISCONNECT_PASS' "$tmp/tunnel.log"
grep -F 'cancel=BUTTON_INTERRUPTED_CHECK_AND_RELEASED_TUN' "$tmp/tunnel.log"
grep -F 'recovery=BUSY_TUN_AND_SECOND_UID_HTTPS_PASS' "$tmp/tunnel.log"
grep -F 'payload=SECOND_UID_GUEST_HTTPS_PASS' "$tmp/tunnel.log"
grep -F 'h2=XHTTP_SECOND_UID_HTTPS_AND_DISCONNECT_PASS' "$tmp/tunnel.log"
grep -F 'h3=XHTTP_SECOND_UID_HTTPS_AND_DISCONNECT_PASS' "$tmp/tunnel.log"
grep -F 'fallback=H2_DOWN_TO_TCP_SECOND_UID_HTTPS_PASS' "$tmp/tunnel.log"
grep -Fx PASS "$tmp/web/healthy"
grep -Fx PASS "$tmp/web/probe"
echo 'PASS second UID TUN HTTPS nonce round trip and teardown'
