#!/usr/bin/env bash
# Install the exact public release on an empty disposable emulator, never a phone.
set -euo pipefail
[[ ( $# == 1 || $# == 2 ) && -f "$1" ]] || { echo "Usage: bash tests/device/release.sh PATH_TO_APK [PREVIOUS_APK]" >&2; exit 2; }
apk=$(realpath -- "$1")
prior=""
if [[ $# == 2 ]]; then
    [[ -f "$2" ]]
    prior=$(realpath -- "$2")
fi
pkg=win.argosssss.vpn
version=0.1.11-test
digest=eef9e092bc126d9838f6453f5191cb6a12bc4b17b16d556167ef7dac1452cd00
root=$(cd "$(dirname "$0")/../.." && pwd)
bt="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}/build-tools/35.0.0"
if [[ ! -x "$bt/apksigner" ]]; then bt="$root/../buildtools/android-15"; fi
printf '%s  %s\n' "$digest" "$apk" | sha256sum --check -
signature=$(timeout 45 "$bt/apksigner" verify --verbose --print-certs "$apk")
grep -Fx 'Verified using v3 scheme (APK Signature Scheme v3): true' <<<"$signature"
grep -Fx 'Signer #1 certificate SHA-256 digest: abcbc4283e5c12913d7cb0904c3842e0cd6ac1dab26bb09876027125e68343e1' <<<"$signature"
manifest=$(timeout 30 "$bt/aapt2" dump badging "$apk")
grep -F "package: name='$pkg' versionCode='12' versionName='$version'" <<<"$manifest"
grep -F "launchable-activity: name='$pkg.MainActivity'" <<<"$manifest"
if [[ -n "$prior" ]]; then
    printf '%s  %s\n' adb1614da52aa150702b197c33c614367be658536191d0a67dfed978b3e38766 "$prior" | sha256sum --check -
    oldsig=$(timeout 45 "$bt/apksigner" verify --verbose --print-certs "$prior")
    grep -Fx 'Verified using v3 scheme (APK Signature Scheme v3): true' <<<"$oldsig"
    grep -Fx 'Signer #1 certificate SHA-256 digest: abcbc4283e5c12913d7cb0904c3842e0cd6ac1dab26bb09876027125e68343e1' <<<"$oldsig"
    oldmanifest=$(timeout 30 "$bt/aapt2" dump badging "$prior")
    grep -F "package: name='$pkg' versionCode='11' versionName='0.1.10-test'" <<<"$oldmanifest"
fi

serial=$(timeout 10 adb get-serialno | tr -d '\r')
[[ "$serial" =~ ^emulator-[0-9]+$ ]]
device() { timeout -k 5 "$1" adb -s "$serial" "${@:2}" | tr -d '\r'; }
avd_name() { device 10 emu avd name | sed -n '1p'; }
avd=$(avd_name)
api=$(device 15 shell getprop ro.build.version.sdk)
case "$avd:$api" in
    argos-test:35) [[ ${GITHUB_ACTIONS:-} == true ]] ;;
    argospair3:28) ;;
    *) echo "Unsupported test emulator" >&2; exit 1 ;;
esac
[[ "$(device 15 shell getprop ro.kernel.qemu)" == 1 ]]
[[ "$(device 15 shell getprop sys.boot_completed)" == 1 ]]
existing=$(device 25 shell pm list packages -u "$pkg")
[[ -z "$existing" ]] || { echo "Refusing to replace existing installation" >&2; exit 1; }

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [[ "$(avd_name)" != "$avd" ]]; then
        echo "Emulator changed, refusing cleanup" >&2
        exit 1
    fi
    device 60 uninstall "$pkg" | grep -Fx 'Success' || status=1
    exit "$status"
}
if [[ -n "$prior" ]]; then
    old_log=$(device 330 install --no-streaming "$prior")
    printf '%s\n' "$old_log"
    grep -Fxq 'Success' <<<"$old_log"
    trap cleanup EXIT
    trap 'exit 1' INT TERM
    install_log=$(device 330 install --no-streaming -r "$apk")
    printf '%s\n' "$install_log"
    grep -Fxq 'Success' <<<"$install_log"
    echo 'PASS signed release upgrade 0.1.10-test -> 0.1.11-test'
else
    install_log=$(device 330 install --no-streaming "$apk")
    printf '%s\n' "$install_log"
    grep -Fxq 'Success' <<<"$install_log"
    trap cleanup EXIT
    trap 'exit 1' INT TERM
fi
details=$(device 30 shell dumpsys package "$pkg")
grep -Eq "^[[:space:]]*versionName=0[.]1[.]11-test[[:space:]]*$" <<<"$details"
grep -Eq '^[[:space:]]*versionCode=12[[:space:]]' <<<"$details"
device 20 shell wm dismiss-keyguard
launch=$(device 80 shell am start -W -n "$pkg/.MainActivity")
grep -Fx 'Status: ok' <<<"$launch"
grep -Fx "Activity: $pkg/.MainActivity" <<<"$launch"
sleep 2
device 20 shell pidof "$pkg" | grep -Eq '^[0-9]+$'
echo "PASS signed release $version API $api MainActivity"
if [[ "$avd:$api" == argos-test:35 ]]; then
    timeout -k 8 300 python3 -B "$root/tests/device/guest_import.py" "$serial"
fi
