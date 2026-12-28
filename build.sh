#!/usr/bin/env bash
# Linux x86_64, JDK 17/21, Android API 35, build-tools 35, NDK r28c.
# Standard SDK: export ANDROID_SDK_ROOT and ANDROID_NDK_HOME.
# For release signing set all four ARGOS_KEYSTORE, ARGOS_KEY_ALIAS,
# ARGOS_STORE_PASS and ARGOS_KEY_PASS. No passwords in command arguments.
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
root=$PWD
tools="$root/../buildtools"
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [[ -n "$sdk" ]]; then
    platform="$sdk/platforms/android-35"
    bt="$sdk/build-tools/${BUILD_TOOLS_VERSION:-35.0.0}"
    ndk=${ANDROID_NDK_HOME:-"$sdk/ndk/28.2.13676358"}
else
    platform="$tools/android-35"
    bt="$tools/android-15"
    ndk=${ANDROID_NDK_HOME:-"$tools/android-ndk-r28c"}
fi
jar="$platform/android.jar"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
cache=${XRAY_CACHE:-"$tools"}
src="$root/app/src/main"
out="$root/out"
apk='ARGOS-VPN-0.1.3-alpha.apk'
for part in "$jar" "$bt"/{core-lambda-stubs.jar,aapt2,d8,zipalign,apksigner} \
            "$bin"/{llvm-readelf,aarch64-linux-android28-clang,x86_64-linux-android28-clang}; do
    if [[ ! -f "$part" ]]; then echo "Missing Android build tool: $part" >&2; exit 1; fi
done
mkdir -p "$out" "$cache"
work=$(mktemp -d "$out/.stage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{classes,generated,dex}

# Digests are pinned from the release API, tag v26.12.22. No binaries from a
# different tag are accepted, even when reusing an existing offline cache.
prepare_abi() {
    local abi="$1" triple="$2" asset="$3" sha="$4"
    local native="$work/lib/$abi" archive="$cache/$asset"
    mkdir -p "$native"
    if [[ ! -f "$archive" ]]; then
        curl --fail --silent --show-error --location --retry 2 --max-time 180 \
            --proto '=https' --proto-redir '=https' \
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/$asset" \
            -o "$work/$asset"
        printf '%s  %s\n' "$sha" "$work/$asset" | sha256sum --check
        mv -- "$work/$asset" "$archive"
    fi
    printf '%s  %s\n' "$sha" "$archive" | sha256sum --check
    unzip -p "$archive" LICENSE | cmp - "$root/licenses/Xray-core-MPL-2.0.txt"
    unzip -p "$archive" xray > "$native/libxray.so"
    chmod 700 "$native/libxray.so"
    "$bin/${triple}28-clang" -shared -fPIC -O2 -Wall -Wextra -Werror \
        -fstack-protector-strong -Wl,-z,relro,-z,now,-z,max-page-size=16384 \
        -Wl,-soname,libbridge.so,--no-undefined,-s \
        -o "$native/libbridge.so" "$src/cpp/bridge.c"
    for elf in "$native"/*.so; do
        "$bin/llvm-readelf" -lW "$elf" | python3 -c '
import sys
a = [int(x.split()[-1], 16) for x in sys.stdin if x.strip().startswith("LOAD ")]
if not a or min(a) < 16384:
    sys.exit("ELF LOAD segment does not support 16 KiB pages")
'
    done
    printf 'Verified ELF alignment: %s\n' "$abi"
}
prepare_abi arm64-v8a aarch64-linux-android Xray-android-arm64-v8a.zip \
    ba5dd0993cb79f43f061cdc786d1b01bd7476782696d787b4e43388daf129373
prepare_abi x86_64 x86_64-linux-android Xray-android-amd64.zip \
    f64de50be70dbb916ffc1f780e1e69f633026be41939856c6e06039c8bc1d9c3

"$bt/aapt2" compile --dir "$src/res" -o "$work/resources.zip"
"$bt/aapt2" link -I "$jar" --manifest "$src/AndroidManifest.xml" \
    --java "$work/generated" -o "$work/raw.apk" "$work/resources.zip"
mapfile -d '' -t java_sources < <(find "$src/java" "$work/generated" -name '*.java' -print0 | sort -z)
java com.sun.tools.javac.Main -source 8 -target 8 -Xlint:-options -encoding UTF-8 \
    -bootclasspath "$jar:$bt/core-lambda-stubs.jar" -d "$work/classes" "${java_sources[@]}"
mapfile -d '' -t classes < <(find "$work/classes" -name '*.class' -print0 | sort -z)
"$bt/d8" --release --min-api 28 --lib "$jar" --output "$work/dex" "${classes[@]}"

# Keep each ELF uncompressed to support explicit 16 KiB archive alignment.
python3 - "$work" "$root/licenses" <<'PY'
from pathlib import Path
import sys, zipfile
base, licenses = map(Path, sys.argv[1:])
with zipfile.ZipFile(base / 'raw.apk', 'a', compression=zipfile.ZIP_STORED) as apk:
    for source in sorted((base / 'dex').glob('classes*.dex')):
        apk.write(source, source.name)
    for source in sorted((base / 'lib').glob('*/*.so')):
        apk.write(source, str(source.relative_to(base)))
    for source in sorted(licenses.glob('Xray-core-*.txt')):
        apk.write(source, 'assets/licenses/' + source.name, compress_type=zipfile.ZIP_DEFLATED)
PY
"$bt/zipalign" -P 16 -f 4 "$work/raw.apk" "$work/unsigned.apk"
"$bt/zipalign" -P 16 -c 4 "$work/unsigned.apk"
mv -f "$work/unsigned.apk" "$out/unsigned.apk"
if [[ ${ARGOS_UNSIGNED_ONLY:-0} == 1 ]]; then
    sha256sum "$out/unsigned.apk"
    exit 0
fi

if [[ -n "${ARGOS_KEYSTORE:-}${ARGOS_KEY_ALIAS:-}${ARGOS_STORE_PASS:-}${ARGOS_KEY_PASS:-}" ]]; then
    : "${ARGOS_KEYSTORE:?missing ARGOS_KEYSTORE}" "${ARGOS_KEY_ALIAS:?missing ARGOS_KEY_ALIAS}"
    : "${ARGOS_STORE_PASS:?missing ARGOS_STORE_PASS}" "${ARGOS_KEY_PASS:?missing ARGOS_KEY_PASS}"
    echo 'Using supplied signing key'
else
    # Retain this private development key across local builds for APK updates.
    dev="$HOME/.local/share/argos-vpn"
    mkdir -p "$dev"
    chmod 700 "$dev"
    ARGOS_KEYSTORE="$dev/android-dev.p12"
    ARGOS_KEY_ALIAS="argos-dev"
    passfile="$dev/android-dev.pass"
    if [[ ! -f "$passfile" && ! -f "$ARGOS_KEYSTORE" ]]; then
        ( set -C; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$passfile" )
    fi
    if [[ ! -s "$passfile" ]]; then echo 'Missing dev store password' >&2; exit 1; fi
    IFS= read -r ARGOS_STORE_PASS < "$passfile"
    export ARGOS_STORE_PASS ARGOS_KEY_PASS="$ARGOS_STORE_PASS"
    if [[ ! -f "$ARGOS_KEYSTORE" ]]; then
        keytool -genkeypair -storetype PKCS12 -keyalg RSA -keysize 3072 \
            -validity 3650 -alias "$ARGOS_KEY_ALIAS" -dname 'CN=ARGOS VPN Development' \
            -keystore "$ARGOS_KEYSTORE" -storepass:env ARGOS_STORE_PASS -noprompt
    fi
    echo 'Using local development key. Do not publish as a production release.'
fi
"$bt/apksigner" sign --ks "$ARGOS_KEYSTORE" --ks-key-alias "$ARGOS_KEY_ALIAS" \
    --ks-pass env:ARGOS_STORE_PASS --key-pass env:ARGOS_KEY_PASS \
    --v4-signing-enabled false --out "$work/$apk" "$out/unsigned.apk"
unset ARGOS_STORE_PASS ARGOS_KEY_PASS
"$bt/apksigner" verify --verbose --print-certs "$work/$apk"
"$bt/zipalign" -P 16 -c 4 "$work/$apk"
mv -f "$work/$apk" "$out/$apk"
sha256sum "$out/$apk" "$out/unsigned.apk"
