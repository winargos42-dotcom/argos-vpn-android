#!/usr/bin/env bash
# Export only a verified development APK and public verification evidence.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo 'Usage: prepare-test-artifact.sh APK BUILD_TOOLS_DIR' >&2; exit 2; }
apk=$(realpath -- "$1")
bt=$(realpath -- "$2")
root=$(git rev-parse --show-toplevel)
dest="$root/out/test-apk"
# Remove a previous export before validation so a failed run cannot upload it.
rm -rf -- "$dest"
mkdir -p "$root/out"
work=$(mktemp -d "$root/out/.artifact.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
name=ARGOS-VPN-0.1.6-alpha-test.apk
cp -- "$apk" "$work/$name"
"$bt/apksigner" verify --min-sdk-version 28 --verbose --print-certs "$work/$name" > "$work/signature.txt"
grep -Fxq 'Verified using v3 scheme (APK Signature Scheme v3): true' "$work/signature.txt"
"$bt/zipalign" -P 16 -c 4 "$work/$name"
"$bt/aapt2" dump badging "$work/$name" > "$work/manifest.txt"
grep -Fq "package: name='win.argosssss.vpn' versionCode='7' versionName='0.1.6-alpha'" "$work/manifest.txt"
grep -Fq "launchable-activity: name='win.argosssss.vpn.MainActivity'" "$work/manifest.txt"
python3 - "$work" "$name" <<'PY'
import hashlib, json, os, re, subprocess, sys
from pathlib import Path
work, name = Path(sys.argv[1]), sys.argv[2]
signature = (work / 'signature.txt').read_text()
certs = re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$', signature, re.M)
if len(certs) != 1:
    raise SystemExit('Expected exactly one APK signer')
info = {
    'apk': name,
    'sha256': hashlib.sha256((work / name).read_bytes()).hexdigest(),
    'signer_certificate_sha256': certs[0],
    'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'source_tree_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], text=True)),
    'workflow_run_id': os.environ.get('GITHUB_RUN_ID'),
    'workflow_run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
    'signing': 'development; not a production update',
}
(work / 'build-info.json').write_text(json.dumps(info, indent=2) + '\n')
PY
cat > "$work/README.txt" <<'NOTE'
ARGOS VPN: test build from the recorded source commit, not a release.
The APK has a development signature. It cannot update a production-signed
installation. Use a disposable emulator or a separate Android test profile
without an existing ARGOS VPN installation. Do not remove your working app.
Verify SHA256SUMS with: sha256sum --check SHA256SUMS
Verify the APK with Android Build Tools: apksigner verify --verbose --print-certs ARGOS-VPN-0.1.6-alpha-test.apk
Compare the signer certificate digest with build-info.json and signature.txt.
Telegram account, one-time confirmation, TLS and profile validation remain
enabled. Real Telegram authorization on a phone still requires a device test.
NOTE
(
    cd "$work"
    sha256sum "$name" signature.txt manifest.txt build-info.json README.txt > SHA256SUMS
    sha256sum --check SHA256SUMS
)
mv -- "$work" "$dest"
