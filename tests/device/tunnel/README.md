# Test the guest VPN with an independent Android UID

Put this directory in `tests/device/tunnel`. Run `bash tests/device/tunnel/run.sh` immediately after the pairing test uninstalls its disposable package, before the negative handshake test installs another APK. Device mode checks for the empty GitHub Actions Android 15 emulator named `argos-test`. The APKs are signed with a temporary test key and removed at exit.

On a Linux build host, run `bash tests/device/tunnel/run.sh --build-only /path/to/xray` with Xray 26.12.22 and the two pinned Android archives already in `XRAY_CACHE`. This checks both HTTPS requests over local SOCKS, VMess and TLS, builds both temporary Android APKs and verifies their signatures. Only device mode tests VpnService, TUN and the app UID boundary.

The test copy uses a one-day local trust root, a local guest endpoint and an isolated health domain. After VpnService reports connected, a second APK verifies its default network is a VPN and requests a random HTTPS response from the documentation address 192.0.2.1. This address is intercepted inside the test VPN and routed by an ephemeral VMess peer to the runner's loopback HTTPS fixture using adb reverse. The peer permits only the health and synthetic probe destinations. The host records both requests. The Android check verifies the exact response, distinct UIDs and TUN teardown. It does not test public egress, DNS, IPv6, billing, real mobile networks or a release-signed APK.

After two ordinary connect, HTTPS and disconnect cycles, the test holds a pending health check, clicks the enabled «Отменить» button, and requires worker interruption and TUN removal. On the next connection it injects two consecutive health check failures. The TUN must remain active with `busy=true` and `connected=false` during verification, the outage and recovery. The next real health check must succeed and a fresh HTTPS nonce must return to the companion UID before final teardown. The disposable APK shortens the periodic check and retry intervals to two seconds and one second respectively. Successful checks always use the loopback peer.

Never publish these test APKs. Their embedded trust settings are only for this fixture.

The device fixture now replies 503 to the first health request. Both destinations
are redirected to edge.argos.test inside the test peer. The fallback uses
/cdn-cgi/trace on that same local peer. A successful device run requires both
the fallback marker and a later primary success. No public host is contacted.

Run python3 tests/health/test_health.py from the repository root with a JDK,
keytool and OpenSSL for the independent offline selection and local TLS tests.
