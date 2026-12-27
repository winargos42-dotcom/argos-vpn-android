# Test the guest VPN with an independent Android UID

Put this directory in `tests/device/tunnel`. Run `bash tests/device/tunnel/run.sh` immediately after the pairing test uninstalls its disposable package, before the negative handshake test installs another APK. Device mode checks for the empty GitHub Actions Android 15 emulator named `argos-test`. The APKs are signed with a temporary test key and removed at exit.

On a Linux build host, run `bash tests/device/tunnel/run.sh --build-only /path/to/xray` with Xray 26.12.22 and the two pinned Android archives already in `XRAY_CACHE`. This checks both HTTPS requests over local SOCKS, VMess and TLS, builds both temporary Android APKs and verifies their signatures. Only device mode tests VpnService, TUN and the app UID boundary.

The test copy uses a one-day local trust root, a local guest endpoint and an isolated health domain. After VpnService reports connected, a second APK verifies its default network is a VPN and requests a random HTTPS response from the documentation address 192.0.2.1. This address is intercepted inside the test VPN and routed by an ephemeral VMess peer to the runner's loopback HTTPS fixture using adb reverse. The peer permits only the health and synthetic probe destinations. The host records both requests. The Android check verifies the exact response, distinct UIDs and TUN teardown. It does not test public egress, DNS, IPv6, billing, real mobile networks or a release-signed APK.

Never publish these test APKs. Their embedded trust settings are only for this fixture.
