#!/usr/bin/env bash
# Offline JVM regression test. Requires a JDK, no Android SDK or network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=${ARGOS_SOURCE:-"$here/../.."}
classes=$(mktemp -d)
trap 'rm -rf -- "$classes"' EXIT
java -XX:-UsePerfData com.sun.tools.javac.Main -source 8 -target 8 -Xlint:-options -encoding UTF-8 -d "$classes" \
    "$root/app/src/main/java/win/argosssss/vpn/ConnectionProbe.java" "$here/TestConnectionProbe.java"
java -XX:-UsePerfData -cp "$classes" win.argosssss.vpn.TestConnectionProbe
