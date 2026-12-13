#!/usr/bin/env bash
# Installs the release APK on the running emulator and runs the Maestro flow.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
adb install -r "$here/../android/app/build/outputs/apk/release/app-release.apk"
maestro test --debug-output "$here/output" "$here/demo.yaml"
