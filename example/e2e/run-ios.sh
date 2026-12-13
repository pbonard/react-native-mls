#!/usr/bin/env bash
# Boots an iPhone simulator, installs the release app and runs the Maestro flow.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
app="$here/../ios/build/Build/Products/Release-iphonesimulator/MLSExample.app"
udid="$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
ios = sorted((r for r in devices if "iOS" in r), reverse=True)
print(next(d["udid"] for r in ios for d in devices[r] if d["name"].startswith("iPhone")))
')"
echo "Using simulator $udid"
xcrun simctl bootstatus "$udid" -b
xcrun simctl install "$udid" "$app"
maestro --device "$udid" test --debug-output "$here/output" "$here/demo.yaml"
