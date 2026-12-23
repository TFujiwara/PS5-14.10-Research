#!/bin/bash
echo "=== clang wrapper tail ==="
tail -20 $HOME/ps5-payload-sdk/ps5-payload-sdk/bin/clang
echo "=== SDK release assets ==="
curl -s https://api.github.com/repos/ps5-payload-dev/sdk/releases/latest | python3 -c '
import sys, json
data = json.load(sys.stdin)
for a in data["assets"]:
    print(a["name"], a["size"], a["browser_download_url"])
'
echo "=== toolchain dir contents ==="
ls -la $HOME/ps5-payload-sdk/ps5-payload-sdk/toolchain/
