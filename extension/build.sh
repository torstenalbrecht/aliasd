#!/usr/bin/env bash
# Builds dist/aliasd-firefox-<version>.zip and dist/aliasd-chrome-<version>.zip.
# Same code; the Chrome package drops the Firefox-only manifest keys so the
# Chrome Web Store does not warn about them.
set -euo pipefail
cd "$(dirname "$0")"
version=$(python3 -c 'import json; print(json.load(open("manifest.json"))["version"])')
rm -rf dist build && mkdir -p dist build/firefox build/chrome
files=(manifest.json background.js lib.js popup.html popup.js popup.css options.html options.js _locales icons)
for target in firefox chrome; do
  cp -r "${files[@]}" "build/$target/"
done
python3 - <<'PY'
import json
p = "build/chrome/manifest.json"
m = json.load(open(p))
m.pop("browser_specific_settings", None)
m["background"].pop("scripts", None)
json.dump(m, open(p, "w"), indent=2, ensure_ascii=False)
p = "build/firefox/manifest.json"
m = json.load(open(p))
m["background"].pop("service_worker", None)
m.pop("minimum_chrome_version", None)
json.dump(m, open(p, "w"), indent=2, ensure_ascii=False)
PY
for target in firefox chrome; do
  (cd "build/$target" && zip -qr -X "../../dist/aliasd-$target-$version.zip" .)
done
rm -rf build
ls -l dist
