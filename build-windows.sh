#!/bin/sh
# Builds dist/SVSI-Manager.exe on any machine with Docker (PyInstaller running under Wine).
# On Windows itself: pip install pyinstaller, write app/build.json (it can be just {}), then
# run the pyinstaller line below from this folder.
set -e
cd "$(dirname "$0")"
printf '{"built": "%s", "commit": "%s"}' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(git rev-parse HEAD 2>/dev/null || true)" > app/build.json
docker run --rm -v "$PWD:/src" -w /src tobix/pywine:3.13 sh -c '
  wine pip install -q pyinstaller &&
  wine pyinstaller --onefile --console --uac-admin --name SVSI-Manager --paths app \
    --hidden-import winl2 --add-data "app/index.html;." --add-data "app/eva.css;." --add-data "app/eva.js;." --add-data "app/build.json;." --distpath dist --workpath /tmp/build --noupx app/server.py;
  r=$?; rm -f SVSI-Manager.spec; wineserver -w; exit $r'
