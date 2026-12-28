#!/bin/sh
# Builds dist/SVSI-Manager.exe on any machine with Docker (PyInstaller running under Wine).
# On Windows itself: pip install pyinstaller, then run the pyinstaller line below from this folder.
set -e
cd "$(dirname "$0")"
docker run --rm -v "$PWD:/src" -w /src tobix/pywine:3.13 sh -c '
  wine pip install -q pyinstaller &&
  wine pyinstaller --onefile --console --uac-admin --name SVSI-Manager --paths app \
    --hidden-import winl2 --add-data "app/index.html;." --distpath dist --workpath /tmp/build --noupx app/server.py;
  r=$?; rm -f SVSI-Manager.spec; wineserver -w; exit $r'
