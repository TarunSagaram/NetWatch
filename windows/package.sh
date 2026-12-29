#!/bin/sh
# Gathers NetWatch.exe and everything it needs in windows/NetWatch, a folder that
# runs on any 64-bit Windows 10 or 11 computer. Run by "make package" in an MSYS2
# UCRT64 shell.
set -e
cd "$(dirname "$0")"
from=$(pkg-config --variable=prefix libadwaita-1)
to=NetWatch
loaders=lib/gdk-pixbuf-2.0/2.10.0
schemas=share/glib-2.0/schemas

mkdir -p $to/lib/gio/modules $to/$loaders/loaders $to/$schemas $to/share/icons $to/share/licenses
cp build/NetWatch.exe $to/
strip $to/NetWatch.exe
gzip -dc makers.txt.gz > $to/makers.txt

# Loaded while running, so nothing links to them: encryption, and SVG icons.
cp "$from/lib/gio/modules/libgiognutls.dll" $to/lib/gio/modules/
cp "$from/$loaders/loaders/pixbufloader_svg.dll" $to/$loaders/loaders/
awk 'BEGIN { RS = ""; ORS = "\n\n" } /pixbufloader_svg/' "$from/$loaders/loaders.cache" \
    > $to/$loaders/loaders.cache
# GLib starts other programs, such as the browser, with this one.
cp "$from/bin/gspawn-win64-helper.exe" "$from/bin/gspawn-win64-helper-console.exe" $to/

cp "$from/$schemas"/org.gtk.gtk4.*.xml "$from/$schemas"/org.gnome.desktop.*.xml $to/$schemas/
glib-compile-schemas $to/$schemas
cp -r "$from/share/icons/Adwaita" "$from/share/icons/hicolor" $to/share/icons/

# The libraries, and the libraries that those need. The others are part of Windows.
waiting="$to/*.exe $to/lib/gio/modules/*.dll $to/$loaders/loaders/*.dll"
while [ -n "$waiting" ]; do
    needed=$(objdump -p $waiting | sed -n 's/.*DLL Name: //p' | tr -d '\r' | sort -u)
    waiting=
    for name in $needed; do
        if [ -f "$from/bin/$name" ] && [ ! -f "$to/$name" ]; then
            cp "$from/bin/$name" $to/
            waiting="$waiting $to/$name"
        fi
    done
done
cp -r "$from/share/licenses/." $to/share/licenses/
echo "Ready: windows/$to/NetWatch.exe"
