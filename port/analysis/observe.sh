#!/bin/bash
# Run only a disposable copy. No host display, network, home, registry, or output mounts.
set -eu
cd "$(dirname "$0")"
bwrap --unshare-all --die-with-parent --new-session --clearenv \
 --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
 --dir /var/lib/xkb --symlink /tmp /var/tmp --proc /proc --dev /dev --tmpfs /tmp --tmpfs /home --dir /home/u \
 --ro-bind /etc/fonts /etc/fonts --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
 --ro-bind "$PWD/AFDK.exe" /src/AFDK.exe --ro-bind "$PWD/../../Lib" /src/Lib --ro-bind "$PWD/../../Projects" /src/Projects \
 --ro-bind "$PWD/../../work.reg" /src/work.reg --setenv __EGL_VENDOR_LIBRARY_FILENAMES /usr/share/glvnd/egl_vendor.d/50_mesa.json --setenv XDG_RUNTIME_DIR /home/u --setenv PATH /usr/bin --setenv LANG ru_RU.UTF-8 --setenv HOME /home/u --setenv DISPLAY :79 --setenv WINEDEBUG -all --setenv WINEDLLOVERRIDES 'winemenubuilder.exe=d;mscoree,mshtml=' \
 --chdir /home/u /bin/bash -c '
Xvfb :79 -extension GLX -screen 0 1280x860x24 -nolisten tcp >/tmp/xlog 2>&1 &
sleep .4; cat /tmp/xlog >&2; xdpyinfo >/dev/null || exit 2
cp -r /src app; cd app
wineboot -i
sed "s/D:/C:/" work.reg >/tmp/app.reg
cp -r . "$HOME/.wine/drive_c/AFDK"
cd "$HOME/.wine/drive_c/AFDK"
cp /tmp/app.reg cfg.reg; wine C:\\windows\\syswow64\\regedit.exe /S cfg.reg; wine reg query "HKLM\\Software\\DCA Laboratory\\AFDK 2.0" /s /reg:32 >&2
wine AFDK.exe "C:\\AFDK\\Projects\\lab2_1.AFP" &
pid=$!
sleep 8
xdotool search --onlyvisible --name . getwindowname %@ >&2
import -window root png:- 
kill $pid 2>/dev/null || :
'
