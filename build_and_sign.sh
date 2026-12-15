#!/usr/bin/env bash
# Build the combined aaoracled .deb (theos `make package`) — one package
# containing both the OracledDCPatch tweak (injected into devicecheckd) and
# the aaoracled CLI/daemon + its LaunchDaemon plist.
#
# PORT (iOS 15.7 / iPad7,5 / palera1n): defaults to THEOS_PACKAGE_SCHEME=
# rootless. Two scheme-dependent rewrites happen here so one tree builds
# cleanly for both palera1n modes:
#
#   rootless (default): deb arch iphoneos-arm64 (already in control/),
#                       LaunchDaemon plist keeps /var/jb/... paths, deb
#                       installs under /var/jb.
#   rootful:            deb arch rewritten to iphoneos-arm (palera1n
#                       rootful convention), LaunchDaemon plist sed'ed from
#                       /var/jb/usr/local/bin to /usr/local/bin and shipped
#                       in /Library/LaunchDaemons.
#   roothide:           arch stays iphoneos-arm64 (roothide's sentinel),
#                       plist seds back to the jbroot-trigger-friendly plain
#                       spelling only if you know your roothide's trigger
#                       rewrites it — otherwise leave /var/jb paths and fix
#                       by hand. NOT the default target; see PORTING-NOTES.
set -euo pipefail

REPO="${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export THEOS="${THEOS:-$HOME/theos}"
export PATH="$THEOS/toolchain/linux/iphone/bin:/usr/local/sbin:/usr/local/bin:$PATH"

export THEOS_PACKAGE_SCHEME="${THEOS_PACKAGE_SCHEME:-rootless}"
ORACLED_SCHEME_REQUESTED="$THEOS_PACKAGE_SCHEME"
# theos has no scheme named "rootful" — plain rootful is the DEFAULT (empty
# scheme, no /var/jb relocation). Map it so `THEOS_PACKAGE_SCHEME=rootful`
# works from the command line as documented.
if [ "$THEOS_PACKAGE_SCHEME" = "rootful" ]; then
    export THEOS_PACKAGE_SCHEME=""
    echo ">> package scheme: rootful (plain, empty THEOS_PACKAGE_SCHEME)"
else
    echo ">> package scheme: $THEOS_PACKAGE_SCHEME"
fi

command -v ldid >/dev/null || { echo "ldid not on PATH (need login shell / theos toolchain)"; exit 1; }
[ -d "$THEOS" ] || { echo "THEOS not found at $THEOS"; exit 1; }

# Prefer real dpkg-deb over theos' bundled dm.pl (upstream's reasoning, kept:
# dm.pl loses FAKEROOTKEY under theos' fakeroot wrapper on some distros and
# emits data.tar.lzma that modern dpkg-deb can't read back).
if command -v dpkg-deb >/dev/null; then
    export _THEOS_PLATFORM_DPKG_DEB=dpkg-deb
    export THEOS_PLATFORM_DEB_COMPRESSION_TYPE="${THEOS_PLATFORM_DEB_COMPRESSION_TYPE:-xz}"
    echo ">> packaging with dpkg-deb (compression: $THEOS_PLATFORM_DEB_COMPRESSION_TYPE)"
else
    echo ">> dpkg-deb not found; falling back to theos' dm.pl" >&2
fi

# Persist $BUILD/.theos across runs so theos' debug-package build-number
# counter stays monotonic (upstream lesson: wiping it makes every build
# "-1+debug", which apt silently mishandles).
BUILD="$HOME/.cache/oracled-ios15-port-build"
mkdir -p "$BUILD"
find "$BUILD" -mindepth 1 -maxdepth 1 ! -name '.theos' -exec rm -rf {} +

# Copy only what the theos project actually needs.
cp "$REPO"/Makefile "$REPO"/control "$REPO"/Tweak.x "$REPO"/OracledDCCommon.h \
   "$REPO"/OracledCompat.h "$REPO"/OracledDCPatch.plist "$REPO"/oracled.m \
   "$REPO"/Info.plist "$REPO"/entitlements.plist "$BUILD/"
cp -a "$REPO"/layout "$BUILD/"

LP="$BUILD/layout/Library/LaunchDaemons/xyz.regulad.aaoracled.plist"
if [ "$ORACLED_SCHEME_REQUESTED" = "rootful" ]; then
    # palera1n rootful: plain / paths + iphoneos-arm arch.
    sed -i 's#/var/jb/usr/local/bin#/usr/local/bin#g' "$LP"
    # layout/Library/LaunchDaemons ships as-is; the rootful scheme has no
    # /var/jb prefix, so it lands in /Library/LaunchDaemons.
    sed -i 's/^Architecture: iphoneos-arm64/Architecture: iphoneos-arm/' "$BUILD/control"
elif [ "$THEOS_PACKAGE_SCHEME" = "rootless" ]; then
    # default: /var/jb paths, iphoneos-arm64 arch — nothing to rewrite.
    :
else
    echo ">> scheme '$THEOS_PACKAGE_SCHEME': layout/path rewrites NOT applied;"
    echo ">> verify control arch + LaunchDaemon plist paths by hand for this scheme." >&2
fi

find "$BUILD/layout/DEBIAN" -type d -exec chmod 755 {} +
find "$BUILD/layout/DEBIAN" -type f -exec chmod 755 {} +
# launchd refuses a LaunchDaemon plist that is group/other-writable.
chmod 644 "$BUILD/layout/Library/LaunchDaemons/"*.plist

cd "$BUILD"
make clean >/dev/null 2>&1 || true
make package

DEB="$(find "$BUILD/packages" -maxdepth 1 -name '*.deb' | sort -V | tail -1)"
[ -n "$DEB" ] || { echo "no .deb produced under $BUILD/packages"; exit 1; }
mkdir -p "$REPO/packages"
cp "$DEB" "$REPO/packages/"
DEB="$REPO/packages/$(basename "$DEB")"
echo ">> built: $DEB"
echo
echo "Deploy (palera1n rootless — SSH user is root on palera1n):"
echo "  scp \"$DEB\" <device>:/tmp/aaoracled.deb"
echo "  ssh <device> 'apt install /tmp/aaoracled.deb -y'"