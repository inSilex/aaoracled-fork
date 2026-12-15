# aaoracled — iOS 15.7 / iPad7,5 (A10 Fusion, arm64) / palera1n port.
#
# One theos project, two target instances (a TWEAK_NAME and a TOOL_NAME)
# declared in sequence in this single flat Makefile — theos supports multiple
# target instances per Makefile, which is what lets both ship from one shared
# `control` + `layout/` as a single package (upstream's structure, kept).
#
# PACKAGE SCHEME (the port's key build-time decision):
#   rootless  (DEFAULT) — palera1n rootless: everything installs under
#                         /var/jb, deb arch iphoneos-arm64. This is the
#                         recommended target for an iPad 6th-gen on 15.7.
#   rootful           — palera1n rootful (fakefs): installs under /, deb arch
#                       should be iphoneos-arm (build_and_sign.sh rewrites
#                       control's Architecture for you). ElleKit is also the
#                       supported injector on rootful palera1n nowadays
#                       (Substitute support was dropped upstream).
#   roothide          — only if you actually run Palera1n-Roothide/
#                       Dopamine2-roothide; requires the roothide theos fork
#                       and enables the file-based forge backend + libSandy
#                       profile (-DORACLED_FORGE_FILE).
# Override with:  ./build_and_sign.sh with THEOS_PACKAGE_SCHEME=rootful
# (theos itself has NO scheme named "rootful" — plain rootful is the empty
# scheme; build_and_sign.sh maps it for you. With bare `make`, use
# `make THEOS_PACKAGE_SCHEME= package` for rootful.)
export THEOS_PACKAGE_SCHEME ?= rootless

# Deployment target 15.0 covers iPadOS 15.7. Any iPhoneOS SDK >= 15 works;
# `latest` avoids pinning a specific SDK install on the build host (upstream
# pinned clang:16.5:15.0 — same idea, newer-SDK-builds-for-older-OS is fine
# because the whole App Attest surface is API_AVAILABLE(ios(14.0))).
TARGET = iphone:clang:latest:15.0
ARCHS = arm64          # A10 Fusion is plain arm64 (NOT arm64e — no PAC/E)

include $(THEOS)/makefiles/common.mk

# Per-scheme preprocessor config, shared by BOTH targets (the daemon and the
# tweak must agree on the forge-backend macros — upstream's "don't duplicate
# constants across files" lesson applies with a vengeance here).
ORACLED_PORT_CFLAGS = -DORACLED_IPAD15_PORT=1
ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
ORACLED_PORT_CFLAGS += -DORACLED_JB_ROOTHIDE=1 -DORACLED_FORGE_FILE=1
else
# rootless AND rootful palera1n: no jbroot namespace, no libSandy — the
# XPC-sentinel forge backend is the only one compiled in.
ORACLED_PORT_CFLAGS += -DORACLED_JB_PALERA1N=1
endif

# --- devicecheckd tweak --------------------------------------------------
# Patches DCClientHandler so App Attest identity comes from the sender
# (aaoracled) instead of being gated on the calling process's code-signing
# legitimacy. Injected by ElleKit (palera1n's injector on 15.x, both modes).
TWEAK_NAME = OracledDCPatch

OracledDCPatch_FILES = Tweak.x
OracledDCPatch_CFLAGS = -fobjc-arc -Wall $(ORACLED_PORT_CFLAGS) -DORACLED_IN_TWEAK=1
OracledDCPatch_FRAMEWORKS = Security
# PORT CHANGE vs upstream: libSandy is OPTIONAL. Upstream left
# _libSandy_applyProfile undefined at link time (-Wl,-U) and required the
# dylib at runtime; plain palera1n has no libsandy.dylib at all, which would
# SIGABRT devicecheckd at load. The tweak now dlopen+dlsym's it in %ctor and
# degrades gracefully, so no link-time dependency remains.
# (If you build for roothide, the profile plist under layout/ still ships and
# the dlsym finds the real dylib there.)

include $(THEOS_MAKE_PATH)/tweak.mk

# --- aaoracled CLI/daemon --------------------------------------------------
# On-device App Attest oracle: a headless REST API driving DCAppAttestService
# directly. Packaged (not a bare scp'd binary) because a raw binary dropped
# outside the package-managed tree gets SIGKILLed at launch on these
# jailbreaks — the entitlements plus a real dpkg install are what make a
# standalone (non-app-bundle) binary run at all.
TOOL_NAME = aaoracled

aaoracled_FILES = oracled.m
aaoracled_FRAMEWORKS = Foundation DeviceCheck
aaoracled_CFLAGS = -fobjc-arc -Wno-unused-parameter $(ORACLED_PORT_CFLAGS)
# Theos rootless scheme relocates INSTALL_PATH under /var/jb automatically;
# rootful leaves it at /usr/local/bin.
aaoracled_INSTALL_PATH = /usr/local/bin
aaoracled_CODESIGN_FLAGS = -Sentitlements.plist
# Embed a real Info.plist so NSBundle.mainBundle has a CFBundleIdentifier,
# even though this is a bare tool (no .app wrapper) — DCAppAttestService
# machinery expects one.
aaoracled_LDFLAGS += -Wl,-sectcreate,__TEXT,__info_plist,Info.plist

include $(THEOS_MAKE_PATH)/tool.mk

# Restart both on `make install` (SSH iterate loop); the packaged .deb's
# postinst (layout/DEBIAN/postinst) handles the apt path instead.
INSTALL_TARGET_PROCESSES = devicecheckd aaoracled