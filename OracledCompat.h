#import <Foundation/Foundation.h>

// OracledCompat.h — jailbreak-environment abstraction for the iOS 15.7 /
// iPad7,5 (A10, arm64) / palera1n port of aaoracled.
//
// The upstream project targets Palera1n-Roothide + Dopamine2-roothide, whose
// bootstrap provides a `jbroot()` function (roothide.h) that rewrites paths
// through a per-install randomized jbroot directory, and a libSandy fork that
// grants sandboxed daemons access to namespaced files. Plain palera1n
// (rootless or rootful) has NEITHER:
//
//   * There is no jbroot namespace. The real filesystem is the filesystem.
//     Rootless palera1n relocates only *jailbreak* files under /var/jb;
//     system paths like /var/mobile/... are spelled identically.
//   * There is no sandyd/libSandy. `libSandy_applyProfile` has no host to
//     talk to, so the tweak resolves it with dlopen+dlsym and treats a miss
//     as "no sandbox grant available" rather than crashing. See Tweak.x %ctor.
//
// Consequence for the forge channel: upstream hands devicecheckd the forced
// App ID by writing a file that a libSandy profile grants the sandboxed
// devicecheckd read access to. On plain palera1n there is no mechanism to
// grant a sandboxed daemon a new file read, so this port adds a SECOND
// backend that needs no filesystem access at all: the forced identity is
// smuggled through the *existing* appAttestationAssert XPC call using a
// sentinel keyId string (the same channel upstream already uses for
// list/sign/delete). See OracledDCCommon.h (kOracledSetForgePrefix /
// kOracledClearForgeSentinel) and Tweak.x's appAttestationAssert: hook.
// The file backend is kept, compiled in only for roothide-scheme builds
// (-DORACLED_FORGE_FILE), so one tree builds for both environments.

#if defined(ORACLED_JB_ROOTHIDE)
    #import <roothide.h>          // real jbroot(), roothide theos fork only
#elif defined(ORACLED_JB_PALERA1N)
    // palera1n rootful AND rootless: no path rewriting exists for
    // /var/mobile/... system paths. Rootless relocates the *package* to
    // /var/jb, but that is the package manager's business (INSTALL_PATH /
    // layout relocation), not a runtime path API for system daemons.
    static inline NSString *jbroot(NSString *path) { return path; }
#else
    #error "Define ORACLED_JB_ROOTHIDE or ORACLED_JB_PALERA1N (the Makefile does this per THEOS_PACKAGE_SCHEME)."
#endif