#import <Foundation/Foundation.h>
#import "OracledCompat.h"

// Shared protocol between `aaoracled` (the client daemon, the sender) and
// this tweak (injected into devicecheckd, the receiver).
//
// PORT (iOS 15.7 / iPad7,5 / palera1n) — TWO BACKENDS carry the forced
// identity, because plain palera1n has no libSandy to grant the sandboxed
// devicecheckd a file read (see OracledCompat.h):
//
//   1. XPC-sentinel backend (PRIMARY, always compiled in): the sender
//      smuggles the forced appId/environment through the existing
//      appAttestationAssert:keyId:clientDataHash:completion: XPC selector
//      as a sentinel keyId string, exactly like upstream's list/sign/delete
//      sentinels. The tweak keeps it in process memory. Needs NO filesystem
//      access, NO sandbox grant, NO new IPC surface — works on plain
//      palera1n rootless/rootful and roothide alike.
//   2. File backend (SECONDARY, compiled in only when ORACLED_FORGE_FILE is
//      defined, i.e. roothide-scheme builds): upstream's mechanism, kept for
//      feature parity with the roothide package.
//
// Upstream's original file-based rationale, preserved for the file backend:
//
// devicecheckd is sandboxed — confirmed by direct open()/write() probes from
// inside its own process: reads outside its container return ENOENT
// (sandbox-masked "doesn't exist"), creates return EPERM. This is true for
// /tmp too, so NOT a roothide path-namespace quirk, an actual Apple sandbox
// profile. Fix: a libSandy grant (see layout/Library/libSandy/OracledDCPatch.plist,
// applied via libSandy_applyProfile in Tweak.x's %ctor) gives devicecheckd
// read access to exactly this one namespaced path — never /tmp, which is a
// high-collision shared directory; this lives under our own reverse-DNS
// preferences path instead, matching ~/repositories/geoshim's convention.
//
// CORRECTED 2026-09-07 (root cause of the long-"unconfirmed" grant not
// working): roothide's libSandy fork jbroot()s the extension path *before*
// registering it with the kernel (confirmed via ~/repositories/geoshim's own
// documented convention: "sandyd jbroot()s it"; GSCommon.h reads through the
// exact same jbroot()'d path for this reason). devicecheckd's own open()
// call operates on the genuine, real filesystem — so its request must
// resolve to that SAME jbroot()'d path to match the granted extension, or
// the sandbox correctly denies it as a path that was never granted (ENOENT).
// Verified directly via Frida from inside devicecheckd's own process: the
// plain path -> errno 2 (ENOENT); the jbroot()'d path -> opens cleanly.
// `oracled`'s write side (oracled.m's own separate kForgePath constant) does
// NOT need this fix — it runs unsandboxed (no-sandbox entitlement), so both
// path spellings already resolve to the same file for it.
//
// Contents: a PROPERTY LIST dictionary (written binary, but
// +dictionaryWithContentsOfFile: reads XML just as happily, so a
// hand-written XML plist works for manual testing). Keys below. A readable
// dictionary carrying a non-empty appId = override active; a missing,
// unreadable, or non-dictionary file = pass through to the real
// (audit-token-derived) identity.
//
// This was a bare line-oriented text file until 2026-10-10. A plist removes a
// whole class of fragility that bit this project repeatedly: no trailing
// newline to strip, no CRLF hazard from a file touched on a non-Unix host, no
// ambiguity about what a second line means, and no silent truncation when a
// field needs to grow. Malformed input now fails as "nil dictionary" —
// unambiguously "no override" — rather than being interpreted as a
// legitimate-but-wrong App ID.
//
// The PATH deliberately keeps its historical `.txt` spelling even though the
// contents are now a plist. libSandy's grant
// (layout/Library/libSandy/OracledDCPatch.plist) is path-EXACT, and getting
// that grant to resolve correctly through roothide's jbroot()-ing fork cost
// this project a full day once already. Renaming the file means editing the
// grant too, and a grant that silently stops matching presents as "the forge
// mysteriously does nothing" — indistinguishable from the mechanism being
// broken. Not worth the cosmetics; rename it only alongside a deliberate
// on-device re-verification of the sandbox grant.
#ifdef ORACLED_FORGE_FILE
#define kOracledForgePath \
    jbroot(@"/var/mobile/Library/Preferences/xyz.regulad.aaoracled.forge-appid.txt")
#else
// File backend compiled out (plain palera1n builds). Spellings that used to
// reference this macro are compiled out with #ifdef ORACLED_FORGE_FILE too.
#define kOracledForgePath NULL
#endif

// Keys inside the forge plist. Shared by both sides — never re-spell these as
// literals in oracled.m or Tweak.x (see the drift lesson in AGENTS.md).
static NSString *const kOracledForgeKeyAppID = @"appId";
// The App Attest environment to force ("development" or "production"), read
// by OracledForcedEnvironment() below and applied by Tweak.x's hook on
// generateEnvironmentByAppSigning. See AGENTS.md "Environment selection" for
// why that function — and not any entitlement or bundle-record field — is the
// real lever.
static NSString *const kOracledForgeKeyEnvironment = @"environment";

// Sentinels smuggled through Assert's existing keyId param (same channel
// used by AppAttestInternal's own hidden __debug_aa_kc_list__/
// __debug_aa_kc_cleanup__ debug commands) to reach the tweak's
// enumerate/sign/delete-by-label handlers in Tweak.x, without any new XPC
// method or IPC file. Shared here (not duplicated in oracled.m and Tweak.x
// separately) after the forge-path duplication bug from earlier this
// session — one spelling, used by both sides.
static NSString *const kOracledListSEKeysSentinel = @"__oracled_list_se_keys__";
// No caller in oracled.m as of 0.3.0 — POST /keys/{key}/sign was removed in
// favour of POST /keys/{keyId}/assert, which yields a genuine assertion with
// devicecheckd's counter. The tweak-side handler is kept deliberately; see
// the note above OracledHandleSignArbitraryKey in Tweak.x.
static NSString *const kOracledRawLabelSignPrefix = @"__oracled_sign_raw_label__:";
static NSString *const kOracledRawLabelDeletePrefix = @"__oracled_delete_raw_label__:";

// PORT ADDITIONS — XPC-sentinel forge backend (see OracledCompat.h).
// Set-Forge payload: kOracledSetForgePrefix + base64(JSON{"appId":...,
// "environment":...}). JSON (not tab/split strings) so an appId containing
// any printable character survives intact; the tweak validates the decoded
// shape and rejects anything malformed (same "fail as no-override" direction
// as the file backend).
static NSString *const kOracledSetForgePrefix = @"__oracled_set_forge__:";
static NSString *const kOracledClearForgeSentinel = @"__oracled_clear_forge__";

// In-memory forced identity, held inside devicecheckd by the tweak
// (Tweak.x). Only the tweak TU declares ORACLED_IN_TWEAK (Makefile); the
// daemon TU gets nil-returning stubs so it links without the tweak's
// symbols. Semantics match the file backend exactly: presence = force,
// absence = pass through; GLOBAL and UNSCOPED at the devicecheckd level —
// the sender must clear immediately after the call it armed (same caveat as
// upstream's write-then-clear design).
#ifdef ORACLED_IN_TWEAK
NSString *OracledInMemoryForcedAppID(void);
NSString *OracledInMemoryForcedEnvironment(void);
#else
static inline NSString *OracledInMemoryForcedAppID(void) { return nil; }
static inline NSString *OracledInMemoryForcedEnvironment(void) { return nil; }
#endif

static inline NSString *OracledForcedAppID(void) {
    // 1) XPC-sentinel backend (in-memory, set by the tweak's assert hook).
    NSString *inMem = OracledInMemoryForcedAppID();
    if (inMem) return inMem;

    // 2) File backend (roothide-scheme builds only).
#ifdef ORACLED_FORGE_FILE
    // Scoped per request by aaoracled (see oracled.m setForgeAppId/
    // clearForgeAppId). IMPORTANT: this override is GLOBAL and UNSCOPED at
    // the devicecheckd level — it affects every caller devicecheckd services
    // while the file is present, not just the one request under test. Never
    // hardcode a value here for a "quick test" and leave it in — do it
    // deliberately, for one test, then revert immediately (learned this the
    // hard way — see AGENTS.md history).
    // A non-plist, truncated, or otherwise unreadable file yields nil here,
    // which reads as "no override" — the safe direction. The old text format
    // had no such distinction: any bytes at all were taken as an App ID, so a
    // corrupt file forged a garbage identity instead of standing down.
    NSDictionary *forge = [NSDictionary dictionaryWithContentsOfFile:kOracledForgePath];
    if (![forge isKindOfClass:NSDictionary.class]) return nil;

    NSString *appId = forge[kOracledForgeKeyAppID];
    if (![appId isKindOfClass:NSString.class]) return nil;
    appId = [appId stringByTrimmingCharactersInSet:
                 NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return appId.length ? appId : nil;
#else
    return nil;
#endif
}

// The forced App Attest environment, or nil for "don't override — let
// devicecheckd decide as it normally would".
//
// Returns ONLY one of @"development" / @"production" / nil. Anything else in
// the plist (a typo, a number, a JSON null that became NSNull) maps to nil
// rather than silently defaulting to a valid-looking value, because this
// override is GLOBAL at the devicecheckd level: a garbage value that
// defaulted to "development" would quietly re-stamp the environment of every
// other app's key minted while the file exists. nil is the only safe
// interpretation of "I don't understand this".
// Normalize through one helper so both backends share the strict
// "only development/production, anything else is nil" contract.
static inline NSString *OracledNormalizeEnvironment(NSString *raw) {
    if (![raw isKindOfClass:NSString.class]) return nil;
    raw = [[raw stringByTrimmingCharactersInSet:
               NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    if ([raw isEqualToString:@"production"]) return @"production";
    if ([raw isEqualToString:@"development"]) return @"development";
    return nil;
}

static inline NSString *OracledForcedEnvironment(void) {
    NSString *inMem = OracledInMemoryForcedEnvironment();
    if (inMem) return OracledNormalizeEnvironment(inMem);

#ifdef ORACLED_FORGE_FILE
    NSDictionary *forge = [NSDictionary dictionaryWithContentsOfFile:kOracledForgePath];
    if (![forge isKindOfClass:NSDictionary.class]) return nil;
    return OracledNormalizeEnvironment(forge[kOracledForgeKeyEnvironment]);
#else
    return nil;
#endif
}
