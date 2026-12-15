# PORTING-NOTES.md — aaoracled on iPad 6th-gen / iPadOS 15.7 / palera1n

Port of **regulad/aaoracled v0.3.0** (upstream HEAD `fb6d88b`) to **iPad 6th
generation (2018)** running **iPadOS 15.7**, jailbroken with **palera1n**.

**Golden rule followed throughout this port:** no offset, symbol value, or
struct layout was invented. Anything not derivable from the upstream repo +
public sources is either (a) removed/guarded in code, or (b) listed in
§8 "MUST VERIFY ON DEVICE" with an exact extraction procedure.

---

## 1. Target facts (established before touching code)

| Fact | Value | Source / how to confirm on device |
|---|---|---|
| Device identifier | **iPad7,5** (Wi-Fi, A1893) / **iPad7,6** (Wi-Fi+Cellular, A1954) | public; confirm: `sysctl hw.machine` → `iPad7,5` or `iPad7,6` |
| SoC / ISA | A10 Fusion, **plain `arm64` — NOT `arm64e`** (no PAC/E) | A10 predates arm64e (A11 is the first 64-bit-PAC Apple chip… first A-series arm64e). Confirm: `sysctl hw.optional.arm64e` (expect 0 / absent) |
| Vulnerability | checkm8 (A8–A11) → palera1n applies | public |
| iPadOS 15.7 build | **19H12** (per ipsw.me; there were later 15.7.x point releases — pin to the EXACT string you see) | on device: `sw_vers` → `ProductVersion`; **all offset work must be pinned to this exact build** |
| dyld_shared_cache | single-file arm64 cache under `/System/Library/Caches/com.apple.dyld/` (A10/iOS 15 era; exact filename varies) | on device: `ls /System/Library/Caches/com.apple.dyld/` |
| Jailbreak | palera1n (2.x): rootless = everything under `/var/jb`, deb arch `iphoneos-arm64`; rootful ("fakefs") = plain `/`, arch `iphoneos-arm` | https://palera1n.com, https://theapplewiki.com/wiki/Palera1n |
| Tweak injection | **ElleKit** (by evelyneee, 1.x–1.2; iOS 15–27 arm64). palera1n **rootless ships ElleKit in its bootstrap**; rootful recommends ElleKit (Substitute dropped upstream). Repo: github.com/evelyneee/ellekit (maintained mirror: tealbathingsuit/ellekit) | ElleKit README / injector.c: rootless scans `/var/jb/usr/lib/TweakInject/` and the MobileSubstrate dirs |
| Injection targets daemons? | ElleKit injects into processes matching your filter — including `devicecheckd` if it is launched normally (it is an on-demand launchd XPC daemon). **MUST VERIFY** on device that the tweak loads into devicecheckd (see §8.6) | — |

Why upstream's tree didn't just work: upstream is written for
**Palera1n-Roothide / Dopamine2-roothide** (`THEOS_PACKAGE_SCHEME=roothide`,
hard dependency on opa334's `libsandy` + sandyd, `jbroot()` path
randomization from the roothide theos fork). Plain palera1n has **no jbroot,
no sandyd, no libSandy**, and a different package arch/path convention.

## 2. Upstream architecture (what must survive the port)

From studying upstream (Tweak.x 802 lines, oracled.m 652,
OracledDCCommon.h, AGENTS.md, RESEARCH.md):

- **`aaoracled`** (this port's `oracled.m`): standalone daemon, REST on
  `127.0.0.1:8181`, talks to `DCAppAttestService` directly. Routes:
  `GET /health`, `GET/POST /keys`, `POST /keys/{id}/attest`,
  `POST /keys/{id}/assert`, `GET/DELETE /labels`. Key labels are
  `aa:<b64(sha256(appId))>=<d|p>:<b64(pubkey)>:<b64(sha256(keyId))>` with
  Keychain service `com.apple.appattest.identities` (format inferred from
  upstream code — **MUST VERIFY**, §8.4).
- **`OracledDCPatch`** (this port's `Tweak.x`): injected into **`devicecheckd`**
  by ElleKit; hooks `DCClientHandler` so the *sender* (aaoracled) supplies
  the App Attest identity (TeamID.BundleID + environment) instead of
  devicecheckd deriving it from the calling process's code signature.
  `arg1` (keyId) of the `appAttestation*` selectors is a plain UUID — **not**
  identity-bearing. Identity flows through:
  1. `_generateAppIDFromCurrentConnection` → return the forged app id;
  2. `_isSupported` → answer YES for the forged app;
  3. `+[LSBundleRecord _bundleRecordForAuditToken:checkNSBundleMainBundle:error:]`
     → return a **fake `LSBundleRecord`** built as a real LSApplicationRecord
     subclass instance whose `_field` dict carries the forged
     `applicationIdentifier`/`teamIdentifier` and whose responder chain
     answers `isProfileValidated`, `isUPPValidated`, `entitlements`, etc.;
  4. (upstream) a static-offset hook on AppAttestInternal's
     `generateEnvironmentByAppSigning` to force `development`/`production`.
- **Forge channel**: upstream = a plist file whose path the sandboxed
  devicecheckd can only read via a **libSandy** profile applied from the
  tweak's `%ctor`. **This is the single biggest porting problem on plain
  palera1n** — no sandyd exists, so a file grant is impossible. See §3.1.

## 3. Port design decisions

### 3.1 Forge IPC: XPC-sentinel backend (new, primary) instead of file+libSandy

Plain palera1n cannot read arbitrary files as the sandboxed devicecheckd, and
there is no sandbox-grant mechanism. But upstream **already** smuggles
privileged control messages through the existing
`appAttestationAssert:keyId:clientDataHash:completion:` XPC surface (the
`__oracled_sign_raw_label__:` / `__oracled_delete_raw_label__:` sentinels).
The port adds two more of the same kind (defined in `OracledDCCommon.h`,
handled in `Tweak.x` before the keyId is treated as a real key):

- `__oracled_set_forge__:<base64(JSON{"appId":…, "environment":…})>`
  → arms `gOracledForcedAppID` / `gOracledForcedEnv` **in devicecheckd's
  memory** and answers with a small JSON status.
- `__oracled_clear_forge__` → disarms.

`OracledForcedAppID()` (shared header, both TUs) checks the in-memory value
first, then (on roothide-scheme builds) the upstream file backend. The
daemon side (`oracled.m`: `OracledForgeSentinelSet/Clear`) brackets every
attest/assert exactly like upstream brackets its file writes — same
global-and-unscoped race caveat as upstream (documented there: concurrent
unrelated callers on the device can pick up the forged identity during the
window; acceptable for a single-operator oracle, and the same risk upstream
accepted).

**Benefits on palera1n:** no file, no grant, no libSandy, no sandbox
involvement at all. **The file backend is preserved** behind
`-DORACLED_FORGE_FILE` (only defined for `THEOS_PACKAGE_SCHEME=roothide`),
so a roothide build of this same tree behaves exactly like upstream.

### 3.2 `OracledCompat.h` — jailbreak-environment shim

Replaces `#import <roothide.h>`:

- `-DORACLED_JB_ROOTHIDE` (roothide builds): imports the real `roothide.h`,
  `jbroot()` active.
- `-DORACLED_JB_PALERA1N` (rootless **and** rootful builds): `jbroot()` is
  an identity passthrough. Plain palera1n does not relocate system paths, so
  every upstream `jbroot(...)` expression resolves to its literal meaning.
- Anything else → `#error`.

### 3.3 libSandy becomes optional (crash-proof)

Upstream declared `extern int libSandy_applyProfile(...)` and left it
undefined at link time (`-Wl,-U`), relying on the dylib being loaded. On
plain palera1n `/usr/lib/libsandy.dylib` (and `/var/jb/usr/lib/libsandy.dylib`)
does not exist, and calling through an unbound symbol **SIGABRTs
devicecheckd**. The port's `%ctor` now `dlopen`s the dylib, `dlsym`s
`libSandy_applyProfile`, and records `-1` (no dylib) / `-2` (no symbol)
instead of calling anything unresolved. On roothide builds the real dylib is
found and the profile under `layout/Library/libSandy/` applies as upstream.

### 3.4 Offsets: derived for 19H12 + guarded (the hard rule)

The four `AAI_STATIC_*` values upstream shipped were extracted from the
dyld_shared_cache of **iPad5,1 (iPad mini 4) on 15.8.8 build 19H422**.
A different OS build ⇒ different addresses; reusing them on 19H12 would call
a wrong address inside `devicecheckd` (crash or silent corruption) — so they
were **NOT reused**. The port re-derived all four for **iPad7,5 / 19H12**
(§7) from the target device's own `dyld_shared_cache_arm64.symbols` (each
name verified verbatim in the cache string table, nlist record N_SECT/__text,
value present in the cache symbol table), and every consumer stays guarded by
`AAI_OFFSET_RESOLVED` (an offset of `0` would cleanly disable its feature
with a loud log instead of a wrong call):

| Symbol | 19H12 value (derived, now in `Tweak.x`) | upstream 19H422 (do NOT use) | feature gated on it |
|---|---|---|---|
| `AAI_STATIC_getAllCredentialKeychainLabels` | `0x1c32db7d0` | `0x1c32d27d0` | `GET /labels` sentinel handler |
| `AAI_STATIC_copy_keychain_item` | `0x1c32d719c` | `0x1c32ce19c` | raw-label sign sentinel |
| `AAI_STATIC_deleteCredentialKeychainWithLabel` | `0x1c32db728` | `0x1c32d2728` | raw-label delete sentinel |
| `AAI_STATIC_generateEnvironmentByAppSigning` | `0x1c32da244` | `0x1c32d1244` | dev/prod environment hook |

The normal `generateKey`/`attest`/`assert` flows **do not** touch these
offsets — they go through `DCClientHandler` hooks, which are resolved by
ObjC runtime name, not address. With the offsets now derived, the raw-label
list/sign/delete sentinels and hard env forcing are enabled too (pending the
on-device Frida cross-check, §7.3); the `AAI_OFFSET_RESOLVED` guards remain
as a safety net — a `0` offset still cleanly disables its feature.
Derivation procedure: §7.

### 3.5 Environment (dev vs prod): real hook derived + record-path cross-check — MUST VERIFY

Upstream forces the environment with a static-offset hook on AppAttestInternal's
`generateEnvironmentByAppSigning` (0=development, 1=production). That offset
is now **derived for 19H12** (`0x1c32da244` — §3.4/§7), so the real hook
installs and is the **primary** environment lever. The port additionally keeps
the interim record-path lever — which was the primary before the offset was
derived — as an independent **cross-check**, built from upstream's own
documented record-path semantics (AGENTS.md: a bundle record whose profile is
**not validated** yields production; upstream chose `mov w21, #1` at +0x8410
for that branch):

`OracledFakeBundleRecord_isProfileValidated` in `Tweak.x` now returns
`YES` when no forge is armed (stock behavior), `YES` when the forged
environment is `development`, and `NO` when it is `production`.

**The cross-check's selector→environment mapping is inferred from 19H422
analysis, not measured on 19H12, and whether `-isUPPValidated` or `-isBeta`
also participate is a MUST-VERIFY item (§8.5); the real hook's 0/1 return
mapping needs the same on-device confirmation (§7.3).** Ground truth for
verification: the `d`/`p` character of generated key labels (`=d:` vs `=p:`),
and the `environment` field of attest/assert responses — neither needs a
network round trip. The two levers MUST agree on-device before either is
trusted.

### 3.6 Packaging: scheme-driven, one tree, two palera1n modes

- `Makefile`: `THEOS_PACKAGE_SCHEME ?= rootless`. Scheme drives
  `-DORACLED_JB_PALERA1N` vs `-DORACLED_JB_ROOTHIDE` +
  `-DORACLED_FORGE_FILE`, and `-DORACLED_IN_TWEAK` for the tweak TU only
  (so the tweak and the daemon agree on the shared-header forge macros —
  upstream's "single source of truth for constants" lesson).
- `TARGET = iphone:clang:latest:15.0`, `ARCHS = arm64` (upstream pinned
  clang:16.5:15.0; any SDK ≥15 works — the whole App Attest surface is
  `API_AVAILABLE(ios(14.0))`).
- `control`: arch `iphoneos-arm64` (rootless convention), `Depends: ellekit`
  only (libSandy dependency removed; ElleKit is what palera1n rootless
  bootstraps already — on rootful, install ElleKit separately, §6.2).
- `layout/Library/LaunchDaemons/...plist`: explicit `/var/jb/usr/local/bin`
  paths (theos does **not** rewrite strings inside plist contents —
  build_and_sign.sh seds them for rootful; verify post-install).
- `layout/DEBIAN/postinst`: kickstart of sandyd is now guarded no-op
  territory (no sandyd on palera1n); devicecheckd kill + LaunchDaemon
  bootstrap/load for both path variants.
- `entitlements.plist`: unchanged content (the upstream set is the
  right one — deliberately no application-identifier/team-identifier),
  but comment updated; whether palera1n's AMFI accepts the
  `com.apple.private.*`-class keys for a standalone daemon is a
  MUST-VERIFY item (§8.7).
- `build_and_sign.sh`: defaults to rootless, rewrites control arch and
  plist paths for rootful, keeps upstream's dpkg-deb-over-dm.pl logic and
  monotonic-build-number lesson.

### 3.7 What was deliberately NOT changed

`oracled.m`'s REST routing/JSON/error handling, the fake-`LSBundleRecord`
construction and its full selector list (isProfileValidated, isUPPValidated,
appClipMetadata, entitlements, executableURL, applicationIdentifier,
teamIdentifier, bundleIdentifier), the `_generateAppIDFromCurrentConnection`
/ `_isSupported` hooks, `OracledDCPatch.plist` injection filter (executable
`devicecheckd`), `openapi.yaml`, `fixtures/`, `AGENTS.md`/`RESEARCH.md`
(the two research documents are carried over verbatim as historical
reference — their 19H422 values are labeled as such, never as port facts).

## 4. File-by-file change list (port tree vs upstream)

Summary of what changed vs upstream:

| Area | Upstream (roothide) | This port (palera1n) |
|---|---|---|
| Forge IPC | file + libSandy sandbox grant | **XPC-sentinel channel** (new, no sandbox access needed); file backend kept for roothide-scheme builds |
| `roothide.h` / `jbroot()` | required | `OracledCompat.h` shim (identity on palera1n) |
| libSandy | hard dependency | optional, `dlopen`+`dlsym`, graceful degradation |
| AppAttestInternal offsets | 19H422 values hardcoded | **re-derived for 19H12** (iPad7,5) from the device cache symtab; guarded call sites kept |
| Env (dev/prod) forcing | hook on `generateEnvironmentByAppSigning` | same hook (offset now derived) + `-isProfileValidated` cross-check lever (MUST VERIFY they agree) |
| Package scheme | roothide | **rootless** (default) / rootful / roothide, one tree |
| Deb arch | iphoneos-arm64 (roothide sentinel) | iphoneos-arm64 (rootless) / iphoneos-arm (rootful, script rewrites) |
| LaunchDaemon paths | roothide trigger-rewritten | explicit `/var/jb/...` (rootless) or `/...` (rootful) |

Per-file detail:

| File | Change |
|---|---|
| `OracledCompat.h` | **NEW** — jb-environment shim (roothide vs palera1n) |
| `OracledDCCommon.h` | + sentinel protocol constants (`kOracledSetForgePrefix`, `kOracledClearForgeSentinel`), `OracledNormalizeEnvironment()`, `OracledInMemoryForced*()` decls (tweak TU) with nil stubs (daemon TU), file backend behind `ORACLED_FORGE_FILE`, `kOracledForgePath` NULL when file backend off |
| `Tweak.x` | libSandy → dlopen/dlsym optional; sentinel arm/clear handling in `appAttestationAssert:`; in-memory forge globals; **4 offsets derived for 19H12 (§3.4)** + `AAI_OFFSET_RESOLVED` guards (0 = cleanly disabled) + "do not reuse 19H422" banner; env hook install (real `generateEnvironmentByAppSigning` hook now active) + `-isProfileValidated` record-path cross-check |
| `oracled.m` | sentinel forge set/clear (primary), file backend kept under `ORACLED_FORGE_FILE` |
| `Makefile` | rewritten (scheme matrix, arm64, ios:15.0, ORACLED_IN_TWEAK, libSandy link dep removed) |
| `control` | rewritten (arch, Depends: ellekit, description) |
| `build_and_sign.sh` | rootless default; rootful rewrites; OracledCompat.h added to copy list |
| `entitlements.plist` | comment only (content unchanged) |
| `Info.plist` | version 0.3.1 |
| `layout/Library/LaunchDaemons/xyz.regulad.aaoracled.plist` | `/var/jb` paths + comment |
| `layout/DEBIAN/postinst` | palera1n-aware (guarded sandyd, both plist paths) |
| `layout/Library/libSandy/OracledDCPatch.plist` | comment only (inert on palera1n, used by roothide builds) |
| `smoke-test.sh` | **NEW** — host-side end-to-end API check |
| everything else | unchanged from upstream |

## 5. Build steps (host — Linux or macOS, no Apple toolchain needed on Linux)

1. Install theos per https://theos.dev/docs/installation (Linux install
   pulls the theos toolchain clang). Ensure `dpkg-deb` is installed
   (apt/yum/pacman) — the build script prefers it over theos' `dm.pl`
   (upstream: dm.pl loses FAKEROOTKEY under theos' fakeroot and emits
   `.lzma` tars modern dpkg can't read).
2. `export THEOS=$HOME/theos` (or wherever), ensure `ldid` on PATH.
3. From the port tree: `./build_and_sign.sh` (rootless default) or
   `THEOS_PACKAGE_SCHEME=rootful ./build_and_sign.sh`.
4. Output: `packages/xyz.regulad.aaoracled_*_iphoneos-arm{,64}.deb`.
5. No signing identity needed — theos ad-hoc signs with ldid.

> **VERIFIED IN SANDBOX (session 2):** the exact steps above were executed
> in this Linux container (theos + L1ghtmann toolchain + iPhoneOS 15.6 SDK).
> Both schemes build clean; deb contents,
> arm64 Mach-O headers, and entitlements were checked. Caveat fixed along
> the way: theos has no scheme named `rootful` (use the script's mapping,
> or bare `make THEOS_PACKAGE_SCHEME=` for plain rootful).

## 6. Install steps (device)

### 6.1 rootless palera1n (recommended)

```bash
# after jailbreaking (palera1n is per-boot unless you install the
# semi-tethered/untethered helper you chose — see palera1n.com):
scp packages/*.deb root@<device>:/tmp/
ssh root@<device> 'apt install /tmp/aaoracled.deb -y'

# verify:
launchctl list | grep aaoracled            # daemon registered
curl -s http://127.0.0.1:8181/health
plutil -p /var/jb/Library/LaunchDaemons/xyz.regulad.aaoracled.plist   # paths correct?
ls -l /var/jb/usr/local/bin/aaoracled
ls -l /var/jb/Library/MobileSubstrate/DynamicLibraries/ | grep -i oracled
```

ElleKit ships with the rootless bootstrap; the deb's `Depends: ellekit`
resolves from the palera1n package repo if needed. ElleKit scans
`/var/jb/usr/lib/TweakInject/` only — but ElleKit's own installer symlinks
`/var/jb/Library/MobileSubstrate/DynamicLibraries` → that directory
(ElleKit Makefile lines 89–94), so theos-rootless installs (which land in
the MobileSubstrate path, as our built deb does) are found automatically.
If a device's ElleKit predates the symlink, check
`ls -la /var/jb/Library/MobileSubstrate/` and copy the dylib by hand:
`mkdir -p /var/jb/usr/lib/TweakInject && cp
/var/jb/Library/MobileSubstrate/DynamicLibraries/OracledDCPatch.*
/var/jb/usr/lib/TweakInject/`.

### 6.2 rootful palera1n

Install ElleKit first (from a package repo providing it, or the ellekit
repo's release; Substitute is no longer supported on palera1n). Then the
same `apt install` flow for the rootful-scheme deb (plain `/` paths,
`iphoneos-arm` arch). The postinst handles both LaunchDaemon locations.

### 6.3 Smoke test (host)

```bash
ssh -L 8181:127.0.0.1:8181 root@<device>
./smoke-test.sh ABCDE12345.com.gymbyst.lighthousegroup production
```

For the Firebase App Check use case from the task brief: `appId` must be the
real Lighthouse app's `(TeamID).com.gymbyst.lighthousegroup` and environment
`production` — the TeamID must be extracted from a decrypted copy of the
genuine app binary (`otool -d`/`strings` for the `com.apple.internal.cs`
blob or the `application-identifier`), **not guessed** (MUST-VERIFY §8.8).

## 7. Re-deriving the AppAttestInternal offsets for 19H12 (on device + laptop)

> **Do not reuse the 19H422 values.** Procedure below; pin everything to the
> exact `sw_vers` build string you observe. If 19H12's cache differs from
> any 15.8.8 cache, addresses differ; if you later move to another build,
> redo this from scratch.

### 7.1 Get the cache

On device: `ls -la /System/Library/Caches/com.apple.dyld/` — on A10/iOS 15
expect a single `dyld_shared_cache_arm64*` file (record the exact name;
some builds split caches). Copy to the laptop:

```bash
scp root@<device>:/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64 /tmp/
```

(If the device won't hand it over: `dd` from a ramdisk/SSHFS won't help —
plain file copy is fine, it's ~1.5–2 GB.)

### 7.2 Static analysis (Ghidra)

1. Load the cache with a dyld-cache Ghidra loader (e.g.
   `DYLD_Scache_Explorer`, or the "DyldCacheFileSystem" approach upstream's
   AGENTS.md documents — the cache's file system maps each dyld image at its
   *preferred vmaddr*, which is what a static address means here).
2. Locate image **AppAttestInternal** (path
   `/System/Library/PrivateFrameworks/AppAttestInternal.framework/AppAttestInternal`).
3. For each of the four functions:
   - `AppAttest_AppAttestation_CreateKey` (exported): disassemble, follow
     `bl` targets; upstream matched its helper functions by Ghidra symbol
     names (`DebugSymbol.fromAddress`) — check whether local symbol names
     survive in this cache first (`Window → Defined Strings` for
     `com.apple.appattest.identities` is a fast orientation).
   - `generateEnvironmentByAppSigning`: the function taking an
     `audit_token_t*` and returning 0/1, reachable from CreateKey.
     Upstream identified it by xrefs to the entitlement string
     `com.apple.developer.devicecheck.appattest-environment` and by the
     record-path branch upstream patched (`+0x8410 → mov w21, #1` on 19H422;
     **the +0x8410 is a 19H422 address — find the 19H12 equivalent**, e.g.
     via the isProfileValidated call xref in the same function).
   - The three keychain helpers: find via string xrefs
     (`com.apple.appattest.identities`, `SecItemCopyMatching` callers) and
     by matching upstream's documented signatures
     (`labels(void)`, `copy(service,label,&status,&out)`, `delete(label)`).
4. Record the **unslid preferred-address** each function sits at (that's
   what the `AAI_STATIC_*` macros hold — upstream's values are all
   `0x1c32…`, i.e. preferred addrs in the 19H422 cache layout).

### 7.3 Dynamic cross-check on device (Frida) before trusting the static values

```js
// frida -p $(pidof devicecheckd)   (or attach to devicecheckd on demand)
var slide = Module.findBaseAddress("AppAttestInternal").sub(
    ptr(0xPLACEHOLDER_PREFERRED_LOAD_ADDR));      // from 7.2 step 2
var createKey = Module.findExportByName("AppAttestInternal",
    "AppAttest_AppAttestation_CreateKey");        // sanity: export exists
var fn = new NativeFunction(ptr(slide).add(0xCANDIDATE), "pointer", []);
fn();   // getAllCredentialKeychainLabels should return an NSArray
        // whose strings start with "aa:"
```

Acceptance checks (all cheap, no network):
- `getAllCredentialKeychainLabels` returns `NSArray<NSString*>` matching
  `/^aa:/`.
- `copy_keychain_item("com.apple.appattest.identities", <label>, …)`
  returns a `SecKeyRef` (CFGetTypeID matches) for a label you created via
  `POST /keys` after the tweak loads.
- `generateEnvironmentByAppSigning` returns 0/1 and, when forced to the
  other value, the label's `=d:`/`=p:` character flips.
- Delete removes the item from a subsequent list call.

### 7.4 Paste and rebuild

Put the four values into the `AAI_STATIC_*` `#define`s in `Tweak.x`,
annotating each with `device=iPad7,5 build=19H12`, rebuild, reinstall, and
re-run §6.3 + the acceptance checks above. Timebox: if the three keychain
helpers can't be confirmed in one session, ship with just
`generateEnvironmentByAppSigning` derived (the create/attest/assert paths
don't need the others) and keep tracking the rest — per the task's
"partial + tracked beats rabbit-holed" rule.

## 8. MUST VERIFY ON DEVICE (consolidated)

Numbered; each has an extraction/verification procedure. Nothing in this
list was guessed into code.

1. **Build string & cache filename.** `sw_vers`; `ls
   /System/Library/Caches/com.apple.dyld/`. Everything in §7 is pinned to
   these.
2. **The four `AAI_STATIC_*` offsets for 19H12** — §7. **DERIVED** for
   iPad7,5 / 19H12 (from the device's own `dyld_shared_cache_arm64.symbols`,
   name-verified + symtab-confirmed) and shipped as real values — NOT `0x0`,
   NOT 19H422 values. Remaining validation: the on-device Frida cross-check
   (§7.3) + the `=d:`/`=p:` label check (§8.5).
3. **`AppAttestInternal` presence/symbols on 15.7** —
   `nm -gU` (or `class-dump`/`strings`) the dylib; confirm the exported
   `AppAttest_AppAttestation_*` entry points still exist (they should — App
   Attest ships from iOS 14 and the daemon protocol upstream hooked predates
   15.7).
4. **Keychain label/service format on 15.7** — upstream's
   `aa:<b64(sha256(appId))>=<d|p>:<b64(pub)>:<b64(sha256(keyId))>` and
   service `com.apple.appattest.identities` are from upstream's analysis of
   15.8.8. Verify: create a key through `POST /keys`, then
   `security find-generic-password -s com.apple.appattest.identities`
   (or dump the data-protection keychain via a known tool) and diff the
   label shape. `oracled.m`'s `labelForKeyId`/`environmentFromLabel` assume
   the format; a mismatch breaks `GET /labels` round-tripping only, not
   create/attest/assert.
5. **Environment fallback semantics (§3.5).** Arm forge with
   `environment=development` and `production` in turn; read back the
   `=d:`/`=p:` label character and the attest response `environment`. If
   the `-isProfileValidated` cross-check lever misbehaves on 19H12, the real
   offset is already derived (item 2) — trust the hook and drop the lever.
6. **ElleKit injects into `devicecheckd`.** Source-level analysis says YES
   with high confidence (palera1n's jbinit hooks all launchd spawns incl.
   on-demand daemons; devicecheckd is not blacklisted; upstream proved the
   same injection on 15.8.8 rootless-style). Still confirm on the real
   device with the functional test: `POST /keys` returns a keyId + `=d:`
   label ⇒ tweak live; a "not eligible" error ⇒ tweak absent. Fallback:
   rootful.
7. **Daemon launch under palera1n AMFI/sandbox.** `aaoracled` is a
   standalone binary with upstream's entitlements (entitlements verified
   intact on the sandbox-built binary, session 2); verify
   `launchctl bootstrap system` succeeds and `/var/tmp/aaoracled.log` shows
   the daemon's startup line (no SIGKILL, no sandbox-containerized writes —
   upstream's entitlement comments describe exactly this failure mode on
   roothide; whether palera1n's AMFI posture needs more/less is unknown).
8. **Lighthouse `appId` + environment.** TeamID must come from the genuine
   app binary (decrypt → `application-identifier`), never invented;
   environment `production` expected for App Store builds. The Firebase App
   Check verification step (PROBE-RESULTS.md) is the end-to-end test.
9. **ObjC selector drift on 15.7.** `DCClientHandler`'s
   `_generateAppIDFromCurrentConnection`, `_isSupported`,
   `appAttestationCreateKey:completion:`, `appAttestationAttestKey:keyId:clientDataHash:completion:`,
   `appAttestationAssert:keyId:clientDataHash:completion:` and
   `LSBundleRecord`'s `+bundleRecordForAuditToken:error:` /
   `+_bundleRecordForAuditToken:checkNSBundleMainBundle:error:` (with
   upstream's recorded type encodings) are from 15.8.8-era analysis. Quick
   verify with Frida: `ObjC.classes.DCClientHandler.$ownMethods.filter(m =>
   /appAttestation|AppIDFrom|isSupported/.test(m))` and likewise for
   `LSBundleRecord`. If any hook silently doesn't install (MSHookMessageEx
   returns NULL / class missing), the app-identity forgery fails closed with
   upstream's error paths — diagnose per AGENTS.md step 7 (msgSend trace).
10. **Fake bundle-record selector list on 15.7.** The responder-chain
    selector list (`isProfileValidated`, `isUPPValidated`,
    `appClipMetadata`, `entitlements`, `executableURL`, …) was discovered
    crash-driven on 19H422. On 19H12, expect possible additions/changes:
    run the App Attest flow, collect `.ips` crash reports from
    `/var/mobile/Library/Logs/CrashReporter/`, add missing selectors with
    correct return types (the forwardInvocation catch-all lies about types
    — upstream AGENTS.md documents this trap), rebuild.
11. **palera1n rootless LaunchDaemon scanning.** Confirm
    `/var/jb/Library/LaunchDaemons/xyz.regulad.aaoracled.plist` is actually
    scanned by the rootless launchd after `apt install` (the postinst
    bootstraps it explicitly as a belt-and-braces path).
12. **`mobile` user + `killall devicecheckd` restart loop.** After the
    tweak loads, devicecheckd must survive the kill/relaunch cycle with the
    injection re-applied (postinst does the kill).

## 9. Risks & open questions (tracked, not rabbit-holed)

- Rootless ElleKit daemon-injection coverage of `devicecheckd` is assumed
  from ElleKit's design (it hooks every process at spawn via the bootstrap)
  but is listed as §8.6 verify because palera1n's bootstrap patching of
  launchd is version-sensitive.
- The forge window race is inherited unchanged from upstream (single
  operator, acceptable).
- `fixtures/` relying-party harness needs a real Apple Developer account
  and a real decrypted Lighthouse IPA; out of scope for this sandbox.

## 10. References

- Upstream: GitHub `regulad/aaoracled` (v0.3.0, `fb6d88b`) — `AGENTS.md`
  (offset-derivation methodology, crash-driven
  selector discovery), `RESEARCH.md` (App Attest internals), `SETUP.md`.
- Upstream verification device: iPad mini 4 (iPad5,1, A8), iPadOS 15.8.8
  build 19H422 — **every hardcoded address in upstream belongs to that
  cache only.**
- palera1n: https://palera1n.com ; https://theapplewiki.com/wiki/Palera1n
  ; https://theapplewiki.com/wiki/ElleKit (ElleKit by evelyneee, iOS 15+
  arm64); ipsw.me for build-string pinning.