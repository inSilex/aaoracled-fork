# aaoracled (fork)

This is a **fork of [regulad/aaoracled](https://github.com/regulad/aaoracled)**
by [Parker Wahle](https://github.com/regulad). Upstream is a daemon that
turns a jailbroken iOS/iPadOS device into an App Attest *oracle*: a tweak
patching `devicecheckd` so it accepts a caller-supplied App ID regardless of
the caller's real code-signing identity, plus a REST daemon (`aaoracled`)
driving `DCAppAttestService` directly. The original research background and
server-side mitigation guidance live in the upstream README.

## This fork's goal

Port upstream v0.3.0 — which targets an **iPad mini 4 (iPad5,1) on iPadOS
15.8.8 (19H422) with roothide** — to an **iPad 6th generation (iPad7,5, A10
Fusion, arm64) on iPadOS 15.7 (19H12) jailbroken with palera1n**.

What the port changed:

- **Forge IPC:** new XPC-sentinel channel (no sandbox access needed, so it
  works on plain palera1n); the upstream file backend is kept for
  roothide-scheme builds.
- **Compatibility shim:** `roothide.h`/`jbroot()` replaced by
  `OracledCompat.h` (identity on palera1n); libSandy demoted to optional
  (`dlopen`+`dlsym`, graceful degradation).
- **Offsets:** the four hardcoded `AppAttestInternal` offsets re-derived for
  iPad7,5 / 19H12 from the device's own dyld shared-cache symbol table.
  `PORTING-NOTES.md` carries the authoritative values and the remaining
  MUST-VERIFY list.
- **Packaging:** rootless (default) / rootful / roothide from one tree, with
  explicit `/var/jb` LaunchDaemon paths; plus a `smoke-test.sh` for on-device
  verification.

Everything else — the identity-forgery hooks, the fake bundle record, the
HTTP API — is upstream's, unchanged apart from notes marked `PORT` in the
source. The authoritative supporting document is
[`PORTING-NOTES.md`](PORTING-NOTES.md).

## Building

Requires the theos toolchain ([theos.dev](https://theos.dev)); device setup
details are in [`PORTING-NOTES.md`](PORTING-NOTES.md).

```bash
./build_and_sign.sh                            # rootless (default)
THEOS_PACKAGE_SCHEME=rootful ./build_and_sign.sh   # rootful
FINALPACKAGE=1 ./build_and_sign.sh             # release build
```

This produces a `.deb` in `packages/`; copy it to the device with `scp` and
install with `apt install`. **Only install on the exact device/build this
port targets** — the AppAttestInternal offsets are only valid for one
`dyld_shared_cache` build (see `PORTING-NOTES.md`).

## Use

The full HTTP surface is documented as an OpenAPI 3.1 contract in
[`openapi.yaml`](openapi.yaml). Once installed, `aaoracled` listens on
`127.0.0.1:8181` on the device — reach it over an SSH tunnel
(`ssh -L 8181:127.0.0.1:8181 <device-alias>`) or `curl` it directly from an
on-device shell.

The three core routes mirror Apple's own `DCAppAttestService` one-for-one —
`generateKey`, `attestKey` and `generateAssertion` — because the point is that
a stub `DeviceCheck.framework` should be able to forward to this daemon
instead of to a real `devicecheckd`. They are **separate calls**, exactly as
they are in the framework.

Request bodies are closed: any field a route does not accept is a `400`
naming it, rather than being silently ignored.

A helper for the percent-encoding, since both `keyId`s and keychain labels
are standard base64 and `/` must become `%2F` in a path:

```bash
API=http://127.0.0.1:8181
enc() { python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$1"; }
cdh() { openssl rand -base64 32; }   # in real use: base64(SHA-256(server challenge))
```

**1. `generateKey` — mint a key under any App ID you choose.** This is the
core oracle primitive: `appId` is caller-chosen, and nothing about this
process is legitimately provisioned for it. No attestation and no Apple
round trip happen here.

```bash
KEYID=$(curl -s -X POST $API/keys \
  -H 'Content-Type: application/json' \
  -d '{"appId": "ABCDE12345.com.example.myapp", "environment": "development"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["keyId"])')
```

**2. `attestKey` — attest it over a server challenge.** This is the Apple CA
round trip. The `appId` must match the one the key was minted under; passing a
different one is undefined behaviour.

```bash
curl -s -X POST "$API/keys/$(enc "$KEYID")/attest" \
  -H 'Content-Type: application/json' \
  -d "{\"appId\": \"ABCDE12345.com.example.myapp\", \"clientDataHash\": \"$(cdh)\"}"
```

There is deliberately no `environment` field here — it was burned into the
key at mint time and is read back off the device, so a mint/attest mismatch
cannot be expressed.

**3. `generateAssertion` — sign subsequent requests with the attested key.**
Returns the CBOR `{signature, authenticatorData}` a relying party expects.
devicecheckd builds `authenticatorData` itself, including the key's
monotonically incrementing counter.

```bash
curl -s -X POST "$API/keys/$(enc "$KEYID")/assert" \
  -H 'Content-Type: application/json' \
  -d "{\"appId\": \"ABCDE12345.com.example.myapp\", \"clientDataHash\": \"$(cdh)\"}"
```

Asserting with a key that was never attested fails with
`DCErrorInvalidKey` (`com.apple.devicecheck.error` code `3`).

### `/labels` — device-wide credential access

`/keys` above is the framework surface, addressed by `keyId`. `/labels` is a
**separate hierarchy** for the privileged device-wide keychain surface,
addressed by an opaque AppAttestInternal label. It has no framework
counterpart at all — it exists only because `devicecheckd` is compromised, and
no stub framework would ever call it.

The two identifiers are not interchangeable: `POST /keys` returns a `keyId`,
`GET /labels` returns labels. Labels always begin `aa:`, and passing a `keyId`
to a `/labels` route is a `400` rather than a silent no-op.

List every App Attest credential on the device — not just ones `aaoracled`
minted (see Vulnerability & Mitigation below):

```bash
curl -s $API/labels
```

Delete one permanently:

```bash
LABEL='aa:9Ur1MdQmPZZbOLudX+0T2lAbouGfiPZH1GQOIRyp88Y=d:...'
curl -s -X DELETE "$API/labels/$(enc "$LABEL")"
```

This is idempotent by Apple's own design: it reports success whether or not
the credential was present, because `_delete_keychain_item` treats
`errSecItemNotFound` as success. That applies to real labels only — a value
that isn't label-shaped is rejected.

> **Removed in 0.3.0:** `POST /keys/{key}/sign`, which produced a raw ECDSA
> signature over arbitrary bytes with no identity and no counter. Its only
> real use was assembling an assertion client-side, and
> `POST /keys/{keyId}/assert` now produces a genuine one. The underlying
> capability — a compromised `devicecheckd` can sign with any credential on
> the device — still exists in the tweak and remains a finding; only the HTTP
> route is gone.

## License

All original work in this repository is licensed under
[AGPLv3](./LICENSE.md).
