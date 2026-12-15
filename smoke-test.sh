#!/usr/bin/env bash
# smoke-test.sh — host-side end-to-end check of the ported aaoracled daemon.
# Run from the build laptop with an SSH tunnel up:
#   ssh -L 8181:127.0.0.1:8181 root@<device>
# Usage:
#   ./smoke-test.sh <TeamID>.<BundleID> [development|production]
# e.g.  ./smoke-test.sh ABCDE12345.com.gymbyst.lighthousegroup production
set -euo pipefail
API="${API:-http://127.0.0.1:8181}"
APPID="${1:?usage: smoke-test.sh <TeamID.BundleID> [env]}"
ENV="${2:-development}"

jget() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "== health =="
curl -sf "$API/health" | python3 -m json.tool

echo "== generateKey (appId=$APPID env=$ENV) =="
KEYID=$(curl -sf -X POST "$API/keys" -H 'Content-Type: application/json' \
  -d "{\"appId\": \"$APPID\", \"environment\": \"$ENV\"}" | jget "['keyId']")
echo "keyId: $KEYID"
ENC=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$KEYID")

echo "== attest (clientDataHash = 32 random bytes) =="
CDH=$(openssl rand -base64 32)
curl -sf -X POST "$API/keys/$ENC/attest" -H 'Content-Type: application/json' \
  -d "{\"appId\": \"$APPID\", \"clientDataHash\": \"$CDH\"}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("attestation:", d["attestation"][:64], "... env:", d["environment"])'

echo "== assert =="
CDH2=$(openssl rand -base64 32)
curl -sf -X POST "$API/keys/$ENC/assert" -H 'Content-Type: application/json' \
  -d "{\"appId\": \"$APPID\", \"clientDataHash\": \"$CDH2\"}" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("assertion:", d["assertion"][:64], "...")'

echo "== labels (environment must read back as '$ENV' for the new key) =="
curl -sf "$API/labels" | python3 -m json.tool

echo
echo "If attest/assert returned DCErrorInvalidKey or 'Application not eligible' (-4),"
echo "the tweak is loaded but the identity path is failing — check devicecheckd logs"
echo "and the PORTING-NOTES.md MUST-VERIFY list before anything else."