#!/bin/bash
# Boot-gate a candidate gateway.yaml against the real binary with a LIVE Postgres.
# A dead-Postgres throwaway CANNOT catch desktop-block refusals: the binary validates
# the managed block AFTER connecting to its store.
# Usage: scripts/lane-bootgate.sh <image> <config.yaml> [log]
#   e.g. scripts/lane-bootgate.sh dev-gateway /tmp/candidate.yaml
# Prints the binary's whole output (all of it is stderr), then a VERDICT line; [log] keeps a copy.
# Needs the dev compose stack up (dev_default network + the postgres service).
set -u
IMG=$1; CFG=$2; OUT=$(mktemp)
# The gateway refuses an empty config, and macOS sed copies a folder as one.
[[ -f $CFG && -s $CFG ]] || { rm -f "$OUT"; echo "VERDICT: HARNESS FAILED -- no config in $CFG"; exit 2; }
# Here and not in $TMPDIR, because some Docker VMs share only the home folder.
mkdir -p .out; COPY=$(mktemp "$PWD/.out/bootgate.XXXXXX")
# In this container localhost:5556 isn't the stack's Dex, so the copy that boots gets an issuer that
# answers. The issuer isn't what this tests.
sed 's#http://localhost:5556/dex#https://accounts.google.com#' "$CFG" >"$COPY" ||
  { rm -f "$OUT" "$COPY"; echo "VERDICT: HARNESS FAILED -- can't read $CFG"; exit 2; }
chmod 644 "$COPY"   # mktemp makes it 600, and the container runs as another user
timeout 45 docker run --rm --network dev_default \
  -e GATEWAY_POSTGRES_URL=postgresql://postgres:dev@postgres:5432/claude_gateway \
  -e GATEWAY_JWT_SECRET=dev-jwt-secret-at-least-32-bytes-long-000 \
  -e GATEWAY_OIDC_CLIENT_SECRET=dev -e GATEWAY_UPSTREAM_KEY=dev \
  -e UPSTREAM_API_KEY=dev -e OIDC_CLIENT_SECRET=dev \
  -e OTHER_UPSTREAM_KEY=dev \
  -e GATEWAY_ADMIN_WRITE_KEY=dev-admin-write-key-32-bytes-minimum-000 \
  -v "$COPY":/etc/claude/c.yaml:ro --entrypoint /usr/local/bin/claude \
  "$IMG" gateway --config /etc/claude/c.yaml >"$OUT" 2>&1
rm -f "$COPY"
echo "--- gateway output ($IMG, $CFG) ---"; cat "$OUT"; echo "--- end ---"
[[ -n ${3:-} ]] && cp "$OUT" "$3"
# A successful boot LISTENS FOREVER, so the timeout above is the exit path, not an error.
# Distinguish a REFUSAL from a broken harness FIRST. A missing image, an absent dev_default
# network or a dead docker daemon also produces no `listening` -- reporting that as REFUSED
# would move a perfectly good key into GATEWAY_DESKTOP_REFUSED, and Desktop would stop getting it.
# An issuer that can't be reached also lands here, because the gateway reads its discovery document
# when it starts. So does an unresolved ${REF}: the binary says "undefined env var in config:
# NAME", which has neither word. A schema refusal (an unknown top-level or models: key) says
# "Unrecognized key(s) in object" and no "invalid".
if ! grep -qE 'invalid|Unrecognized key|listening' "$OUT"; then
  echo "VERDICT: HARNESS FAILED -- no verdict. None of 'invalid', 'Unrecognized key', 'listening':"
  sed -n '1,20p' "$OUT"
  rm -f "$OUT"; exit 2
fi
# Refusals are STAGED by class (app/control_plane/fleet.py, above GATEWAY_DESKTOP_ACCEPTED), and
# one class -- "Bootstrap intake dropped ..." -- WARNS AND LISTENS. A run that listens after a drop must never come out
# as BOOTS: the dropped key would be classified ACCEPTED and served to nobody.
if grep -q listening "$OUT"; then
  if grep -q dropped "$OUT"; then echo "VERDICT: PASS-WITH-DROP (BOOTS-WITH-DROP) -- it boots, but a key was dropped, not accepted"; rc=3
  else echo "VERDICT: PASS (BOOTS)"; rc=0; fi
else
  echo "VERDICT: FAIL (REFUSED) -- the refusal lines, so the reason travels with the verdict:"
  grep -E 'invalid|Unrecognized key' "$OUT" | head -20
  rc=1
fi
rm -f "$OUT"
exit $rc
