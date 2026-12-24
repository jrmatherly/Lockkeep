#!/bin/sh
# Export every PUBLISHED control-plane version into a git repository: one commit + one tag
# (v<id>) per version, in publish order. The repository is a record and a recovery seed, not a
# source to deploy from. Runs on a schedule, on a stock alpine/git image (git +
# openssh client + BusyBox wget/tar/sed; no jq, no python), so: POSIX sh, BusyBox-safe
# flags only. Writes only under /tmp (readOnlyRootFilesystem).
#
# The repo's TAG SET is the cursor: ids are draft-creation order, not publish order, so a
# "since=<id>" cursor would skip a draft published late. A tag whose recorded rendered_sha
# differs from the listing's means the ids were rewound (a database restore) -- stop, never overwrite.
#
# Env: CONSOLE_URL (the console's in-cluster Service), EXPORT_TOKEN (CONTROL_PLANE_EXPORT_TOKEN, the
# read-only bearer -- never the supervisor token), REPO_URL (git URL, carrying no credential;
# a path in tests), BRANCH (main), WORK_DIR (/tmp/export). To push over HTTPS, inject
# a git credential helper through GIT_CONFIG_*. To push over ssh, set SSH_KEY_PATH (a mounted
# deploy key) + KNOWN_HOSTS_PATH (the pinned host key).
set -eu
: "${CONSOLE_URL:?}" "${EXPORT_TOKEN:?}" "${REPO_URL:?}"
BRANCH="${BRANCH:-main}"
WORK="${WORK_DIR:-/tmp/export}"
LIST="/tmp/versions.$$.ndjson"
AUTH="Authorization: Bearer $EXPORT_TOKEN"
export HOME=/tmp    # git + ssh need a writable home under readOnlyRootFilesystem

if [ -n "${SSH_KEY_PATH:-}" ]; then
  # A Secret mount is root-owned and world-readable; ssh refuses that. Copy under a private
  # umask (no readable window), as two statements: `a && b` is exempt from set -e.
  (umask 077; cp "$SSH_KEY_PATH" /tmp/deploy-key)
  chmod 0400 /tmp/deploy-key
  export GIT_SSH_COMMAND="ssh -i /tmp/deploy-key -o IdentitiesOnly=yes \
-o UserKnownHostsFile=${KNOWN_HOSTS_PATH:?} -o StrictHostKeyChecking=yes -o BatchMode=yes"
fi

fetch() {   # fetch URL OUTFILE -- BusyBox wget on alpine/git, curl (or GNU wget) on macOS
  # Name the failing URL ourselves: GNU wget -q is message-less on a 401 (exit 6);
  # BusyBox wget and curl -S do print, but the contract must not depend on which.
  if command -v wget >/dev/null 2>&1; then
    wget -q -T 30 --header="$AUTH" -O "$2" "$1" \
      || { echo "export: fetch failed: $1 (wget exit $?)" >&2; return 1; }
  else
    curl -fsS -m 30 -H "$AUTH" -o "$2" "$1" \
      || { echo "export: fetch failed: $1 (curl exit $?)" >&2; return 1; }
  fi
}

# The sha field is whatever the console recorded (hex in production; tests use labels).
sha_of() { sed -n 's/.*"rendered_sha": *"\([^"]*\)".*/\1/p'; }

rm -rf "$WORK" "$LIST"
# Distinguish "empty repo" (exit 2: no such branch) from "cannot reach/auth" (other codes):
# only the former may start a new history; the latter must fail with git's own message.
if git ls-remote --exit-code --heads "$REPO_URL" "$BRANCH" >/dev/null; then
  git clone -q --branch "$BRANCH" "$REPO_URL" "$WORK"
else
  rc=$?
  if [ "$rc" -ne 2 ]; then
    echo "export: cannot reach $REPO_URL (git exit $rc)" >&2
    exit "$rc"
  fi
  git init -q -b "$BRANCH" "$WORK"
  git -C "$WORK" remote add origin "$REPO_URL"
fi
git -C "$WORK" config user.name "gateway-export"
git -C "$WORK" config user.email "gateway-export@example.com"

fetch "$CONSOLE_URL/internal/config/versions" "$LIST"
n=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  id=$(printf '%s' "$line" | sed -n 's/^{"id": *\([0-9][0-9]*\).*/\1/p')
  sha=$(printf '%s' "$line" | sha_of)
  if [ -z "$id" ] || [ -z "$sha" ]; then
    # A line this script cannot read is a contract change, never "nothing new".
    echo "export: cannot parse listing line: $line" >&2
    exit 4
  fi
  if git -C "$WORK" rev-parse -q --verify "refs/tags/v$id" >/dev/null 2>&1; then
    if ! git -C "$WORK" cat-file -e "v$id:version.json" 2>/dev/null; then
      echo "export: tag v$id exists but carries no version.json -- not an export of this" \
           "script; refusing to continue" >&2
      exit 5
    fi
    have=$(git -C "$WORK" show "v$id:version.json" | sha_of)
    if [ "$have" != "$sha" ]; then
      echo "export: v$id already exported with rendered_sha $have, listing says $sha:" \
           "rendered_sha mismatch (ids rewound?) -- refusing to continue" >&2
      exit 3
    fi
    continue
  fi
  fetch "$CONSOLE_URL/internal/config/versions/$id/export" "/tmp/v$id.$$.tar"
  # Replace the tree wholesale: a version is the whole record, deletions included.
  find "$WORK" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  tar -xf "/tmp/v$id.$$.tar" -C "$WORK"
  rm -f "/tmp/v$id.$$.tar"
  # Git skips a file whose size, time and inode match its index, and every tar entry has time 0.
  # Without this, a version can be recorded with the files of the one before it.
  rm -f "$WORK/.git/index"
  git -C "$WORK" add -A .
  git -C "$WORK" commit -q -m "config v$id"
  git -C "$WORK" tag "v$id"
  n=$((n + 1))
done < "$LIST"
rm -f "$LIST"

if [ "$n" -gt 0 ]; then
  git -C "$WORK" push -q --atomic origin "$BRANCH" --tags
fi
echo "export: $n new version(s) pushed"
