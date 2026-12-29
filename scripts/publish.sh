#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-out}"
BRANCH="${2:-output}"
REMOTE_URL="${REMOTE_URL:-https://x-access-token:${GH_TOKEN:-}@github.com/${GITHUB_REPOSITORY:-}.git}"
if [ -z "${REMOTE_URL}" ] || [ "$REMOTE_URL" = "https://x-access-token:@github.com/.git" ]; then
  echo "REMOTE_URL (or GH_TOKEN + GITHUB_REPOSITORY) is required" >&2
  exit 1
fi

if [ ! -d "$OUT_DIR" ] || [ -z "$(ls -A "$OUT_DIR")" ]; then
  echo "nothing to publish: $OUT_DIR is empty" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp -a "$OUT_DIR"/. "$tmp"/
cd "$tmp"

export GIT_AUTHOR_NAME="github-actions[bot]"
export GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME"
export GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"

git init -q -b "$BRANCH"
git add -A
git commit -qm "update: $(date -u '+%Y-%m-%d %H:%M UTC')"
git push -q --force "$REMOTE_URL" "HEAD:${BRANCH}"
echo "published $(git ls-files | wc -l) files to ${BRANCH}"
