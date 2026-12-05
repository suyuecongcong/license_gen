#!/usr/bin/env bash
# Publish a sanitized open-source snapshot of the current commit to GitHub.
#
# The public repo receives one squashed commit per run; internal history and
# the self-hosted Gitea CI machinery stay private. Run after committing:
#
#   ./scripts/publish-public.sh
#
# Override the destination with PUBLIC_REMOTE=git@github.com:you/repo.git
set -euo pipefail

PUBLIC_REMOTE="${PUBLIC_REMOTE:-git@github.com:suyuecongcong/license_gen.git}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
cd "$SRC"

if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree has uncommitted changes; commit (or stash) first" >&2
  exit 1
fi

SHA="$(git rev-parse HEAD)"
SHORT="$(git rev-parse --short HEAD)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"
mkdir -p "$TREE"

# Export exactly the tracked files of the current commit.
git archive "$SHA" | tar -x -C "$TREE"

# Exclude internal-only machinery and agent tool state:
# - .gitea/: internal CI workflows (internal IPs, runner names, registry images)
# - .ci/: internal release tooling
# - .omc/: local agent session/memory state (private context)
rm -rf "$TREE/.gitea" "$TREE/.ci" "$TREE/.omc"

# Safety net: refuse to publish if internal infrastructure references or
# personal identities survive in file contents.
if grep -rqiE '10\.10\.|192\.168\.|windows-deploy-docker|linux-docker-build|ci-go12512|ci-windows-source-check|79472668' --exclude='publish-public.sh' "$TREE"; then
  echo "error: internal references or personal info detected in export; aborting:" >&2
  grep -rniE '10\.10\.|192\.168\.|windows-deploy-docker|linux-docker-build|ci-go12512|ci-windows-source-check|79472668' --exclude='publish-public.sh' "$TREE" | head -20 >&2
  exit 1
fi

PUB="$WORK/public"
if ! git clone --quiet "$PUBLIC_REMOTE" "$PUB" 2>/dev/null; then
  # First publish: the remote may not exist locally yet or be unreachable via clone of an empty repo.
  mkdir -p "$PUB"
  git -C "$PUB" init -q
  git -C "$PUB" remote add origin "$PUBLIC_REMOTE"
fi

rsync -a --delete --exclude='.git/' "$TREE/" "$PUB/"

cd "$PUB"
git add -A
if git diff --cached --quiet; then
  echo "Public repo already matches internal main @ $SHORT — nothing to publish."
  exit 0
fi

git -c user.name="${GIT_AUTHOR_NAME:-suyuecongcong}" \
    -c user.email="${GIT_AUTHOR_EMAIL:-suyuecongcong@users.noreply.github.com}" \
    commit -q -m "Open-source snapshot of license_gen

Synced from internal main @ $SHORT ($(date +%Y-%m-%d)).
Excludes internal CI machinery and agent tool state (.gitea/, .ci/, .omc/)."

git push origin HEAD:main
echo "Published snapshot of $SHORT to $PUBLIC_REMOTE (branch main)."
