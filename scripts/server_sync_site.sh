#!/usr/bin/env bash
# Atomic sync script for Tencent Cloud Lighthouse server:
# Pulls latest main branch + latest GitHub Release/Tag from dasixasdw/Yusuo
# and updates /var/www/yusuo-site without downtime.

set -euo pipefail

REPO_SLUG="${REPO_SLUG:-dasixasdw/Yusuo}"
REPO_URL="${REPO_URL:-https://github.com/${REPO_SLUG}.git}"
BRANCH="${BRANCH:-main}"
CLONE_DIR="${CLONE_DIR:-/opt/yusuo-repo}"
WEB_ROOT="${WEB_ROOT:-/var/www/yusuo-site}"
WEB_OWNER="${WEB_OWNER:-caddy:caddy}"
MIRROR_BASE_URL="${RELEASE_MIRROR_BASE_URL:-}"
LOCK_FILE="${LOCK_FILE:-/tmp/yusuo-site-sync.lock}"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "[yusuo-sync] Another sync is already running, skipping."
  exit 0
fi

if [[ ! -d "$CLONE_DIR/.git" ]]; then
  mkdir -p "$(dirname "$CLONE_DIR")"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$CLONE_DIR"
else
  git -C "$CLONE_DIR" fetch --depth 1 origin "$BRANCH"
  git -C "$CLONE_DIR" reset --hard "origin/${BRANCH}"
fi

STAGE_DIR="$(mktemp -d /tmp/yusuo-site-stage.XXXXXX)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -a \
  "$CLONE_DIR/apps/site/index.html" \
  "$CLONE_DIR/apps/site/styles" \
  "$CLONE_DIR/apps/site/js" \
  "$CLONE_DIR/apps/site/data" \
  "$CLONE_DIR/apps/site/assets" \
  "$STAGE_DIR/"

# Stamp static asset URLs with current Git commit SHA so Caddy's 24h browser cache never serves stale CSS/JS
COMMIT_SHA="$(git -C "$CLONE_DIR" rev-parse --short HEAD)"
sed -i -E \
  -e "s|(styles/main\.css)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  -e "s|(js/app\.js)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  "$STAGE_DIR/index.html"
sed -i -E \
  -e "s|(quantum-emblem\.js)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  "$STAGE_DIR/js/app.js"

# Refresh latest GitHub Release / Tag manifest; keep existing snapshot if GitHub API is temporarily unreachable
if ! python3 "$CLONE_DIR/scripts/sync_github_release.py" \
  --repo "$REPO_SLUG" \
  --output "$STAGE_DIR/data/latest-release.json" \
  --mirror-base-url "$MIRROR_BASE_URL"; then
  echo "[yusuo-sync] Warning: live GitHub release API sync failed; preserving previous manifest." >&2
  if [[ -f "$WEB_ROOT/data/latest-release.json" ]]; then
    cp -a "$WEB_ROOT/data/latest-release.json" "$STAGE_DIR/data/latest-release.json"
  fi
fi

mkdir -p "$WEB_ROOT"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete "$STAGE_DIR/" "$WEB_ROOT/"
else
  find "$WEB_ROOT" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  cp -a "$STAGE_DIR/." "$WEB_ROOT/"
fi

if id -u "${WEB_OWNER%%:*}" >/dev/null 2>&1; then
  chown -R "$WEB_OWNER" "$WEB_ROOT"
fi

echo "[yusuo-sync] Synced $(git -C "$CLONE_DIR" rev-parse --short HEAD) -> $WEB_ROOT"
