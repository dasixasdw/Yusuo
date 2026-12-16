#!/usr/bin/env bash
# Atomic sync script for Tencent Cloud Lighthouse server:
# Pulls latest main branch + latest GitHub Release/Tag from dasixasdw/Yusuo
# and updates /var/www/yusuo-site without downtime.
# Automatically detects the repo directory when run from ~/Yusuo or /opt/yusuo-repo.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DETECTED_REPO="$(dirname -- "$SCRIPT_DIR")"

if [[ -n "${CLONE_DIR:-}" ]]; then
  REPO_DIR="$CLONE_DIR"
elif [[ -d "$DETECTED_REPO/.git" ]]; then
  REPO_DIR="$DETECTED_REPO"
else
  REPO_DIR="/opt/yusuo-repo"
fi

REPO_SLUG="${REPO_SLUG:-dasixasdw/Yusuo}"
REPO_URL="${REPO_URL:-https://github.com/${REPO_SLUG}.git}"
BRANCH="${BRANCH:-main}"
WEB_ROOT="${WEB_ROOT:-/var/www/yusuo-site}"
WEB_OWNER="${WEB_OWNER:-caddy:caddy}"
MIRROR_BASE_URL="${RELEASE_MIRROR_BASE_URL:-}"
LOCK_FILE="${LOCK_FILE:-/tmp/yusuo-site-sync.lock}"

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "[yusuo-sync] Another sync is already running, skipping."
  exit 0
fi

run_git() {
  if [[ "$(id -u)" -eq 0 && -d "$REPO_DIR" ]]; then
    local repo_owner
    repo_owner="$(stat -c '%U' "$REPO_DIR")"
    if [[ "$repo_owner" != "root" ]] && id -u "$repo_owner" >/dev/null 2>&1; then
      sudo -u "$repo_owner" git -C "$REPO_DIR" "$@"
      return
    fi
  fi
  git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" "$@"
}

if [[ ! -d "$REPO_DIR/.git" ]]; then
  mkdir -p "$(dirname "$REPO_DIR")"
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$REPO_DIR"
else
  run_git fetch --depth 1 origin "$BRANCH"
  run_git reset --hard "origin/${BRANCH}"
fi

STAGE_DIR="$(mktemp -d /tmp/yusuo-site-stage.XXXXXX)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -a \
  "$REPO_DIR/apps/site/index.html" \
  "$REPO_DIR/apps/site/styles" \
  "$REPO_DIR/apps/site/js" \
  "$REPO_DIR/apps/site/data" \
  "$REPO_DIR/apps/site/assets" \
  "$STAGE_DIR/"

# Stamp static asset URLs with current Git commit SHA so Caddy's 24h browser cache never serves stale CSS/JS
COMMIT_SHA="$(run_git rev-parse --short HEAD)"
sed -i -E \
  -e "s|(styles/main\.css)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  -e "s|(js/app\.js)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  "$STAGE_DIR/index.html"
sed -i -E \
  -e "s|(quantum-emblem\.js)(\?v=[^\"']*)?|\1?v=${COMMIT_SHA}|g" \
  "$STAGE_DIR/js/app.js"

# Refresh latest GitHub Release / Tag manifest; keep existing snapshot if GitHub API is temporarily unreachable
if ! python3 "$REPO_DIR/scripts/sync_github_release.py" \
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

echo "[yusuo-sync] Synced ${COMMIT_SHA} from ${REPO_DIR} -> ${WEB_ROOT}"
