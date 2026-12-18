#!/usr/bin/env python3
"""Sync latest GitHub Release / Tag metadata into apps/site/data/latest-release.json.

Zero third-party dependencies. Runs in GitHub Actions or on a server cron job.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

CST = timezone(timedelta(hours=8))
GITHUB_API = "https://api.github.com"

PLATFORM_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "windows": (
        re.compile(r"\.(msi|exe)$", re.IGNORECASE),
        re.compile(r"(win|windows).*\.(zip|msix|7z)$", re.IGNORECASE),
    ),
    "android": (
        re.compile(r"\.(apk|aab)$", re.IGNORECASE),
    ),
}


def github_get(path: str, token: str | None = None, timeout: int = 15) -> tuple[int, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Yusuo-Site-Release-Sync/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(f"{GITHUB_API}{path}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"message": body}
        return exc.code, parsed


def detect_platform(filename: str) -> str | None:
    for platform, patterns in PLATFORM_PATTERNS.items():
        if any(p.search(filename) for p in patterns):
            return platform
    return None


def rewrite_download_url(original_url: str, mirror_base_url: str | None, tag: str, filename: str) -> str:
    if not mirror_base_url:
        return original_url
    base = mirror_base_url.rstrip("/")
    return f"{base}/{tag}/{filename}"


def build_manifest(repo: str, token: str | None, mirror_base_url: str | None) -> dict[str, Any]:
    now_cst = datetime.now(CST).isoformat(timespec="seconds")
    base_html = f"https://github.com/{repo}"

    status_rel, rel_data = github_get(f"/repos/{repo}/releases/latest", token=token)
    status_tags, tags_data = github_get(f"/repos/{repo}/tags?per_page=8", token=token)

    recent_tags: list[dict[str, str]] = []
    if status_tags == 200 and isinstance(tags_data, list):
        for item in tags_data:
            name = item.get("name")
            commit_sha = (item.get("commit") or {}).get("sha", "")
            if name:
                recent_tags.append(
                    {
                        "name": name,
                        "commit_sha": commit_sha[:7],
                        "url": f"{base_html}/releases/tag/{name}",
                    }
                )

    # Case 1: Official GitHub Release exists
    if status_rel == 200 and isinstance(rel_data, dict):
        tag_name = str(rel_data.get("tag_name") or "")
        platforms: dict[str, dict[str, Any] | None] = {
            "windows": None,
            "android": None,
        }
        assets_list: list[dict[str, Any]] = []
        checksum_asset: dict[str, Any] | None = None

        for asset in rel_data.get("assets") or []:
            name = str(asset.get("name") or "")
            raw_url = str(asset.get("browser_download_url") or "")
            size = int(asset.get("size") or 0)
            dl_url = rewrite_download_url(raw_url, mirror_base_url, tag_name, name)
            entry = {
                "name": name,
                "size": size,
                "download_url": dl_url,
                "github_url": raw_url,
                "digest": asset.get("digest"),
                "platform": detect_platform(name),
            }
            assets_list.append(entry)

            if re.search(r"sha256|checksum", name, re.IGNORECASE):
                is_sig = bool(re.search(r"\.(sig|asc|json)$", name, re.IGNORECASE))
                if not is_sig:
                    checksum_asset = entry
                elif checksum_asset is None:
                    checksum_asset = entry

            plat = entry["platform"]
            if plat:
                current = platforms[plat]
                if current is None:
                    platforms[plat] = entry
                elif plat == "android":
                    # End-user direct downloads must prefer installable .apk over Play Store .aab.
                    cur_is_apk = current["name"].lower().endswith(".apk")
                    new_is_apk = name.lower().endswith(".apk")
                    if new_is_apk and not cur_is_apk:
                        platforms[plat] = entry

        return {
            "repository": repo,
            "source": "github_release",
            "synced_at": now_cst,
            "has_release": True,
            "tag_name": tag_name,
            "release_name": rel_data.get("name") or tag_name,
            "published_at": rel_data.get("published_at") or rel_data.get("created_at"),
            "prerelease": bool(rel_data.get("prerelease", False)),
            "html_url": rel_data.get("html_url") or f"{base_html}/releases/tag/{tag_name}",
            "tags_url": f"{base_html}/tags",
            "body": (rel_data.get("body") or "").strip(),
            "checksum_asset": checksum_asset,
            "recent_tags": recent_tags,
            "platforms": platforms,
            "assets": assets_list,
        }

    # Case 2: No Release yet, fall back to latest Git Tag
    if recent_tags:
        latest = recent_tags[0]
        return {
            "repository": repo,
            "source": "github_tag",
            "synced_at": now_cst,
            "has_release": True,
            "tag_name": latest["name"],
            "release_name": latest["name"],
            "published_at": None,
            "prerelease": False,
            "html_url": latest["url"],
            "tags_url": f"{base_html}/tags",
            "body": f"已同步最新 Git 标签 {latest['name']}（commit {latest['commit_sha']}），对应安装包将在 GitHub Release 构建完成后自动挂出。",
            "checksum_asset": None,
            "recent_tags": recent_tags,
            "platforms": {"windows": None, "android": None},
            "assets": [],
        }

    # Case 3: Fresh repository with no tags/releases yet
    if status_rel not in (200, 404) and status_tags not in (200, 404):
        raise RuntimeError(
            f"GitHub API request failed: releases={status_rel} ({rel_data}), tags={status_tags} ({tags_data})"
        )

    return {
        "repository": repo,
        "source": "empty_repo",
        "synced_at": now_cst,
        "has_release": False,
        "tag_name": None,
        "release_name": None,
        "published_at": None,
        "prerelease": False,
        "html_url": f"{base_html}/releases",
        "tags_url": f"{base_html}/tags",
        "body": "仓库尚未发布带安装包的正式 Tag。推送首个版本标签（例如 v1.0.0）并在 GitHub 发布 Release 后，页面会自动同步展示 Windows 与 Android 安装包与更新说明。",
        "checksum_asset": None,
        "recent_tags": [],
        "platforms": {"windows": None, "android": None},
        "assets": [],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sync latest GitHub release/tag to site manifest JSON")
    parser.add_argument("--repo", default=os.getenv("GITHUB_REPO", "dasixasdw/Yusuo"))
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "apps" / "site" / "data" / "latest-release.json",
    )
    parser.add_argument(
        "--mirror-base-url",
        default=os.getenv("RELEASE_MIRROR_BASE_URL", ""),
        help="Optional Tencent COS / CDN prefix (e.g. https://dl.yusuo.online/releases)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token = os.getenv("GITHUB_TOKEN") or None
    manifest = build_manifest(
        repo=args.repo,
        token=token,
        mirror_base_url=args.mirror_base_url or None,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"Synced {args.repo} -> {args.output} "
        f"(source={manifest['source']}, tag={manifest['tag_name'] or 'none'}, assets={len(manifest['assets'])})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
