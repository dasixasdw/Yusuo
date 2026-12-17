"""
模块职责: 实现防 SSRF 的网页链接预览抓手（解析 OpenGraph / title 标签并缓存 24 小时）。
关键依赖: httpx.AsyncClient, socket.getaddrinfo, ipaddress, html.parser。
安全不变量:
  # SECURITY: 必须先校验协议仅限 http/https、端口仅限 80/443，再通过 DNS 解析出全部 A/AAAA IP，
  逐条拦截私有网段 (RFC1918)、回环 (127.0.0.0/8, ::1)、链路本地/云元数据 (169.254.169.254, fe80::/10)、
  组播与保留地址；重定向手动跟踪最多 2 次且每一跳都强制重新执行 DNS + IP 校验，响应体硬上限 512 KiB。
运维关联: E2EE 会话或用户关闭预览时绝不调用本抓手；异常/超时静默返回 None 不影响主消息发送。
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from collections.abc import Awaitable, Callable
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from yusuo_server.core.logging import get_logger

_LOGGER = get_logger(__name__)

MAX_REDIRECTS = 2
MAX_LINK_PREVIEW_BYTES = 512 * 1024  # 512 KiB 硬上限
LINK_PREVIEW_CACHE_TTL_SECONDS = 24 * 3600
LINK_PREVIEW_TIMEOUT_SECONDS = 5.0
_URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)

DnsResolverFn = Callable[[str, int], Awaitable[list[str]]]


def extract_first_url(text: str) -> str | None:
    """从纯文本或 Markdown 消息中提取首个 http/https URL。"""
    match = _URL_REGEX.search(text)
    if match is None:
        return None
    return match.group(0).rstrip(".,;:!?)")


def is_public_routable_ip(ip_str: str) -> bool:
    """判断单个 IPv4/IPv6 地址是否为安全可外访的公网单播地址。

    SECURITY: 显式拦截回环、私有网段、169.254.169.254 云元数据、链路本地、保留与未指定地址。
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # 处理 IPv4 映射的 IPv6 地址（如 ::ffff:127.0.0.1 / ::ffff:169.254.169.254）
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


async def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """异步解析目标主机名的全部 A/AAAA IP 地址列表。"""

    def _resolve() -> list[str]:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        ips: list[str] = []
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_val = str(sockaddr[0])
                if ip_val not in ips:
                    ips.append(ip_val)
        return ips

    return await asyncio.to_thread(_resolve)


class _OgHtmlParser(HTMLParser):
    """轻量级标准库 HTML 元数据提取器（仅提取 title 与 og:* 标签，绝不执行脚本）。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_chunks: list[str] = []
        self.meta: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower_tag = tag.lower()
        if lower_tag == "title":
            self.in_title = True
            return
        if lower_tag != "meta":
            return
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        key = (attr_map.get("property") or attr_map.get("name") or "").lower()
        content = attr_map.get("content", "")
        if key in {"og:title", "og:description", "og:image", "og:site_name", "description"} and (
            content and key not in self.meta
        ):
            self.meta[key] = content[:512]

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title and len("".join(self.title_chunks)) < 256:
            self.title_chunks.append(data)

    def to_preview(self, final_url: str) -> dict[str, Any] | None:
        """汇总提取出的链接卡片结构；完全无标题与摘要时返回 None。"""
        title = (self.meta.get("og:title") or "".join(self.title_chunks)).strip()[:200]
        description = (
            self.meta.get("og:description") or self.meta.get("description") or ""
        ).strip()[:400]
        image = self.meta.get("og:image", "").strip()[:512] or None
        site_name = self.meta.get("og:site_name", "").strip()[:100] or None
        if not title and not description:
            return None
        return {
            "url": final_url,
            "title": title or final_url,
            "description": description or None,
            "image": image,
            "site_name": site_name,
        }


class SafeLinkPreviewFetcher:
    """内置 24h 内存缓存与严格 SSRF 校验的网页链接预览抓手。"""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient,
        dns_resolver: DnsResolverFn | None = None,
    ) -> None:
        self._http_client = http_client
        self._dns_resolver: DnsResolverFn = dns_resolver or default_dns_resolver
        self._cache: dict[str, tuple[float, dict[str, Any] | None]] = {}

    async def validate_url_ssrf_safe(self, raw_url: str) -> tuple[bool, str | None]:
        """对单个 URL 执行协议、端口、主机名及 DNS 全量解析 IP 的 SSRF 拦截校验。

        SECURITY: 任一解析出的 IP 命中内网/回环/元数据段即全票否决，阻断双记录 DNS 重绑定。
        """
        parsed = urlparse(raw_url.strip())
        if parsed.scheme not in {"http", "https"}:
            return False, "scheme_not_allowed"
        if not parsed.hostname:
            return False, "missing_hostname"
        if parsed.username or parsed.password:
            return False, "userinfo_not_allowed"

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in {80, 443}:
            return False, "port_not_allowed"

        hostname = parsed.hostname.strip().lower()
        if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
            return False, "local_hostname_blocked"

        # 若主机名本身为字面量 IP，直接校验，绝不依赖 DNS 绕过
        try:
            ipaddress.ip_address(hostname)
            if not is_public_routable_ip(hostname):
                return False, "private_ip_literal_blocked"
            return True, None
        except ValueError:
            pass

        try:
            resolved_ips = await self._dns_resolver(hostname, port)
        except Exception:
            return False, "dns_resolution_failed"

        if not resolved_ips:
            return False, "dns_empty"

        for ip_str in resolved_ips:
            if not is_public_routable_ip(ip_str):
                return False, f"private_resolved_ip_blocked:{ip_str}"

        return True, None

    async def fetch_preview(self, url: str) -> dict[str, Any] | None:
        """抓取并解析单个 URL 的安全预览卡片（24h 缓存，SSRF 命中零外发请求）。"""
        now_ts = time.monotonic()
        cached = self._cache.get(url)
        if cached is not None and cached[0] > now_ts:
            return cached[1]

        current_url = url
        redirects = 0

        try:
            while True:
                safe, reason = await self.validate_url_ssrf_safe(current_url)
                if not safe:
                    _LOGGER.warning(
                        "link_preview_ssrf_blocked",
                        reason=reason,
                        url_host=urlparse(current_url).hostname,
                    )
                    self._cache[url] = (now_ts + 300.0, None)
                    return None

                async with self._http_client.stream(
                    "GET",
                    current_url,
                    follow_redirects=False,
                    timeout=LINK_PREVIEW_TIMEOUT_SECONDS,
                    headers={"User-Agent": "YusuoLinkPreview/1.0 (+https://yusuo.online)"},
                ) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        location = resp.headers.get("Location")
                        if not location or redirects >= MAX_REDIRECTS:
                            return None
                        current_url = urljoin(current_url, location)
                        redirects += 1
                        continue

                    if resp.status_code != 200:
                        return None

                    content_type = resp.headers.get("Content-Type", "").lower()
                    if "text/html" not in content_type and "application/xhtml" not in content_type:
                        return None

                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        if not chunk:
                            continue
                        remaining = MAX_LINK_PREVIEW_BYTES - len(buf)
                        if remaining <= 0:
                            break
                        buf.extend(chunk[:remaining])
                        if len(buf) >= MAX_LINK_PREVIEW_BYTES:
                            break

                    parser = _OgHtmlParser()
                    parser.feed(buf.decode("utf-8", errors="ignore"))
                    preview = parser.to_preview(current_url)
                    self._cache[url] = (now_ts + LINK_PREVIEW_CACHE_TTL_SECONDS, preview)
                    return preview
        except Exception as exc:
            _LOGGER.info(
                "link_preview_fetch_skipped",
                error_type=type(exc).__name__,
            )
            return None
