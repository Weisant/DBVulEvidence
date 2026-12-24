"""下载公开公告快照。只有入口记录的 references 能产生新来源。"""

import gzip
import ipaddress
import re
import socket
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


MAX_BYTES = 16 * 1024 * 1024


def canonical(url):
    parts = urlsplit(url)
    if parts.scheme not in {"https", "http"} or not parts.hostname or parts.username is not None:
        raise ValueError("仅支持公开 HTTP(S) 文档地址")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    if parts.port is not None and (parts.scheme, parts.port) not in {("https", 443), ("http", 80)}:
        raise ValueError("仅支持标准网页端口")
    safe = "/%:@!$&'()*+,;=-._~"
    return urlunsplit((parts.scheme, host, quote(parts.path or "/", safe=safe),
                       quote(parts.query, safe=safe + "?"), ""))


def public_url(url):
    url = canonical(url)
    host = urlsplit(url).hostname
    addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError("地址不是公共网站")
    return url


class PublicRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, public_url(newurl))


def snapshot(source, folder):
    """保存完整的 HTTP 文档。超限或传输不完整时不写出部分快照。"""
    req = Request(public_url(source["url"]), headers={"User-Agent": "DBEvidence/1.0"})
    with build_opener(PublicRedirect()).open(req, timeout=30) as response:
        mime = response.headers.get_content_type()
        source.update(final_url=canonical(response.geturl()), mime=mime,
                      charset=response.headers.get_content_charset(), method="GET", http_status=response.status,
                      retrieved=datetime.now(timezone.utc).isoformat())
        encoding = response.headers.get("Content-Encoding", "identity").lower()
        if encoding not in {"identity", "gzip"}:
            raise ValueError(f"不支持的 HTTP 内容编码：{encoding}")
        if response.status == 206:
            raise ValueError("只收到部分文档")
        if encoding == "gzip":
            with gzip.GzipFile(fileobj=response) as stream:
                raw = stream.read(MAX_BYTES + 1)
        else:
            raw = response.read(MAX_BYTES + 1)
            length = response.headers.get("Content-Length")
            if length and len(raw) < int(length) <= MAX_BYTES:
                raise ValueError("文档传输不完整")
        if len(raw) > MAX_BYTES:
            raise ValueError("文档超过单份快照大小限制")
    if "html" in mime:
        suffix = ".html"
    elif source.get("content_scope") == "entry" or "json" in mime:
        suffix = ".json"
    elif mime.startswith("text/"):
        suffix = ".txt"
    else:
        suffix = ".bin"
    path = folder / (source["id"] + suffix)
    path.write_bytes(raw)
    source.update(file=path.name, bytes=len(raw), sha256=sha256(raw).hexdigest())
    return raw


def reference_links(soup, eid):
    """只识别入口详情中的参考区，不遍历导航、变更历史或参考页的链接。"""
    links = set()
    for link in soup.select('#references a[href], #vulnHyperlinksPanel a[href], '
                            '[data-testid="vuln-hyperlinks-table"] a[href], '
                            'a[data-testid^="vuln-hyperlinks-link-"][href]'):
        links.add(id(link))
    for title in soup.find_all(re.compile(r"^h[1-6]$")):
        if not re.fullmatch(r"References?(?: to Advisories, Solutions, and Tools)?\s*:?",
                            title.get_text(" ", strip=True), re.I):
            continue
        for sibling in title.find_next_siblings():
            if sibling.name in {"nav", "footer", "aside"} or re.fullmatch(r"h[1-6]", sibling.name):
                break
            if sibling.name == "a" and sibling.has_attr("href"):
                links.add(id(sibling))
            else:
                links.update(id(a) for a in sibling.select("a[href]"))
            if sibling.name in {"ul", "ol", "table"}:
                break
    return [{"source": eid, "locator": f"page:a[{i}]", "url": a["href"], "tags": []}
            for i, a in enumerate(soup.select("a[href]"), 1)
            if id(a) in links and not a["href"].strip().startswith("#")]


def publication_blocks(raw, source, *, entry_refs=None):
    """完整保留 HTML，仅为入口页的参考文献索引解析 DOM。"""
    mime = source["mime"]
    if "html" in mime:
        if entry_refs is not None:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(raw, "html.parser", from_encoding=source.get("charset"))
            entry_refs.extend(reference_links(soup, source["entry_id"]))
        return {"body": raw.decode(source.get("charset") or "utf-8", errors="replace")}
    if mime.startswith("text/") or "json" in mime or mime.endswith(("/xml", "+xml")):
        return {"text": raw.decode(source.get("charset") or "utf-8-sig", errors="replace")}
    return None  # 二进制响应只存档，不作为正文。
