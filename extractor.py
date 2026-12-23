from __future__ import annotations

import html as html_lib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Iterable

URL_RE = re.compile(r'https?://[^\s"\'<>]+', re.I)
# Narod HTML attachment labels append the raw byte count after the extension:
# "Пример вложения.pdf (2944026)". Keep this source-specific so normal
# filenames from other sites ending in numeric parentheses are unaffected.
NAROD_BYTE_SIZE_RE = re.compile(r"(?P<filename>.+\.[^.\s()]{1,16})\s+\(\s*\d+\s*\)$")


@dataclass
class AttachmentLink:
    url: str
    name: str
    source: str = "generic"


class NarodAttachmentParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[AttachmentLink] = []
        self._capture = False
        self._href = ""
        self._class = ""
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        klass = attrs_dict.get("class", "")
        href = attrs_dict.get("href", "").strip()
        if "narod-attachment" in klass and href:
            self._capture = True
            self._href = html_lib.unescape(href)
            self._class = klass
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._capture:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "a" or not self._capture:
            return
        text = " ".join(part.strip() for part in self._text_parts if part.strip()).strip()
        text = NAROD_BYTE_SIZE_RE.sub(r"\g<filename>", text)
        self.items.append(AttachmentLink(url=self._href, name=text or "file", source="narod-attachment"))
        self._capture = False
        self._href = ""
        self._class = ""
        self._text_parts = []


class GenericLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(html_lib.unescape(value.strip()))


def _clean_url(url: str) -> str | None:
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return None
    if u.startswith(("javascript:", "mailto:")):
        return None
    return u


def extract_attachments(html_text: str) -> list[AttachmentLink]:
    """
    Prefer strongly-typed narod-attachment links, then fall back to all anchors + raw URLs.
    """
    narod = NarodAttachmentParser()
    narod.feed(html_text)
    if narod.items:
        seen: set[str] = set()
        out: list[AttachmentLink] = []
        for item in narod.items:
            cleaned = _clean_url(item.url)
            if not cleaned or cleaned in seen:
                continue
            item.url = cleaned
            seen.add(cleaned)
            out.append(item)
        return out

    generic = GenericLinkParser()
    generic.feed(html_text)

    found = set(generic.links)
    found.update(URL_RE.findall(html_text))

    result: list[AttachmentLink] = []
    seen2: set[str] = set()
    for url in sorted(found):
        cleaned = _clean_url(url)
        if not cleaned or cleaned in seen2:
            continue
        seen2.add(cleaned)
        result.append(AttachmentLink(url=cleaned, name="", source="generic"))
    return result


def parse_urls_text(text: str) -> list[AttachmentLink]:
    """
    Parse plain text with one or more URLs (pasted directly by the user),
    separated by whitespace/newlines/commas/semicolons.
    """
    raw_tokens = re.split(r"[\s,;]+", (text or "").strip())

    seen: set[str] = set()
    result: list[AttachmentLink] = []
    for token in raw_tokens:
        cleaned = _clean_url(token)
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(AttachmentLink(url=cleaned, name="", source="pasted"))
    return result


def summarize_extensions(items: Iterable[AttachmentLink]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        name = item.name.lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else "(none)"
        counts[ext] = counts.get(ext, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: kv[0]))
