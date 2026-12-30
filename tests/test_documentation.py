"""Relative Markdown links, notices and the dimensions of the published screenshots."""
import hashlib
import json
import re
import struct
import tomllib
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def test_native_notices_cover_locked_dependencies():
    native = ROOT / "native"
    lock = (native / "Cargo.lock").read_text(encoding="utf-8")
    notices = (native / "THIRD-PARTY-NOTICES.txt").read_text(encoding="utf-8")
    assert f"Cargo.lock SHA-256: {hashlib.sha256(lock.encode()).hexdigest()}" in notices
    expected = {(p["name"], p["version"]) for p in tomllib.loads(lock)["package"] if "source" in p}
    assert set(re.findall(r"^(\S+) (\S+) / \S*LICENSE", notices, re.M)) == expected
    assert "UNICODE LICENSE V3" in notices
    assert "UNICODE, INC. LICENSE AGREEMENT - DATA FILES AND SOFTWARE" in notices
    assert "LLVM Exceptions to the Apache 2.0 License" in notices


def test_documentation_links():
    pages = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "tests" / "fixtures").rglob("*.md")]
    links = re.compile(r"!?\[[^\]\n]*\]\(([^()\s]+)\)")
    fence = re.compile(r"^ *(?:~{3,}|\x60{3,}).*$", re.M)

    @lru_cache
    def prose(page):
        sections = fence.split(page.read_text(encoding="utf-8"))
        return "\n".join(sections[::2])

    @lru_cache
    def anchors(page):
        text = prose(page)
        headings = re.findall(r"^#{1,6}\s+(.+)$", text, re.M)
        names = set(re.findall(r'<(?:a|span) (?:name|id)="([^"]+)"', text))
        for heading in headings:
            name = re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")
            suffix = 0
            while (key := f"{name}-{suffix}" if suffix else name) in names:
                suffix += 1
            names.add(key)
        return names

    problems = []
    for page in pages:
        if page.name.startswith(("FINDINGS", "IDEAS")) or {"private", "plans"} & set(page.parts):
            continue
        for target in links.findall(re.sub(r"\x60[^\x60\n]*\x60", "", prose(page))):
            url = urlsplit(target)
            if url.scheme or url.netloc or target.startswith("/"):
                continue
            path = (page.parent / unquote(url.path)).resolve() if url.path else page
            if (not path.is_relative_to(ROOT) or not path.exists()
                    or url.fragment and path.suffix == ".md" and unquote(url.fragment) not in anchors(path)):
                problems.append((page.name, target))
    assert not problems


def test_screenshot_manifest():
    folder = ROOT / "docs" / "screenshots"
    records = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    names = {record["file"] for record in records}
    assert len(names) == len(records) and names == {p.name for p in folder.glob("*.png")}
    for record in records:
        with (folder / record["file"]).open("rb") as png:
            header = png.read(24)
        assert header[:8] == b"\x89PNG\r\n\x1a\n" and header[12:16] == b"IHDR"
        scale = record["deviceScaleFactor"]
        assert struct.unpack(">II", header[16:]) == tuple(record["viewport"][k] * scale for k in ("width", "height"))
