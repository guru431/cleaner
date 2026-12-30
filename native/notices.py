"""Reproduce the third-party notices for the reviewed Cargo.lock, including build tools."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "THIRD-PARTY-NOTICES.txt"
MIT_CHOICES = {
    "MIT", "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0",
    "Unlicense OR MIT", "Zlib OR Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
}
UNICODE = "(MIT OR Apache-2.0) AND Unicode-3.0"
# Package metadata alone misses the Unicode notice in regex-syntax.
EXCEPTIONS = {
    "pyo3": ("MIT OR Apache-2.0", ["LICENSE-MIT", "pyo3-runtime/LICENSE-MIT"]),
    "unicode-ident": (UNICODE, ["LICENSE-MIT", "LICENSE-UNICODE"]),
    "unicode-normalization": (UNICODE, ["LICENSE-MIT", "LICENSE-UNICODE"]),
    "unicode-general-category": ("Apache-2.0", ["LICENSE"]),
    "regex-syntax": ("MIT OR Apache-2.0", ["LICENSE-MIT", "src/unicode_tables/LICENSE-UNICODE"]),
    "target-lexicon": ("Apache-2.0 WITH LLVM-exception", ["LICENSE"]),
    "encoding_rs": ("(Apache-2.0 OR MIT) AND BSD-3-Clause", ["LICENSE-MIT", "LICENSE-WHATWG"]),
    "subtle": ("BSD-3-Clause", ["LICENSE"]),
}


def license_files(name, license_id, folder):
    if name in EXCEPTIONS:
        expected, files = EXCEPTIONS[name]
        if license_id == expected:
            return files
    elif license_id in MIT_CHOICES:
        for path in ("LICENSE-MIT", "LICENSE-MIT.md", "LICENSE"):
            if (folder / path).is_file():
                return [path]
    raise SystemExit(f"Review NFR-9 and license files for {name} ({license_id})")


def render():
    lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    locked = {(p["name"], p["version"]) for p in tomllib.loads(lock)["package"] if "source" in p}
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"], cwd=ROOT,
    ))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]
                if p["id"] != metadata["resolve"]["root"]}
    if packages.keys() != locked:
        raise SystemExit("Review Cargo.lock coverage and local dependencies")

    lines = [
        "Cleaner Rust core | Third-party Cargo notices",
        f"Cargo.lock SHA-256: {hashlib.sha256(lock.encode()).hexdigest()}",
        "All locked crates, including build and platform-specific dependencies.",
        "The list gives the declared licenses. Where alternatives exist we select MIT.",
        "Additional terms for data and source attributions follow the list.", "",
        "Unicode Character Database (see UNICODE LICENSE V3 below)",
        "16.0.0 | unicode-general-category, regex-syntax | © 2024 Unicode®, Inc.",
        "18.0.0 | unicode-ident, unicode-normalization | © 2026 Unicode®, Inc.",
        "The original Unicode-DFS-2016 notice from regex-syntax is also included.", "",
    ]
    notices = defaultdict(list)
    for (name, version), package in sorted(packages.items()):
        folder = Path(package["manifest_path"]).parent
        label = f"{name} {version}"
        lines.append(f"{label} | {package['license']}")
        files = license_files(name, package["license"], folder)
        extras = sorted(p.name for p in folder.iterdir() if p.name.startswith(("COPYRIGHT", "NOTICE")))
        for file in [*files, *extras]:
            raw = (folder / file).read_text(encoding="utf-8")
            text = "\n".join(line.rstrip() for line in raw.splitlines()).strip("\n")
            if not text:
                raise SystemExit(f"Empty notice for {label}: {file}")
            notices[text].append(f"{label} / {file}")

        copyrights = set()
        for source in (folder / "src").rglob("*.rs"):
            code = source.read_text(encoding="utf-8")
            for line in re.findall(r"^//[!/]? (Copyright .+)$", code, re.I | re.M):
                copyrights.add(line.removesuffix(" See the COPYRIGHT").rstrip())
        if copyrights:
            notices["\n".join(sorted(copyrights))].append(f"{label} / src")

    for text, sources in notices.items():
        lines.extend(["", "=" * 72, *sources, "", text])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without rewriting the notices")
    args = parser.parse_args()
    result = render()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != result:
            raise SystemExit("Review NFR-9 and regenerate native/THIRD-PARTY-NOTICES.txt with native/notices.py")
    else:
        OUTPUT.write_text(result, encoding="utf-8", newline="\n")
