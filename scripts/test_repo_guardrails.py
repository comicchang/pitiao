#!/usr/bin/env python3
"""Offline repository hygiene, sanitization, binary allowlist, SVG XML, and docs link guardrails."""

import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

BINARY_ALLOWLIST = frozenset(
    {
        "docs/assets/pitiao-banner.png",
        "docs/assets/pitiao-social-preview.png",
    }
)

REQUIRED_ROOT_FILES = (
    "LICENSE",
    "README.md",
    "README.zh-CN.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "ROADMAP.md",
    "Makefile",
    ".gitignore",
    ".env.example",
    "Dockerfile",
    "docker-compose.yaml.example",
    "go.mod",
    "systemd/pitiao.service",
    ".github/workflows/ci.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/CODEOWNERS",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
)

FORBIDDEN_PATTERNS = (
    ("personal_macos_path", re.compile(r"/Users/[A-Za-z0-9_.-]+/")),
    ("personal_linux_path", re.compile(r"/home/(?!user/|alice/|bob/|runner/)[A-Za-z0-9_.-]+/")),
    ("private_dropbox", re.compile(r"Dropbox/")),
    ("private_key_header", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("real_bot_token", re.compile(r"\b[0-9]{8,11}:AA[A-Za-z0-9_-]{30,}\b")),
    ("tailscale_cgnat_non_doc", re.compile(r"\b100\.(?!64\.0\.\d+\b)(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b")),
)

SCAN_EXCLUDES = {
    "scripts/test_repo_guardrails.py",
}


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def is_binary_file(path: Path) -> bool:
    with path.open("rb") as fh:
        chunk = fh.read(8192)
    return b"\x00" in chunk


class RepoGuardrailTests(unittest.TestCase):
    def test_required_root_and_governance_files_present(self):
        missing = [rel for rel in REQUIRED_ROOT_FILES if not (REPO_ROOT / rel).is_file()]
        self.assertEqual(missing, [], f"Missing required open-source files: {missing}")

    def test_tracked_binary_allowlist_and_full_text_sanitization(self):
        unexpected_binaries = []
        sanitization_hits = []

        for rel in tracked_files():
            path = REPO_ROOT / rel
            if not path.is_file():
                continue
            if is_binary_file(path):
                if rel not in BINARY_ALLOWLIST:
                    unexpected_binaries.append(rel)
                continue
            if rel in SCAN_EXCLUDES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), 1):
                for name, pat in FORBIDDEN_PATTERNS:
                    if pat.search(line):
                        sanitization_hits.append(f"{rel}:{lineno}: [{name}] {line.strip()[:120]}")

        self.assertEqual(unexpected_binaries, [], f"Unexpected tracked binaries outside allowlist: {unexpected_binaries}")
        self.assertEqual(sanitization_hits, [], "Sanitization regression detected:\n" + "\n".join(sanitization_hits))

    def test_svg_assets_are_well_formed_xml(self):
        svgs = sorted((REPO_ROOT / "docs" / "assets").glob("*.svg"))
        self.assertGreaterEqual(len(svgs), 2, "Expected at least 2 SVG diagrams in docs/assets/")
        for svg in svgs:
            tree = ET.parse(svg)
            root = tree.getroot()
            self.assertTrue(root.tag.endswith("svg"), f"{svg} root is not <svg>")
            self.assertIn("viewBox", root.attrib, f"{svg} missing viewBox")

    def test_all_markdown_relative_links_and_images_exist(self):
        md_files = [REPO_ROOT / rel for rel in tracked_files() if rel.endswith(".md")]
        link_re = re.compile(r'(?:\[[^\]]*\]\(([^)]+)\)|(?:src|href)="([^"]+)")')
        broken = []
        for md in md_files:
            if not md.is_file():
                continue
            content = md.read_text(encoding="utf-8")
            for m in link_re.finditer(content):
                target = (m.group(1) or m.group(2) or "").strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = target.split("#", 1)[0].split("?", 1)[0]
                if not target_path:
                    continue
                resolved = (md.parent / target_path).resolve()
                if not resolved.exists():
                    broken.append(f"{md.relative_to(REPO_ROOT)} -> {target}")
        self.assertEqual(broken, [], "Broken relative links/images:\n" + "\n".join(broken))


if __name__ == "__main__":
    unittest.main()
