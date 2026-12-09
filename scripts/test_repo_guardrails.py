#!/usr/bin/env python3
"""Offline repository hygiene, sanitization, binary allowlist, SVG XML, and docs link guardrails."""

import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

BINARY_EXTS = (
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.pdf",
    "*.zip",
    "*.tar*",
    "*.dylib",
    "*.so",
    "*.jar",
    "*.ipa",
    "*.apk",
    "*.bin",
    "*.pt",
    "*.onnx",
)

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
    ("private_private_key", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("real_bot_token", re.compile(r"\b[0-9]{8,11}:AA[A-Za-z0-9_-]{30,}\b")),
    ("tailscale_cgnat_non_doc", re.compile(r"\b100\.(?!64\.0\.\d+\b)(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b")),
)

SCAN_EXCLUDES = {
    "scripts/test_repo_guardrails.py",
}

TEXT_SUFFIXES = {
    ".go",
    ".py",
    ".sh",
    ".md",
    ".yml",
    ".yaml",
    ".json",
    ".html",
    ".svg",
    ".service",
    ".example",
    ".mod",
    "",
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


class RepoGuardrailTests(unittest.TestCase):
    def test_required_root_and_governance_files_present(self):
        missing = [rel for rel in REQUIRED_ROOT_FILES if not (REPO_ROOT / rel).is_file()]
        self.assertEqual(missing, [], f"Missing required open-source files: {missing}")

    def test_tracked_binary_allowlist(self):
        out = subprocess.run(
            ["git", "ls-files", *BINARY_EXTS],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        tracked = {line.strip() for line in out.splitlines() if line.strip()}
        unexpected = sorted(tracked - BINARY_ALLOWLIST)
        self.assertEqual(unexpected, [], f"Unexpected tracked binaries outside allowlist: {unexpected}")

    def test_sanitization_no_private_paths_tokens_or_keys(self):
        hits = []
        for rel in tracked_files():
            if rel in SCAN_EXCLUDES or rel in BINARY_ALLOWLIST:
                continue
            path = REPO_ROOT / rel
            if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), 1):
                for name, pat in FORBIDDEN_PATTERNS:
                    if pat.search(line):
                        hits.append(f"{rel}:{lineno}: [{name}] {line.strip()[:120]}")
        self.assertEqual(hits, [], "Sanitization regression detected:\n" + "\n".join(hits))

    def test_svg_assets_are_well_formed_xml(self):
        svgs = sorted((REPO_ROOT / "docs" / "assets").glob("*.svg"))
        self.assertGreaterEqual(len(svgs), 2, "Expected at least 2 SVG diagrams in docs/assets/")
        for svg in svgs:
            tree = ET.parse(svg)
            root = tree.getroot()
            self.assertTrue(root.tag.endswith("svg"), f"{svg} root is not <svg>")
            self.assertIn("viewBox", root.attrib, f"{svg} missing viewBox")

    def test_markdown_relative_links_and_images_exist(self):
        md_files = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "README.zh-CN.md",
            REPO_ROOT / "CONTRIBUTING.md",
            REPO_ROOT / "SECURITY.md",
            REPO_ROOT / "CHANGELOG.md",
            REPO_ROOT / "ROADMAP.md",
        ]
        link_re = re.compile(r'(?:\[[^\]]*\]\(([^)]+)\)|src="([^"]+)")')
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
