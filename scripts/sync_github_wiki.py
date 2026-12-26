#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sync `docs/wiki/*.md` to GitHub's native `delta-t.wiki.git` repository.

Note: GitHub only provisions `<repo>.wiki.git` after you click
"Create the first page" -> "Save Page" once at:
https://github.com/ThatRetiredDude/delta-t/wiki
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "docs" / "wiki"
DEFAULT_WIKI_REMOTE = "https://github.com/ThatRetiredDude/delta-t.wiki.git"


def _validate_wiki_remote(remote: str) -> str:
    clean = (remote or "").strip()
    if not clean or clean.startswith("-") or ".." in clean or any(ch in clean for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid GitHub wiki remote URL: {remote!r}")
    owner_repo_pat = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]+\.wiki\.git"
    if not (
        re.fullmatch(rf"https://github\.com/{owner_repo_pat}", clean)
        or re.fullmatch(rf"git@github\.com:{owner_repo_pat}", clean)
    ):
        raise ValueError(
            f"Refusing untrusted wiki remote {remote!r}; expected https://github.com/<owner>/<repo>.wiki.git or git@github.com:<owner>/<repo>.wiki.git"
        )
    return clean


def main() -> int:
    raw_remote = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_WIKI_REMOTE
    try:
        remote = _validate_wiki_remote(raw_remote)
    except ValueError as exc:
        sys.stderr.write(f"sync_github_wiki error: {exc}\n")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        wiki_dir = Path(tmp) / "wiki"
        clone = subprocess.run(["git", "clone", "--", remote, str(wiki_dir)], capture_output=True, text=True)
        if clone.returncode != 0:
            sys.stderr.write(
                "GitHub has not provisioned delta-t.wiki.git yet.\n"
                "Open https://github.com/ThatRetiredDude/delta-t/wiki, click 'Create the first page' -> 'Save Page' once, "
                "then re-run: python3 scripts/sync_github_wiki.py\n"
            )
            return 1

        for md in sorted(SRC_DIR.glob("*.md")):
            txt = md.read_text(encoding="utf-8")
            txt = re.sub(
                r"\]\(((?:Home|0[1-5]-[A-Za-z0-9-]+))\.md(#[^)]+)?\)",
                lambda m: f"]({m.group(1)}{m.group(2) or ''})",
                txt,
            )
            txt = txt.replace(
                "../../cloudflare-companion/README.md",
                "https://github.com/ThatRetiredDude/delta-t/blob/main/cloudflare-companion/README.md",
            )
            (wiki_dir / md.name).write_text(txt, encoding="utf-8")

        subprocess.run(["git", "add", "."], cwd=wiki_dir, check=True)
        status = subprocess.run(["git", "status", "-s"], cwd=wiki_dir, capture_output=True, text=True).stdout.strip()
        if not status:
            print("GitHub Wiki is already up to date.")
            return 0
        subprocess.run(["git", "commit", "-m", "docs(wiki): sync docs/wiki pages"], cwd=wiki_dir, check=True)
        subprocess.run(["git", "push", "origin", "HEAD"], cwd=wiki_dir, check=True)
        print(f"Published {len(list(SRC_DIR.glob('*.md')))} wiki pages to {remote}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
