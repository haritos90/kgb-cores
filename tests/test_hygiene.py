#!/usr/bin/env python3
"""Public repository hygiene, markdown single-line, and license presence checks."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ALLOWED_EMAIL_DOMAINS = frozenset(
    {"example.com", "example.org", "example.invalid", "users.noreply.github.com"}
)

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")

FORBIDDEN_PATTERNS = (
    ("macOS home path", re.compile(r"/" + "Users" + r"/")),
    ("Linux home path", re.compile(r"/" + "home" + r"/[a-z0-9_.-]+/")),
    ("Windows home path", re.compile(r"C:\\\\" + "Users" + r"\\\\", re.IGNORECASE)),
    ("internal task ID", re.compile(r"\b" + "TASK" + r"-\d+\b", re.IGNORECASE)),
    ("internal decision ID", re.compile(r"\b" + "decision" + r"-\d+\b", re.IGNORECASE)),
    ("internal finding ID", re.compile(r"\b" + "finding" + r"-\d+\b", re.IGNORECASE)),
    ("internal card ID", re.compile(r"\b" + "q-" + r"[a-z0-9]{6}\b")),
    ("private workspace path", re.compile(r"local/\x68\x75\x62\x33\x64")),
    ("private ledger path", re.compile(r"\b\x62\x61\x63\x6b\x6c\x6f\x67/")),
    ("internal design jargon", re.compile(r"\b(?:Way [A-E]|way_[a-e])\b|Way[A-E](?=[A-Z]|$)")),
)

LAZY_CELL_RE = re.compile(r"^(?:same|as above|see above|ditto|as \d+)$", re.IGNORECASE)


def tracked_files() -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [ROOT / line for line in res.stdout.splitlines() if line]


class TestRepositoryHygiene(unittest.TestCase):
    def test_required_top_level_docs_and_license(self):
        lic = ROOT / "LICENSE"
        self.assertTrue(lic.is_file(), "LICENSE missing")
        self.assertEqual(lic.stat().st_size, 35_149, "LICENSE must be exact GPL-3.0 text")
        self.assertTrue((ROOT / "README.md").is_file(), "README.md missing")
        self.assertTrue(
            (ROOT / "THIRD-PARTY-LICENSES.md").is_file(),
            "THIRD-PARTY-LICENSES.md missing",
        )

    def test_no_private_paths_emails_or_internal_ids(self):
        hits = []
        for path in tracked_files():
            if path.name == "LICENSE":
                continue
            text = path.read_text(encoding="utf-8")
            rel = path.relative_to(ROOT).as_posix()
            for label, pattern in FORBIDDEN_PATTERNS:
                if pattern.search(rel):
                    hits.append(f"{rel}:0: {label} (path)")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for label, pattern in FORBIDDEN_PATTERNS:
                    if pattern.search(line):
                        hits.append(f"{rel}:{lineno}: {label}")
                for match in EMAIL_RE.finditer(line):
                    domain = match.group(1).lower()
                    if domain not in ALLOWED_EMAIL_DOMAINS:
                        hits.append(f"{rel}:{lineno}: personal email domain {domain}")
        self.assertEqual(hits, [], msg="Public hygiene violations:\n" + "\n".join(hits))

    def test_markdown_paragraphs_and_lists_are_single_line(self):
        violations = []
        for path in tracked_files():
            if path.suffix != ".md":
                continue
            rel = path.relative_to(ROOT).as_posix()
            in_fence = False
            prev_kind = "blank"
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    prev_kind = "fence"
                    continue
                if in_fence:
                    continue
                if not stripped:
                    prev_kind = "blank"
                    continue
                if stripped.startswith("#"):
                    prev_kind = "heading"
                    continue
                if stripped.startswith("|"):
                    prev_kind = "table"
                    continue
                if re.match(r"^(?:[-*]|\d+\.)\s+", stripped):
                    prev_kind = "list"
                    continue
                if prev_kind in ("prose", "list"):
                    violations.append(f"{rel}:{lineno}: hard-wrapped line after {prev_kind}")
                prev_kind = "prose"
        self.assertEqual(violations, [], msg="Markdown single-line violations:\n" + "\n".join(violations))

    def test_markdown_tables_are_self_contained(self):
        violations = []
        for path in tracked_files():
            if path.suffix != ".md":
                continue
            rel = path.relative_to(ROOT).as_posix()
            in_fence = False
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence or not stripped.startswith("|"):
                    continue
                cells = [c.strip() for c in stripped.strip("|").split("|")]
                if all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                    continue
                for col_idx, cell in enumerate(cells, start=1):
                    if not cell:
                        violations.append(f"{rel}:{lineno}: empty table cell at column {col_idx}")
                    elif LAZY_CELL_RE.match(cell):
                        violations.append(f"{rel}:{lineno}: non-self-contained table cell {cell!r}")
        self.assertEqual(violations, [], msg="Markdown table violations:\n" + "\n".join(violations))

    def test_ci_workflow_pins_actions_and_uses_venv_ruff(self):
        wf = ROOT / ".github" / "workflows" / "test.yml"
        self.assertTrue(wf.is_file(), ".github/workflows/test.yml missing")
        text = wf.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$")
        self.assertRegex(text, r"uses:\s*actions/checkout@[0-9a-f]{40}\b")
        self.assertNotRegex(text, r"uses:\s*actions/checkout@v\d+")
        self.assertRegex(text, r"python3 -m venv\b")
        self.assertRegex(text, r"/bin/pip\S*\s+install\b[^\n]*\bruff==\d+\.\d+\.\d+")
        self.assertNotRegex(text, r"python3 -m pip install\b")

    def test_forbidden_patterns_catch_synthetic_leaks(self):
        samples = (
            "local/" + bytes.fromhex("6875623364").decode("ascii") + "/agents",
            bytes.fromhex("6261636b6c6f67").decode("ascii") + "/tasks",
            "Way " + "A template",
            "templates/" + "way_" + "a.rsf",
            "Test" + "Way" + "ARsf",
        )
        for sample in samples:
            self.assertTrue(
                any(pat.search(sample) for _, pat in FORBIDDEN_PATTERNS),
                msg=f"forbidden patterns missed synthetic leak: {sample!r}",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
