#!/usr/bin/env python3
"""Public repository hygiene, markdown single-line, workflow security, and license checks."""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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
BLOCK_SCALAR_MARKERS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
LOCAL_WORKFLOW_RE = re.compile(r"^\./\.github/workflows/[A-Za-z0-9_.-]+\.yml$")
PINNED_IMAGE_RE = re.compile(r"^[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
KEY_CHAR_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class YamlSyntaxError(ValueError):
    """Raised when a GitHub Actions workflow YAML document is malformed."""


def _clean_inline(text: str, ctx: str, lineno: int) -> str:
    """Strip an unquoted trailing comment while enforcing balanced quotes and flow brackets."""
    in_single = False
    in_double = False
    brackets: list[str] = []
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1].isspace()):
            break
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in "[{":
            brackets.append("]" if ch == "[" else "}")
        elif ch in "]}":
            if not brackets or brackets[-1] != ch:
                raise YamlSyntaxError(f"{ctx}:{lineno}: unbalanced closing {ch!r}")
            brackets.pop()
        out.append(ch)
        i += 1

    if in_single or in_double:
        raise YamlSyntaxError(f"{ctx}:{lineno}: unterminated quoted string")
    if brackets:
        raise YamlSyntaxError(f"{ctx}:{lineno}: unclosed bracket expecting {brackets[-1]!r}")
    return "".join(out).strip()


def _unquote_scalar(val: str) -> str:
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return val


def _parse_inline_value(val: str, ctx: str, lineno: int):
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[str] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        for ch in inner:
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
            elif ch == "," and not in_single and not in_double:
                piece = "".join(buf).strip()
                if not piece:
                    raise YamlSyntaxError(f"{ctx}:{lineno}: empty flow list entry")
                items.append(_unquote_scalar(piece))
                buf = []
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if not tail:
            raise YamlSyntaxError(f"{ctx}:{lineno}: trailing comma in flow list")
        items.append(_unquote_scalar(tail))
        return items
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        mapping: dict[str, str] = {}
        for part in inner.split(","):
            if ":" not in part:
                raise YamlSyntaxError(f"{ctx}:{lineno}: malformed flow mapping entry {part!r}")
            k_raw, v_raw = part.split(":", 1)
            k = _unquote_scalar(k_raw.strip())
            if not k or k in mapping:
                raise YamlSyntaxError(f"{ctx}:{lineno}: invalid or duplicate flow key {k!r}")
            mapping[k] = _unquote_scalar(v_raw.strip())
        return mapping
    return _unquote_scalar(val)


def _split_mapping_entry(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == ":"
            and not in_single
            and not in_double
            and (idx + 1 == len(text) or text[idx + 1].isspace())
        ):
            raw_key = text[:idx].strip()
            key = _unquote_scalar(raw_key)
            if raw_key and (raw_key[0] in "'\"" or KEY_CHAR_RE.match(key)):
                return key, text[idx + 1 :].strip()
            return None
    return None


def _leading_spaces(line: str, ctx: str, lineno: int) -> int:
    count = 0
    for ch in line:
        if ch == " ":
            count += 1
        elif ch == "\t":
            raise YamlSyntaxError(f"{ctx}:{lineno}: tab indentation is forbidden in YAML")
        else:
            break
    return count


def _skip_ignorable(lines: list[str], pos: int, ctx: str) -> int:
    while pos < len(lines):
        raw = lines[pos]
        if raw.strip() == "":
            pos += 1
            continue
        _leading_spaces(raw, ctx, pos + 1)
        if raw.lstrip(" ").startswith("#"):
            pos += 1
            continue
        break
    return pos


def _collect_block_scalar(lines: list[str], pos: int, parent_indent: int, ctx: str, start_line: int) -> tuple[str, int]:
    body: list[str] = []
    content_indent: int | None = None
    while pos < len(lines):
        raw = lines[pos]
        if raw.strip() == "":
            body.append("")
            pos += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= parent_indent:
            break
        if content_indent is None:
            content_indent = indent
        body.append(raw[min(indent, content_indent) :])
        pos += 1
    while body and body[-1] == "":
        body.pop()
    if content_indent is None:
        raise YamlSyntaxError(f"{ctx}:{start_line}: empty block scalar")
    return "\n".join(body) + "\n", pos


def _parse_block(lines: list[str], pos: int, min_indent: int, ctx: str):
    pos = _skip_ignorable(lines, pos, ctx)
    if pos >= len(lines):
        return None, pos
    first_indent = _leading_spaces(lines[pos], ctx, pos + 1)
    if first_indent < min_indent:
        return None, pos
    first_stripped = lines[pos][first_indent:]
    if first_stripped == "-" or first_stripped.startswith("- "):
        return _parse_sequence(lines, pos, first_indent, ctx)
    return _parse_mapping(lines, pos, first_indent, ctx)


def _parse_mapping_value(
    lines: list[str],
    next_pos: int,
    parent_indent: int,
    val_raw: str,
    ctx: str,
    lineno: int,
):
    cleaned = _clean_inline(val_raw, ctx, lineno)
    if cleaned in BLOCK_SCALAR_MARKERS:
        return _collect_block_scalar(lines, next_pos, parent_indent, ctx, lineno)
    if cleaned == "":
        peek = _skip_ignorable(lines, next_pos, ctx)
        if peek >= len(lines):
            return None, peek
        peek_indent = _leading_spaces(lines[peek], ctx, peek + 1)
        if peek_indent <= parent_indent:
            return None, peek
        return _parse_block(lines, peek, parent_indent + 1, ctx)
    return _parse_inline_value(cleaned, ctx, lineno), next_pos


def _parse_mapping(lines: list[str], pos: int, block_indent: int, ctx: str) -> tuple[dict, int]:
    result: dict = {}
    while True:
        pos = _skip_ignorable(lines, pos, ctx)
        if pos >= len(lines):
            break
        indent = _leading_spaces(lines[pos], ctx, pos + 1)
        if indent < block_indent:
            break
        if indent > block_indent:
            raise YamlSyntaxError(f"{ctx}:{pos + 1}: unexpected indentation ({indent} > {block_indent})")
        stripped = lines[pos][indent:]
        pair = _split_mapping_entry(stripped)
        if pair is None:
            raise YamlSyntaxError(f"{ctx}:{pos + 1}: invalid YAML mapping line {stripped!r}")
        key, val_raw = pair
        if key in result:
            raise YamlSyntaxError(f"{ctx}:{pos + 1}: duplicate mapping key {key!r}")
        val, pos = _parse_mapping_value(lines, pos + 1, block_indent, val_raw, ctx, pos + 1)
        result[key] = val
    return result, pos


def _parse_sequence(lines: list[str], pos: int, block_indent: int, ctx: str) -> tuple[list, int]:
    items: list = []
    while True:
        pos = _skip_ignorable(lines, pos, ctx)
        if pos >= len(lines):
            break
        indent = _leading_spaces(lines[pos], ctx, pos + 1)
        if indent < block_indent:
            break
        if indent > block_indent:
            raise YamlSyntaxError(f"{ctx}:{pos + 1}: unexpected indentation ({indent} > {block_indent})")
        stripped = lines[pos][indent:]
        if not (stripped == "-" or stripped.startswith("- ")):
            raise YamlSyntaxError(f"{ctx}:{pos + 1}: expected sequence item '-'")
        lineno = pos + 1
        rest = stripped[2:] if stripped.startswith("- ") else ""
        cleaned = _clean_inline(rest, ctx, lineno)
        if cleaned == "":
            val, pos = _parse_block(lines, pos + 1, block_indent + 1, ctx)
            items.append(val)
            continue
        if cleaned in BLOCK_SCALAR_MARKERS:
            val, pos = _collect_block_scalar(lines, pos + 1, block_indent, ctx, lineno)
            items.append(val)
            continue
        pair = _split_mapping_entry(rest)
        if pair is not None:
            key, val_raw = pair
            item_indent = block_indent + 2
            val, pos = _parse_mapping_value(lines, pos + 1, block_indent, val_raw, ctx, lineno)
            entry = {key: val}
            while True:
                pos = _skip_ignorable(lines, pos, ctx)
                if pos >= len(lines):
                    break
                cur_indent = _leading_spaces(lines[pos], ctx, pos + 1)
                if cur_indent < item_indent:
                    break
                if cur_indent > item_indent:
                    raise YamlSyntaxError(f"{ctx}:{pos + 1}: unexpected indentation ({cur_indent} > {item_indent})")
                sub_pair = _split_mapping_entry(lines[pos][cur_indent:])
                if sub_pair is None:
                    raise YamlSyntaxError(f"{ctx}:{pos + 1}: invalid mapping entry inside sequence item")
                sub_k, sub_v_raw = sub_pair
                if sub_k in entry:
                    raise YamlSyntaxError(f"{ctx}:{pos + 1}: duplicate mapping key {sub_k!r}")
                sub_v, pos = _parse_mapping_value(lines, pos + 1, item_indent, sub_v_raw, ctx, pos + 1)
                entry[sub_k] = sub_v
            items.append(entry)
            continue
        items.append(_parse_inline_value(cleaned, ctx, lineno))
        pos += 1
    return items, pos


def parse_workflow_yaml(text: str, ctx: str = "workflow.yml") -> dict:
    """Parse and strictly validate a GitHub Actions workflow YAML without external dependencies."""
    if "\r" in text:
        raise YamlSyntaxError(f"{ctx}: CR byte forbidden (LF-only required)")
    lines = text.split("\n")
    doc, pos = _parse_block(lines, 0, 0, ctx)
    pos = _skip_ignorable(lines, pos, ctx)
    if pos != len(lines):
        raise YamlSyntaxError(f"{ctx}:{pos + 1}: trailing unparsed YAML content")
    if not isinstance(doc, dict) or not doc:
        raise YamlSyntaxError(f"{ctx}: workflow root must be a non-empty YAML mapping")

    if importlib.util.find_spec("yaml") is not None:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise YamlSyntaxError(f"{ctx}: PyYAML safe_load did not return a mapping")
    return doc


def tracked_files() -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [ROOT / line for line in res.stdout.splitlines() if line]


def workflow_files() -> list[Path]:
    wf_dir = ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(p for p in wf_dir.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))


def validate_workflow_hardening(rel: str, text: str, *, root: Path = ROOT) -> list[str]:
    """Validate YAML syntax, bash syntax, expression injection, pinning, permissions, and hygiene."""
    issues: list[str] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pattern in FORBIDDEN_PATTERNS:
            if pattern.search(line):
                issues.append(f"{rel}:{lineno}: {label}")
        for match in EMAIL_RE.finditer(line):
            domain = match.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS:
                issues.append(f"{rel}:{lineno}: personal email domain {domain}")

    try:
        doc = parse_workflow_yaml(text, rel)
    except YamlSyntaxError as err:
        return [*issues, str(err)]

    top_perms = doc.get("permissions")
    if top_perms != {"contents": "read"}:
        issues.append(f"{rel}: top-level permissions must be strictly 'contents: read' (got {top_perms!r})")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        issues.append(f"{rel}: jobs must be a non-empty mapping")
        return issues

    for job_name, job_def in jobs.items():
        if not isinstance(job_def, dict):
            issues.append(f"{rel}: job {job_name!r} must be a mapping")
            continue

        job_uses = job_def.get("uses")
        if job_uses is not None:
            if not isinstance(job_uses, str):
                issues.append(f"{rel}: job {job_name!r} uses must be a string")
            elif job_uses.startswith("./"):
                if not LOCAL_WORKFLOW_RE.match(job_uses):
                    issues.append(f"{rel}: job {job_name!r} unsafe local workflow reference: {job_uses!r}")
                elif not (root / job_uses[2:]).is_file():
                    issues.append(f"{rel}: job {job_name!r} referenced local workflow does not exist: {job_uses!r}")
            elif not PINNED_ACTION_RE.match(job_uses):
                issues.append(f"{rel}: job {job_name!r} action not pinned to 40-hex commit SHA: {job_uses!r}")
            continue

        container = job_def.get("container")
        if container is not None:
            img = container.get("image") if isinstance(container, dict) else container
            if not isinstance(img, str) or not PINNED_IMAGE_RE.match(img):
                issues.append(
                    f"{rel}: job {job_name!r} container image not pinned by sha256 digest: {img!r}"
                )

        steps = job_def.get("steps")
        if not isinstance(steps, list):
            issues.append(f"{rel}: job {job_name!r} missing steps")
            continue

        job_runs: list[str] = []
        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                issues.append(f"{rel}: job {job_name!r} step #{idx} must be a mapping")
                continue

            step_uses = step.get("uses")
            if step_uses is not None:
                if not isinstance(step_uses, str) or not PINNED_ACTION_RE.match(step_uses):
                    issues.append(
                        f"{rel}: job {job_name!r} step #{idx} action not pinned to 40-hex commit SHA: {step_uses!r}"
                    )
                elif step_uses.startswith("actions/checkout@"):
                    step_with = step.get("with")
                    persist = step_with.get("persist-credentials") if isinstance(step_with, dict) else None
                    if str(persist).lower() != "false":
                        issues.append(
                            f"{rel}: job {job_name!r} step #{idx} actions/checkout missing 'persist-credentials: false'"
                        )

            run_script = step.get("run")
            if isinstance(run_script, str):
                if "${{" in run_script:
                    issues.append(
                        f"{rel}: job {job_name!r} step #{idx} direct expression interpolation inside run: (pass via env)"
                    )
                bash_check = subprocess.run(
                    ["bash", "-n"],
                    input=run_script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if bash_check.returncode != 0:
                    issues.append(
                        f"{rel}: job {job_name!r} step #{idx} invalid bash syntax: {bash_check.stderr.strip()}"
                    )
                job_runs.append(run_script)

        joined_runs = "\n".join(job_runs)
        if "openssl pkeyutl -sign" in joined_runs and not re.search(
            r"openssl\s+pkeyutl\s+-verify\b[^\n]*-pubin\s+-inkey\s+cores\.pub\b", joined_runs
        ):
            issues.append(
                f"{rel}: signing job {job_name!r} must verify with 'openssl pkeyutl -verify -pubin -inkey cores.pub'"
            )

    return issues


def extract_job_block(text: str, job_name: str) -> str:
    """Return the indented YAML block for a named job under `jobs:`."""
    lines = text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if re.match(rf"^  {re.escape(job_name)}:\s*(?:#.*)?$", line):
            start = idx
            break
    if start is None:
        raise AssertionError(f"job {job_name!r} not found")
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        line = lines[idx]
        if line.strip() and not line.lstrip().startswith("#") and (len(line) - len(line.lstrip(" "))) <= 2:
            end = idx
            break
    return "\n".join(lines[start:end])


def extract_heredoc_python(block: str, marker: str = "PY") -> str:
    """Extract the `<<'<marker>' ... <marker>` inline Python snippet from a workflow block."""
    lines = block.splitlines()
    start = None
    body_indent = 0
    for idx, line in enumerate(lines):
        if f"<<'{marker}'" in line:
            start = idx + 1
            body_indent = len(line) - len(line.lstrip(" "))
            break
    if start is None:
        raise AssertionError(f"heredoc marker {marker!r} not found")
    out: list[str] = []
    for line in lines[start:]:
        if line.strip() == marker:
            return "\n".join(out) + "\n"
        if line.strip():
            out.append(line[body_indent:] if len(line) >= body_indent else line)
        else:
            out.append("")
    raise AssertionError(f"unterminated heredoc marker {marker!r}")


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
        for path in sorted(set(tracked_files()) | set(workflow_files())):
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

    def test_all_workflows_enforce_hardening_invariants(self):
        wfs = workflow_files()
        names = {p.name for p in wfs}
        self.assertIn("test.yml", names, ".github/workflows/test.yml missing")
        self.assertIn("release-cores.yml", names, ".github/workflows/release-cores.yml missing")

        issues: list[str] = []
        for wf in wfs:
            rel = wf.relative_to(ROOT).as_posix()
            issues.extend(validate_workflow_hardening(rel, wf.read_text(encoding="utf-8")))
        self.assertEqual(issues, [], msg="Workflow hardening violations:\n" + "\n".join(issues))

    def test_workflow_hardening_checker_catches_synthetic_violations(self):
        bad_cases = (
            (
                "unpinned action tag",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n"
                ),
                "40-hex commit SHA",
            ),
            (
                "missing persist-credentials",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n"
                ),
                "persist-credentials: false",
            ),
            (
                "broad top-level permissions",
                "permissions:\n  contents: write\njobs:\n  j:\n    steps: []\n",
                "contents: read",
            ),
            (
                "unpinned container image",
                "permissions:\n  contents: read\njobs:\n  j:\n    container: devkitpro/devkitarm:latest\n    steps: []\n",
                "sha256 digest",
            ),
            (
                "direct inputs interpolation in run",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - run: |\n          echo ${{ inputs.tag }}\n"
                ),
                "expression interpolation",
            ),
            (
                "github.event.inputs interpolation in run",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - run: |\n          echo ${{ github.event.inputs.tag }}\n"
                ),
                "expression interpolation",
            ),
            (
                "github.head_ref interpolation in inline run",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - run: echo ${{ github.head_ref }}\n"
                ),
                "expression interpolation",
            ),
            (
                "broken bash syntax in run",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - run: |\n          if [ -f x ]; then\n"
                ),
                "invalid bash syntax",
            ),
            (
                "malformed YAML unclosed bracket",
                "permissions:\n  contents: read\njobs:\n  j:\n    needs: [a, b\n    steps: []\n",
                "unclosed bracket",
            ),
            (
                "malformed YAML tab indent",
                "permissions:\n\tcontents: read\njobs:\n  j:\n    steps: []\n",
                "tab indentation",
            ),
            (
                "signing without cores.pub verification",
                (
                    "permissions:\n  contents: read\njobs:\n  sign:\n    steps:\n"
                    '      - run: openssl pkeyutl -sign -inkey "$key" -rawin -in out/cores.index.tsv -out out/cores.index.tsv.sig\n'
                ),
                "cores.pub",
            ),
            (
                "private jargon in workflow",
                "permissions:\n  contents: read\n# Way " + "A build\njobs:\n  j:\n    steps: []\n",
                "internal design jargon",
            ),
        )
        for label, sample, needle in bad_cases:
            with self.subTest(case=label):
                issues = validate_workflow_hardening("synthetic.yml", sample)
                self.assertTrue(
                    any(needle in issue for issue in issues),
                    msg=f"expected {needle!r} violation for {label}, got {issues!r}",
                )

    def test_release_cores_workflow_structure_and_signing_hardening(self):
        wf = ROOT / ".github" / "workflows" / "release-cores.yml"
        self.assertTrue(wf.is_file(), ".github/workflows/release-cores.yml missing")
        text = wf.read_text(encoding="utf-8")
        doc = parse_workflow_yaml(text, ".github/workflows/release-cores.yml")

        self.assertRegex(text, r"(?m)^on:\s*\n  workflow_dispatch:")
        self.assertRegex(text, r"(?m)^concurrency:\s*\n(?:  [^\n]+\n)*  cancel-in-progress:\s*false\b")

        test_job = extract_job_block(text, "test")
        self.assertIn("uses: ./.github/workflows/test.yml", test_job)

        plan_job = extract_job_block(text, "plan")
        self.assertRegex(plan_job, r"(?m)^    needs:\s*test\b")
        self.assertRegex(plan_job, r"(?m)^    runs-on:\s*ubuntu-24\.04\b")
        self.assertIn("ls-remote --tags origin", plan_job)
        self.assertIn("gh release view", plan_job)
        self.assertIn("refs/heads/main", plan_job)

        build_job = extract_job_block(text, "build")
        self.assertRegex(build_job, r"(?m)^    needs:\s*plan\b")
        self.assertRegex(build_job, r"(?m)^      fail-fast:\s*false\b")
        self.assertIn("fromJson(needs.plan.outputs.matrix)", build_job)
        self.assertIn(
            "devkitpro/devkitarm@sha256:116afba8df8453961de2936ffab20dd441edf4d682856c1ec8b0e53d7ed0bbf5",
            build_job,
        )
        self.assertIn("62b7c42c88b1ee837f513358409d2e5c8f9001a9", build_job)
        self.assertIn("e8f5f529c54ff9b22a2491a480ffa69206bf7b19", build_job)
        self.assertNotIn("bannertool", build_job)
        self.assertNotIn("da573b13418acd0ac1803b43b30e8a155e5f83e2", build_job)
        self.assertIn("GIT_TERMINAL_PROMPT", build_job)
        self.assertIn("protocol.allow=never", build_job)
        self.assertIn("protocol.https.allow=always", build_job)
        self.assertIn("core.symlinks=false", build_job)
        self.assertIn('rm -rf "$DEVKITPRO/libctru"', build_job)
        self.assertIn("scripts/build_core.sh", build_job)
        self.assertIn("python3 -I -B scripts/pack_kct.py verify", build_job)
        self.assertIn("name: kct-${{ matrix.core }}", build_job)

        manifest_job = extract_job_block(text, "manifest")
        self.assertIn("pattern: kct-*", manifest_job)
        self.assertIn("merge-multiple: true", manifest_job)
        self.assertIn("scripts/pack_kct.py", manifest_job)
        self.assertIn("scripts/build_manifest.py", manifest_job)
        self.assertIn("name: cores-bundle", manifest_job)
        self.assertIn("name: cores-index", manifest_job)

        sign_job = extract_job_block(text, "sign")
        sign_if = str(doc["jobs"]["sign"].get("if", ""))
        self.assertIn("inputs.publish == true", sign_if)
        self.assertIn("github.ref == 'refs/heads/main'", sign_if)
        self.assertRegex(sign_job, r"(?m)^    environment:\s*release\b")
        self.assertRegex(sign_job, r"(?m)^\s+sparse-checkout:\s*/cores\.pub\s*$")
        self.assertIn("name: cores-index", sign_job)
        self.assertNotIn("name: cores-bundle", sign_job)
        self.assertIn("PY_SIGN_VALIDATE", sign_job)
        self.assertIn("secrets.CORES_SIGNING_KEY", sign_job)
        self.assertIn('openssl pkeyutl -sign -inkey "$key" -rawin', sign_job)
        self.assertIn(
            'openssl pkeyutl -verify -pubin -inkey cores.pub -rawin -in out/cores.index.tsv -sigfile "$sig_part"',
            sign_job,
        )
        self.assertNotIn("build_core.sh", sign_job)
        self.assertIn("name: cores-signature", sign_job)

        publish_job = extract_job_block(text, "publish")
        pub_if = str(doc["jobs"]["publish"].get("if", ""))
        self.assertIn("inputs.publish == true", pub_if)
        self.assertIn("github.ref == 'refs/heads/main'", pub_if)
        self.assertRegex(publish_job, r"(?m)^    permissions:\s*\n      contents:\s*write\s*$")
        self.assertRegex(publish_job, r"(?m)^\s+sparse-checkout:\s*/cores\.pub\s*$")
        self.assertIn("-pubin -inkey cores.pub", publish_job)
        self.assertIn("PY_PUBLISH_VERIFY", publish_job)
        self.assertIn("ls-remote --tags origin", publish_job)
        self.assertIn("gh release view", publish_job)
        self.assertIn("gh release create", publish_job)
        self.assertIn("out/cores.index.tsv.sig", publish_job)

        # Only the publish job may grant contents: write.
        for job_name, block in (
            ("test", test_job),
            ("plan", plan_job),
            ("build", build_job),
            ("manifest", manifest_job),
            ("sign", sign_job),
        ):
            self.assertNotIn("contents: write", block, f"job {job_name} must not grant contents: write")

    def test_release_cores_plan_script_validates_inputs_and_pins(self):
        wf = ROOT / ".github" / "workflows" / "release-cores.yml"
        self.assertTrue(wf.is_file(), ".github/workflows/release-cores.yml missing")
        plan_job = extract_job_block(wf.read_text(encoding="utf-8"), "plan")
        plan_py = extract_heredoc_python(plan_job, "PY")

        def run_plan(
            cwd: Path,
            cores: str,
            publish: str = "false",
            tag: str = "",
            git_ref: str = "refs/heads/main",
        ) -> tuple[int, str, str, str]:
            with tempfile.NamedTemporaryFile("w+", encoding="utf-8", delete=False) as out_f:
                out_path = Path(out_f.name)
            try:
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "REQUESTED_CORES": cores,
                    "DO_PUBLISH": publish,
                    "RELEASE_TAG": tag,
                    "GIT_REF": git_ref,
                    "GITHUB_OUTPUT": str(out_path),
                }
                res = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", plan_py],
                    cwd=str(cwd),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                gh_out = out_path.read_text(encoding="utf-8")
                return res.returncode, res.stdout, res.stderr, gh_out
            finally:
                out_path.unlink(missing_ok=True)

        # 1. "all" selects all 14 pinned cores in cores.tsv without requiring cores.pub or tag.
        rc, _, stderr, gh_out = run_plan(ROOT, "all", publish="false", tag="")
        self.assertEqual(rc, 0, msg=stderr)
        matrix_line = next(ln for ln in gh_out.splitlines() if ln.startswith("matrix="))
        all_cores = json.loads(matrix_line.split("=", 1)[1])
        self.assertEqual(len(all_cores), 14)
        self.assertIn("gambatte", all_cores)
        self.assertIn("fbneo", all_cores)

        # 2. Comma-separated subset preserves order and trims whitespace.
        rc, _, stderr, gh_out = run_plan(ROOT, "gambatte, fceumm, quicknes", publish="false", tag="")
        self.assertEqual(rc, 0, msg=stderr)
        matrix_line = next(ln for ln in gh_out.splitlines() if ln.startswith("matrix="))
        self.assertEqual(json.loads(matrix_line.split("=", 1)[1]), ["gambatte", "fceumm", "quicknes"])

        # 3. Bad core inputs and bad publish inputs are rejected.
        for label, cores, publish, tag, ref in (
            ("empty cores", "", "false", "", "refs/heads/main"),
            ("trailing comma", "gambatte,", "false", "", "refs/heads/main"),
            ("duplicate core", "gambatte,gambatte", "false", "", "refs/heads/main"),
            ("unknown core", "nonexistent_core", "false", "", "refs/heads/main"),
            ("shell metachar", "gambatte;id", "false", "", "refs/heads/main"),
            ("publish without tag", "gambatte", "true", "", "refs/heads/main"),
            ("publish with path traversal tag", "gambatte", "true", "../bad", "refs/heads/main"),
            ("publish with leading dash tag", "gambatte", "true", "-bad", "refs/heads/main"),
            ("publish from non-main branch", "gambatte", "true", "cores-2026.12.29", "refs/heads/feature"),
        ):
            with self.subTest(case=label):
                rc, stdout, stderr, _ = run_plan(ROOT, cores, publish=publish, tag=tag, git_ref=ref)
                self.assertNotEqual(rc, 0, msg=f"expected failure for {label}; stdout={stdout!r} stderr={stderr!r}")

        # 4. In a temp copy, publish=true rejects missing or malformed cores.pub, succeeds with real Ed25519 key,
        #    and rejects any unpinned core_rev.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copy2(ROOT / "cores.tsv", tmp_root / "cores.tsv")
            (tmp_root / "patches" / "retroarch").mkdir(parents=True)
            shutil.copy2(
                ROOT / "patches" / "retroarch" / "BASE_COMMIT",
                tmp_root / "patches" / "retroarch" / "BASE_COMMIT",
            )

            rc, _, _, _ = run_plan(tmp_root, "gambatte", publish="true", tag="cores-2026.12.29")
            self.assertNotEqual(rc, 0, "publish=true must fail when cores.pub is missing")

            (tmp_root / "cores.pub").write_text("-----BEGIN PUBLIC KEY-----\n", encoding="utf-8")
            rc, _, _, _ = run_plan(tmp_root, "gambatte", publish="true", tag="cores-2026.12.29")
            self.assertNotEqual(rc, 0, "publish=true must fail when cores.pub is malformed PEM")

            priv = tmp_root / "ephemeral.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True)
            subprocess.run(
                ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(tmp_root / "cores.pub")],
                check=True,
            )
            priv.unlink()

            rc, _, stderr, _ = run_plan(tmp_root, "gambatte", publish="true", tag="cores-2026.12.29")
            self.assertEqual(rc, 0, msg=stderr)

            tsv_text = (tmp_root / "cores.tsv").read_text(encoding="utf-8")
            (tmp_root / "cores.tsv").write_text(
                tsv_text.replace("c0d68b5558324305da54bd5d1a31af66c4b0bf5a", "unpinned"),
                encoding="utf-8",
            )
            rc, _, _, _ = run_plan(tmp_root, "gambatte", publish="false", tag="")
            self.assertNotEqual(rc, 0, "unpinned core_rev must be rejected by plan")

    def test_release_cores_sign_validator_rejects_oracle_payloads(self):
        wf = ROOT / ".github" / "workflows" / "release-cores.yml"
        sign_job = extract_job_block(wf.read_text(encoding="utf-8"), "sign")
        sign_py = extract_heredoc_python(sign_job, "PY_SIGN_VALIDATE")

        ra_rev = "25c29457b6d21076e1c79d9b3b07d63945a24301"
        core_rev = "c0d68b5558324305da54bd5d1a31af66c4b0bf5a"
        sha0 = "0" * 64
        sha1 = "1" * 64
        sha2 = "2" * 64
        valid_index = (
            "kind\tkey\tsha256\traw_bytes\tpacked_bytes\tcore_ver\tflags\textra\n"
            "meta\tschema_version\t1\t0\t0\t0\t0\t\n"
            "meta\tsigned_at\t1700000000\t0\t0\t0\t0\t\n"
            f"meta\tra_rev\t{ra_rev}\t0\t0\t0\t0\tpatches={sha0}\n"
            f"core\tgambatte\t{sha1}\t4096\t3200\t2\t0x0011\t"
            f"path=gambatte.kct;code_blz_bytes=1000;code_sha256={sha2};exheader_sha256={sha0};"
            f"ra_rev={ra_rev};core_rev={core_rev};license=GPL-2.0;o3ds_ok=1;systems=gb,gbc\n"
        )

        def run_sign_val(cwd: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-I", "-B", "-c", sign_py],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                check=False,
            )

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "out").mkdir()
            (work / "out" / "cores.index.tsv").write_text(valid_index, encoding="utf-8")
            ok = run_sign_val(work)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)

        bad_cases = (
            ("arbitrary blob", "hello arbitrary blob\n"),
            ("empty file", ""),
            ("oversized > 65536", valid_index + ("# pad\n" * 12000)),
            ("signed_at zero", valid_index.replace("1700000000", "0")),
            ("non-40-hex core_rev", valid_index.replace(core_rev, "deadbeef")),
            ("bad sha256", valid_index.replace(sha1, "badhash")),
            ("meta only with no cores", "\n".join(valid_index.splitlines()[:4]) + "\n"),
            ("crlf", valid_index.replace("\n", "\r\n")),
        )
        for label, payload in bad_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "out").mkdir()
                (work / "out" / "cores.index.tsv").write_text(payload, encoding="utf-8")
                res = run_sign_val(work)
                self.assertNotEqual(res.returncode, 0, msg=f"sign validator accepted {label}")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            target = work / "real.tsv"
            target.write_text(valid_index, encoding="utf-8")
            (work / "out").mkdir()
            (work / "out" / "cores.index.tsv").symlink_to(target)
            res = run_sign_val(work)
            self.assertNotEqual(res.returncode, 0, "sign validator accepted symlink")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "out").mkdir()
            (work / "out" / "cores.index.tsv").write_text(valid_index, encoding="utf-8")
            (work / "out" / "gambatte.kct").write_bytes(b"unexpected binary")
            res = run_sign_val(work)
            self.assertNotEqual(res.returncode, 0, "sign validator accepted extra .kct in out/")

    def test_release_cores_publish_verifier_rejects_tampered_and_rogue_kct(self):
        wf = ROOT / ".github" / "workflows" / "release-cores.yml"
        pub_job = extract_job_block(wf.read_text(encoding="utf-8"), "publish")
        pub_py = extract_heredoc_python(pub_job, "PY_PUBLISH_VERIFY")

        ra_rev = "25c29457b6d21076e1c79d9b3b07d63945a24301"
        core_rev = "c0d68b5558324305da54bd5d1a31af66c4b0bf5a"
        kct_bytes = b"KCT1" + (b"\x42" * 3196)
        kct_sha = hashlib.sha256(kct_bytes).hexdigest()
        sha0 = "0" * 64
        sha2 = "2" * 64
        valid_index = (
            "kind\tkey\tsha256\traw_bytes\tpacked_bytes\tcore_ver\tflags\textra\n"
            "meta\tschema_version\t1\t0\t0\t0\t0\t\n"
            "meta\tsigned_at\t1700000000\t0\t0\t0\t0\t\n"
            f"meta\tra_rev\t{ra_rev}\t0\t0\t0\t0\tpatches={sha0}\n"
            f"core\tgambatte\t{kct_sha}\t4096\t{len(kct_bytes)}\t2\t0x0011\t"
            f"path=gambatte.kct;code_blz_bytes=1000;code_sha256={sha2};exheader_sha256={sha0};"
            f"ra_rev={ra_rev};core_rev={core_rev};license=GPL-2.0;o3ds_ok=1;systems=gb,gbc\n"
        )

        def setup_out(work: Path) -> None:
            out = work / "out"
            out.mkdir()
            (out / "gambatte.kct").write_bytes(kct_bytes)
            (out / "cores.index.tsv").write_text(valid_index, encoding="utf-8")
            (out / "cores.index.tsv.sig").write_bytes(b"\x33" * 64)

        def run_pub(work: Path) -> subprocess.CompletedProcess[str]:
            notes = work / "notes.md"
            return subprocess.run(
                [sys.executable, "-I", "-B", "-c", pub_py, "cores-2026.12.29", "a" * 40, str(notes)],
                cwd=str(work),
                capture_output=True,
                text=True,
                check=False,
            )

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            setup_out(work)
            ok = run_pub(work)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            self.assertIn("gambatte", (work / "notes.md").read_text(encoding="utf-8"))

        def mut_tamper_bytes(w: Path) -> None:
            bad = bytearray(kct_bytes)
            bad[-1] ^= 0xFF
            (w / "out" / "gambatte.kct").write_bytes(bytes(bad))

        def mut_wrong_size(w: Path) -> None:
            (w / "out" / "gambatte.kct").write_bytes(kct_bytes + b"\x00")

        def mut_rogue_kct(w: Path) -> None:
            (w / "out" / "evil_core.kct").write_bytes(b"rogue")

        def mut_missing_kct(w: Path) -> None:
            (w / "out" / "gambatte.kct").unlink()

        def mut_symlink_kct(w: Path) -> None:
            p = w / "out" / "gambatte.kct"
            target = w / "outside.kct"
            target.write_bytes(kct_bytes)
            p.unlink()
            p.symlink_to(target)

        def mut_extra_file(w: Path) -> None:
            (w / "out" / "notes.txt").write_text("rogue", encoding="utf-8")

        for label, mutator in (
            ("tampered kct hash", mut_tamper_bytes),
            ("wrong kct byte size", mut_wrong_size),
            ("unlisted rogue kct", mut_rogue_kct),
            ("missing kct", mut_missing_kct),
            ("symlinked kct", mut_symlink_kct),
            ("unexpected non-kct file", mut_extra_file),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                setup_out(work)
                mutator(work)
                res = run_pub(work)
                self.assertNotEqual(res.returncode, 0, msg=f"publish verifier accepted {label}")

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
