#!/usr/bin/env python3
"""Public repository hygiene, markdown single-line, and license presence checks."""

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
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
LOCAL_WORKFLOW_RE = re.compile(r"^\./\.github/workflows/[a-z0-9._-]+\.ya?ml$")
PINNED_IMAGE_RE = re.compile(r"^[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")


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


def _strip_yaml_comment(value: str) -> str:
    return re.sub(r"\s+#.*$", "", value).strip()


def validate_workflow_hardening(rel: str, text: str, *, root: Path = ROOT) -> list[str]:
    """Validate security hardening invariants for a GitHub Actions workflow file."""
    issues: list[str] = []
    lines = text.splitlines()

    # 1. Public hygiene (forbidden strings, paths, jargon, personal emails).
    for lineno, line in enumerate(lines, start=1):
        for label, pattern in FORBIDDEN_PATTERNS:
            if pattern.search(line):
                issues.append(f"{rel}:{lineno}: {label}")
        for match in EMAIL_RE.finditer(line):
            domain = match.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS:
                issues.append(f"{rel}:{lineno}: personal email domain {domain}")

    # 2. Top-level permissions must be strictly `contents: read`.
    top_perms: list[str] | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^permissions:\s*(?:#.*)?$", line):
            top_perms = []
            for sub in lines[idx + 1 :]:
                stripped = sub.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if len(sub) - len(sub.lstrip(" ")) == 0:
                    break
                top_perms.append(_strip_yaml_comment(stripped))
            break
        if re.match(r"^permissions:\s*\S", line):
            top_perms = [_strip_yaml_comment(line.split(":", 1)[1])]
            break
    if top_perms != ["contents: read"]:
        issues.append(f"{rel}: top-level permissions must be strictly 'contents: read' (got {top_perms!r})")

    # 3. Walk YAML lines (skipping run: block scalar bodies) to validate uses:, checkout, container:, run:.
    in_run_block_indent: int | None = None
    in_container_indent: int | None = None
    for idx, line in enumerate(lines):
        lineno = idx + 1
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block_indent is not None:
            if not stripped or indent > in_run_block_indent:
                if "${{ inputs." in line:
                    issues.append(f"{rel}:{lineno}: untrusted direct interpolation of inputs inside run:")
                continue
            in_run_block_indent = None

        if in_container_indent is not None:
            if not stripped or stripped.startswith("#"):
                continue
            if indent <= in_container_indent:
                in_container_indent = None
            else:
                img_match = re.match(r"^\s*image:\s*(.+)$", line)
                if img_match:
                    img = _strip_yaml_comment(img_match.group(1)).strip("'\"")
                    if not PINNED_IMAGE_RE.match(img):
                        issues.append(f"{rel}:{lineno}: container image not pinned by sha256 digest: {img!r}")
                continue

        if not stripped or stripped.startswith("#"):
            continue

        run_block = re.match(r"^(\s*)(?:-\s+)?run:\s*[|>][-+]?\s*(?:#.*)?$", line)
        if run_block:
            in_run_block_indent = len(run_block.group(1))
            continue

        run_inline = re.match(r"^\s*(?:-\s+)?run:\s*(.+)$", line)
        if run_inline and "${{ inputs." in run_inline.group(1):
            issues.append(f"{rel}:{lineno}: untrusted direct interpolation of inputs inside run:")

        container_match = re.match(r"^(\s*)container:\s*(.*)$", line)
        if container_match:
            val = _strip_yaml_comment(container_match.group(2)).strip("'\"")
            if val:
                if not PINNED_IMAGE_RE.match(val):
                    issues.append(f"{rel}:{lineno}: container image not pinned by sha256 digest: {val!r}")
            else:
                in_container_indent = len(container_match.group(1))
            continue

        uses_match = re.match(r"^(\s*)(?:(-\s+))?uses:\s*(.+)$", line)
        if uses_match:
            uses_val = _strip_yaml_comment(uses_match.group(3)).strip("'\"")
            if uses_val.startswith("./.github/workflows/"):
                if not LOCAL_WORKFLOW_RE.match(uses_val):
                    issues.append(f"{rel}:{lineno}: unsafe local workflow reference: {uses_val!r}")
                elif not (root / uses_val[2:]).is_file():
                    issues.append(f"{rel}:{lineno}: referenced local workflow does not exist: {uses_val!r}")
            elif not PINNED_ACTION_RE.match(uses_val):
                issues.append(f"{rel}:{lineno}: action not pinned to 40-hex commit SHA: {uses_val!r}")

            if uses_val.startswith("actions/checkout@"):
                step_indent = len(uses_match.group(1))
                found_persist_false = False
                for sub in lines[idx + 1 :]:
                    sub_stripped = sub.strip()
                    if not sub_stripped or sub_stripped.startswith("#"):
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= step_indent:
                        break
                    if re.match(r"^\s+persist-credentials:\s*false\s*(?:#.*)?$", sub):
                        found_persist_false = True
                        break
                if not found_persist_false:
                    issues.append(f"{rel}:{lineno}: actions/checkout missing 'persist-credentials: false'")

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
    """Extract the first `<<'PY' ... PY` inline Python snippet from a workflow job block."""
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
                "permissions:\n  contents: read\njobs:\n  j:\n    container: devkitpro/devkitarm:latest\n",
                "sha256 digest",
            ),
            (
                "direct inputs interpolation in run",
                (
                    "permissions:\n  contents: read\njobs:\n  j:\n    steps:\n"
                    "      - run: |\n          echo ${{ inputs.tag }}\n"
                ),
                "direct interpolation",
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

        self.assertRegex(text, r"(?m)^on:\s*\n  workflow_dispatch:")
        self.assertRegex(text, r"(?m)^concurrency:\s*\n(?:  [^\n]+\n)*  cancel-in-progress:\s*false\b")

        test_job = extract_job_block(text, "test")
        self.assertIn("uses: ./.github/workflows/test.yml", test_job)

        plan_job = extract_job_block(text, "plan")
        self.assertRegex(plan_job, r"(?m)^    needs:\s*test\b")
        self.assertRegex(plan_job, r"(?m)^    runs-on:\s*ubuntu-24\.04\b")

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
        self.assertIn("da573b13418acd0ac1803b43b30e8a155e5f83e2", build_job)
        self.assertIn("scripts/build_core.sh", build_job)
        self.assertIn("python3 -I -B scripts/pack_kct.py verify", build_job)
        self.assertIn("name: kct-${{ matrix.core }}", build_job)

        manifest_job = extract_job_block(text, "manifest")
        self.assertIn("pattern: kct-*", manifest_job)
        self.assertIn("merge-multiple: true", manifest_job)
        self.assertIn("scripts/pack_kct.py", manifest_job)
        self.assertIn("scripts/build_manifest.py", manifest_job)
        self.assertIn("name: cores-bundle", manifest_job)

        sign_job = extract_job_block(text, "sign")
        self.assertRegex(sign_job, r"(?m)^    if:\s*inputs\.publish == true\b")
        self.assertRegex(sign_job, r"(?m)^    environment:\s*release\b")
        self.assertRegex(sign_job, r"(?m)^\s+sparse-checkout:\s*cores\.pub\s*$")
        self.assertIn("secrets.CORES_SIGNING_KEY", sign_job)
        self.assertIn('openssl pkeyutl -sign -inkey "$key" -rawin', sign_job)
        self.assertIn(
            "openssl pkeyutl -verify -pubin -inkey cores.pub -rawin -in out/cores.index.tsv -sigfile out/cores.index.tsv.sig",
            sign_job,
        )
        self.assertNotIn("build_core.sh", sign_job)
        self.assertIn("name: cores-signature", sign_job)

        publish_job = extract_job_block(text, "publish")
        self.assertRegex(publish_job, r"(?m)^    if:\s*inputs\.publish == true\b")
        self.assertRegex(publish_job, r"(?m)^    permissions:\s*\n      contents:\s*write\s*$")
        self.assertIn("-pubin -inkey cores.pub", publish_job)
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

        def run_plan(cwd: Path, cores: str, publish: str = "false", tag: str = "") -> tuple[int, str, str, str]:
            with tempfile.NamedTemporaryFile("w+", encoding="utf-8", delete=False) as out_f:
                out_path = Path(out_f.name)
            try:
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "REQUESTED_CORES": cores,
                    "DO_PUBLISH": publish,
                    "RELEASE_TAG": tag,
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
        for label, cores, publish, tag in (
            ("empty cores", "", "false", ""),
            ("trailing comma", "gambatte,", "false", ""),
            ("duplicate core", "gambatte,gambatte", "false", ""),
            ("unknown core", "nonexistent_core", "false", ""),
            ("shell metachar", "gambatte;id", "false", ""),
            ("publish without tag", "gambatte", "true", ""),
            ("publish with path traversal tag", "gambatte", "true", "../bad"),
            ("publish with leading dash tag", "gambatte", "true", "-bad"),
        ):
            with self.subTest(case=label):
                rc, stdout, stderr, _ = run_plan(ROOT, cores, publish=publish, tag=tag)
                self.assertNotEqual(rc, 0, msg=f"expected failure for {label}; stdout={stdout!r} stderr={stderr!r}")

        # 4. In a temp copy, publish=true rejects missing cores.pub, succeeds once cores.pub exists,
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

            rc, _, stderr, _ = run_plan(tmp_root, "gambatte", publish="true", tag="cores-2026.12.29")
            self.assertEqual(rc, 0, msg=stderr)

            tsv_text = (tmp_root / "cores.tsv").read_text(encoding="utf-8")
            (tmp_root / "cores.tsv").write_text(
                tsv_text.replace("c0d68b5558324305da54bd5d1a31af66c4b0bf5a", "unpinned"),
                encoding="utf-8",
            )
            rc, _, _, _ = run_plan(tmp_root, "gambatte", publish="false", tag="")
            self.assertNotEqual(rc, 0, "unpinned core_rev must be rejected by plan")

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
