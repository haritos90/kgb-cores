#!/usr/bin/env python3
"""Safety assertions for templates/core_template.rsf and RetroArch patch series."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RSF_PATH = ROOT / "templates" / "core_template.rsf"
PATCH_DIR = ROOT / "patches" / "retroarch"
EXPECTED_BASE_COMMIT = "25c29457b6d21076e1c79d9b3b07d63945a24301"


def parse_rsf_sections(text: str) -> tuple[dict[str, str], list[str], dict[str, int]]:
    scalars: dict[str, str] = {}
    services: list[str] = []
    svcs: dict[str, int] = {}
    top_section = None
    sub_section = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0 and stripped.endswith(":"):
            top_section = stripped[:-1]
            sub_section = None
            continue
        if indent == 2 and stripped.endswith(":"):
            sub_section = stripped[:-1]
            continue
        if sub_section == "ServiceAccessControl" and stripped.startswith("-"):
            services.append(stripped[1:].strip())
            continue
        if sub_section == "SystemCallAccess" and ":" in stripped and indent >= 4:
            name, num = stripped.split(":", 1)
            svcs[name.strip()] = int(num.strip(), 0)
            continue
        if indent == 2 and ":" in stripped:
            sub_section = None
            key, val = (part.strip() for part in stripped.split(":", 1))
            scalars[f"{top_section}.{key}" if top_section else key] = val
    return scalars, services, svcs


class TestCoreTemplateRsfAndPatches(unittest.TestCase):
    def test_rsf_exists_and_enforces_hardened_safety_invariants(self):
        self.assertTrue(RSF_PATH.is_file(), "templates/core_template.rsf missing")
        text = RSF_PATH.read_text(encoding="utf-8")
        scalars, services, svcs = parse_rsf_sections(text)

        self.assertEqual(scalars.get("Option.EnableCompress"), "true", "EnableCompress must be true")
        self.assertEqual(scalars.get("Option.UseOnSD"), "true", "UseOnSD must be true")
        self.assertEqual(scalars.get("Option.FreeProductCode"), "true")
        self.assertEqual(scalars.get("Option.EnableCrypt"), "$(APP_ENCRYPTED)")
        self.assertEqual(scalars.get("RomFs.RootPath"), "$(APP_ROMFS)")
        self.assertEqual(scalars.get("AccessControlInfo.SystemMode"), "$(APP_SYSTEM_MODE)")
        self.assertEqual(scalars.get("AccessControlInfo.SystemModeExt"), "$(APP_SYSTEM_MODE_EXT)")

        self.assertIn("ps:ps", services, "ps:ps MUST be present in ServiceAccessControl for 3DS TLS RNG")
        self.assertNotIn("am:net", services, "am:net MUST be absent from ServiceAccessControl")
        self.assertTrue(
            all(not svc.startswith("am:") for svc in services),
            "no am:* Application Manager service may appear in ServiceAccessControl",
        )
        self.assertNotRegex(text, r"\bam:[A-Za-z0-9:_-]+", "no am:* service may appear in core_template.rsf")
        self.assertLessEqual(len(services), 34, f"3DS SAC allows at most 34 services, got {len(services)}")
        self.assertEqual(len(services), len(set(services)), "duplicate service in ServiceAccessControl")
        self.assertEqual(svcs.get("Backdoor"), 123, "Backdoor: 123 needed for dynarec cores")

    def test_retroarch_patch_series_complete_and_clean(self):
        base_file = PATCH_DIR / "BASE_COMMIT"
        series_file = PATCH_DIR / "series"
        self.assertTrue(base_file.is_file(), "patches/retroarch/BASE_COMMIT missing")
        self.assertTrue(series_file.is_file(), "patches/retroarch/series missing")

        base_commit = base_file.read_text(encoding="utf-8").strip()
        self.assertEqual(base_commit, EXPECTED_BASE_COMMIT)

        listed = [
            line.strip()
            for line in series_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertEqual(len(listed), 5, f"expected 5 patches in series, got {len(listed)}")

        on_disk = sorted(p.name for p in PATCH_DIR.glob("*.patch"))
        self.assertEqual(listed, on_disk, "series file must match exact sorted *.patch files")

        for idx, name in enumerate(listed, start=1):
            patch_path = PATCH_DIR / name
            text = patch_path.read_text(encoding="utf-8")
            self.assertTrue(name.startswith(f"{idx:04d}-"), f"patch {name} out of numbering order")
            self.assertIn("From: KGB Project <noreply@users.noreply.github.com>", text)
            self.assertRegex(
                text,
                re.compile(rf"^Subject: \[PATCH {idx}/5\] ", re.MULTILINE),
                f"{name} missing expected Subject header",
            )
            self.assertIn("diff --git ", text, f"{name} contains no git diff hunks")
            self.assertTrue(re.search(r"^\+", text, re.MULTILINE), f"{name} has no added lines")


if __name__ == "__main__":
    unittest.main(verbosity=2)
