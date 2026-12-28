#!/usr/bin/env python3
"""Safety assertions for templates/core_template.rsf and RetroArch patch series."""

import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RSF_PATH = ROOT / "templates" / "core_template.rsf"
PATCH_DIR = ROOT / "patches" / "retroarch"
EXPECTED_BASE_COMMIT = "25c29457b6d21076e1c79d9b3b07d63945a24301"


def load_script_module(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"scripts.{name}", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[f"scripts.{name}"] = mod
    spec.loader.exec_module(mod)
    return mod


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
        self.assertNotIn("Backdoor", svcs, "base RSF template must NOT grant Backdoor (SVC 0x7B) unconditionally")
        self.assertNotIn(123, svcs.values(), "base RSF template must NOT grant SVC 123 unconditionally")

    def test_rsf_gates_backdoor_svc_by_svchax_flag(self):
        common = load_script_module("common")
        pack = load_script_module("pack_kct")
        base_text = RSF_PATH.read_text(encoding="utf-8")

        # svchax=0: no Backdoor / SVC 123, even when stripping from a custom RSF that enabled it.
        rendered_no_hax = common.render_rsf_for_core(base_text, uses_svchax=False)
        _, _, svcs_no_hax = parse_rsf_sections(rendered_no_hax)
        self.assertNotIn("Backdoor", svcs_no_hax)
        self.assertNotIn(123, svcs_no_hax.values())
        common.validate_hardened_rsf_text(rendered_no_hax, "no-svchax", allow_backdoor=False)

        # svchax=1: Backdoor: 123 is added and rejected unless allow_backdoor=True.
        rendered_hax = common.render_rsf_for_core(base_text, uses_svchax=True)
        _, _, svcs_hax = parse_rsf_sections(rendered_hax)
        self.assertEqual(svcs_hax.get("Backdoor"), 123)
        common.validate_hardened_rsf_text(rendered_hax, "with-svchax", allow_backdoor=True)
        with self.assertRaisesRegex(ValueError, "Backdoor|0x7B"):
            common.validate_hardened_rsf_text(rendered_hax, "with-svchax", allow_backdoor=False)

        # Stripping Backdoor from a template that already had it produces clean non-svchax RSF.
        stripped = common.render_rsf_for_core(rendered_hax, uses_svchax=False)
        _, _, svcs_stripped = parse_rsf_sections(stripped)
        self.assertNotIn("Backdoor", svcs_stripped)
        self.assertNotIn(123, svcs_stripped.values())

        # build_cxi_from_elf passes rendered RSF to makerom matching uses_svchax.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dummy_elf = tmp_dir / "core.elf"
            dummy_elf.write_bytes(b"\x7fELF")
            captured_rsf = tmp_dir / "captured.rsf"
            fake_makerom = tmp_dir / "makerom"
            fake_makerom.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'out=""; rsf=""\n'
                'while [ "$#" -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o) out=$2; shift 2 ;;\n'
                '    -rsf) rsf=$2; shift 2 ;;\n'
                '    *) shift ;;\n'
                '  esac\n'
                'done\n'
                f'cp "$rsf" "{captured_rsf}"\n'
                'printf "CXI" > "$out"\n',
                encoding="utf-8",
            )
            fake_makerom.chmod(0o755)

            pack.build_cxi_from_elf(
                dummy_elf,
                RSF_PATH,
                makerom_bin=str(fake_makerom),
                system_mode="64MB",
                system_mode_ext="124MB",
                uses_svchax=False,
            )
            _, _, seen_no_hax = parse_rsf_sections(captured_rsf.read_text(encoding="utf-8"))
            self.assertNotIn("Backdoor", seen_no_hax)

            pack.build_cxi_from_elf(
                dummy_elf,
                RSF_PATH,
                makerom_bin=str(fake_makerom),
                system_mode="64MB",
                system_mode_ext="124MB",
                uses_svchax=True,
            )
            _, _, seen_hax = parse_rsf_sections(captured_rsf.read_text(encoding="utf-8"))
            self.assertEqual(seen_hax.get("Backdoor"), 123)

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
