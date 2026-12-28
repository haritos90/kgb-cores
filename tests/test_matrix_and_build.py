#!/usr/bin/env python3
"""Schema tests for cores.tsv, THIRD-PARTY-LICENSES.md cross-checks, and build_core.sh dry-run."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORES_TSV = ROOT / "cores.tsv"
BUILD_SCRIPT = ROOT / "scripts" / "build_core.sh"
LICENSES_DOC = ROOT / "THIRD-PARTY-LICENSES.md"

EXPECTED_HEADER = [
    "core",
    "display_name",
    "systems",
    "upstream_repo",
    "core_rev",
    "core_makefile",
    "core_make_flags",
    "system_mode",
    "system_mode_ext",
    "ctr_flags",
    "license",
    "o3ds_ok",
    "n3ds_ok",
    "ra_supported",
    "core_ver",
]

REQUIRED_CORES = {
    "gambatte",
    "fceumm",
    "quicknes",
    "snes9x2010",
    "genesis_plus_gx",
    "picodrive",
    "mednafen_pce_fast",
    "pcsx_rearmed",
    "mednafen_ngp",
    "mednafen_wswan",
    "stella2014",
    "prosystem",
    "handy",
    "fbneo",
}

ALLOWED_LICENSES = frozenset(
    {"GPL-2.0", "GPL-3.0", "LGPL-2.1", "MIT", "Zlib", "Non-commercial", "MAME"}
)
ALLOWED_SYSTEM_MODES = frozenset({"64MB", "80MB", "96MB", "72MB", "32MB"})
ALLOWED_SYSTEM_MODE_EXT = frozenset({"Legacy", "124MB", "178MB"})
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
CORE_KEY_RE = re.compile(r"^[a-z0-9_]+$")
SYSTEM_KEY_RE = re.compile(r"^[a-z0-9]+(?:,[a-z0-9]+)*$")


def load_cores_tsv() -> tuple[list[str], list[dict[str, str]]]:
    lines = CORES_TSV.read_text(encoding="utf-8").splitlines()
    header = lines[0].split("\t")
    rows = []
    for idx, line in enumerate(lines[1:], start=2):
        cols = line.split("\t")
        if len(cols) != len(header):
            raise AssertionError(f"cores.tsv:{idx}: expected {len(header)} cols, got {len(cols)}")
        rows.append(dict(zip(header, cols)))
    return header, rows


class TestCoresMatrixAndBuildScript(unittest.TestCase):
    def test_cores_tsv_schema_and_policy_invariants(self):
        self.assertTrue(CORES_TSV.is_file(), "cores.tsv missing")
        header, rows = load_cores_tsv()
        self.assertEqual(header, EXPECTED_HEADER)

        by_core: dict[str, dict[str, str]] = {}
        for row in rows:
            core = row["core"]
            self.assertRegex(core, CORE_KEY_RE)
            self.assertNotIn(core, by_core, f"duplicate core {core}")
            by_core[core] = row

            self.assertTrue(row["display_name"].strip())
            self.assertRegex(row["systems"], SYSTEM_KEY_RE)
            self.assertTrue(
                row["upstream_repo"].startswith("https://github.com/"),
                f"{core}: upstream_repo must be https://github.com/...",
            )
            rev = row["core_rev"]
            self.assertTrue(
                rev == "unpinned" or bool(SHA40_RE.match(rev)),
                f"{core}: invalid core_rev {rev!r}",
            )
            self.assertTrue(row["core_makefile"].strip())
            self.assertIn("platform=ctr", row["core_make_flags"].split())
            self.assertIn(row["system_mode"], ALLOWED_SYSTEM_MODES)
            self.assertIn(row["system_mode_ext"], ALLOWED_SYSTEM_MODE_EXT)
            self.assertIn(row["license"], ALLOWED_LICENSES)
            self.assertIn(row["o3ds_ok"], ("0", "1"))
            self.assertIn(row["n3ds_ok"], ("0", "1"))
            self.assertEqual(row["n3ds_ok"], "1", f"{core}: core templates must support N3DS")
            self.assertIn(row["ra_supported"], ("0", "1"))
            ver = int(row["core_ver"])
            self.assertTrue(1 <= ver <= 65535, f"{core}: core_ver out of u16 range: {ver}")

        self.assertTrue(
            REQUIRED_CORES.issubset(by_core.keys()),
            f"missing required cores: {sorted(REQUIRED_CORES - by_core.keys())}",
        )

        # Verify license classifications and hardware flags
        for nc_core in ("snes9x2010", "genesis_plus_gx", "fbneo"):
            self.assertEqual(by_core[nc_core]["license"], "Non-commercial")
        self.assertEqual(by_core["picodrive"]["license"], "MAME")
        self.assertEqual(
            by_core["gambatte"]["core_rev"],
            "c0d68b5558324305da54bd5d1a31af66c4b0bf5a",
        )
        self.assertEqual(by_core["gambatte"]["core_ver"], "2")

        for svchax_core in ("picodrive", "pcsx_rearmed"):
            self.assertIn("APP_USE_SVCHAX=1", by_core[svchax_core]["ctr_flags"].split())
        for n3ds_only in ("snes9x2010", "genesis_plus_gx", "mednafen_pce_fast", "pcsx_rearmed", "fbneo"):
            self.assertEqual(by_core[n3ds_only]["o3ds_ok"], "0")

        # Every core and upstream repo must be attributed in THIRD-PARTY-LICENSES.md
        lic_text = LICENSES_DOC.read_text(encoding="utf-8")
        self.assertIn("https://github.com/libretro/RetroArch", lic_text)
        for core, row in by_core.items():
            self.assertIn(f"`{core}`", lic_text, f"{core} missing from THIRD-PARTY-LICENSES.md")
            self.assertIn(row["upstream_repo"], lic_text, f"{core} URL missing from THIRD-PARTY-LICENSES.md")

    def test_build_core_dry_run_for_all_cores(self):
        self.assertTrue(BUILD_SCRIPT.is_file(), "scripts/build_core.sh missing")
        _, rows = load_cores_tsv()
        for row in rows:
            core = row["core"]
            env = dict(os.environ)
            env["JOBS"] = "2"
            env["RA_DIR"] = "/opt/src/RetroArch"
            env["CORE_DIR"] = f"/opt/src/{core}"
            env["OUT_DIR"] = f"/opt/out/{core}"
            res = subprocess.run(
                ["bash", str(BUILD_SCRIPT), "--core", core, "--dry-run"],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(res.returncode, 0, f"{core} dry-run failed:\n{res.stderr}\n{res.stdout}")
            out = res.stdout

            self.assertIn(f"LIBRETRO={core}", out)
            self.assertIn("KGB_SINGLE_TITLE=1", out)
            self.assertIn("HAVE_CHEEVOS=1", out)
            self.assertIn("HAVE_NETWORKING=1", out)
            self.assertIn("HAVE_RETROSSL=1", out)
            self.assertIn("HAVE_RPNG=1", out)
            self.assertIn("HAVE_RGUI=1", out)
            self.assertIn("HAVE_PIX16=0", out)
            self.assertIn("HAVE_ONLINE_UPDATER=0", out)
            self.assertIn("HAVE_SUBTITLES=0", out)
            self.assertIn("HAVE_RAC3=0", out)
            self.assertNotRegex(out, r"(?:^|\s)-O[sz](?:\s|$)", "must never build with -Os or -Oz")

            if "APP_USE_SVCHAX=1" in row["ctr_flags"].split():
                self.assertIn("APP_USE_SVCHAX=1", out)
                self.assertIn("--uses-svchax", out)
            else:
                self.assertNotIn("--uses-svchax", out)

            if row["o3ds_ok"] == "0":
                self.assertIn("--new3ds-only", out)
            else:
                self.assertNotIn("--new3ds-only", out)

    def test_build_core_rejects_unknown_core_and_unsafe_rsf(self):
        self.assertTrue(BUILD_SCRIPT.is_file(), "scripts/build_core.sh missing")
        res = subprocess.run(
            ["bash", str(BUILD_SCRIPT), "--core", "nonexistent_core", "--dry-run"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)

        with tempfile.TemporaryDirectory() as tmp:
            orig = (ROOT / "templates" / "core_template.rsf").read_text(encoding="utf-8")
            for bad_svc in ("am:net", "am:u", "am:sys"):
                bad_rsf = Path(tmp) / f"unsafe_{bad_svc.replace(':', '_')}.rsf"
                bad_rsf.write_text(orig.replace("- soc:U\n", f"- {bad_svc}\n"), encoding="utf-8")
                res2 = subprocess.run(
                    ["bash", str(BUILD_SCRIPT), "--core", "gambatte", "--rsf", str(bad_rsf), "--dry-run"],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res2.returncode, 0, f"unsafe RSF with {bad_svc} must be rejected")


if __name__ == "__main__":
    unittest.main(verbosity=2)
