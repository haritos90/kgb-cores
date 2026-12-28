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
            sys_parts = row["systems"].split(",")
            self.assertEqual(len(sys_parts), len(set(sys_parts)), f"{core}: duplicate systems {row['systems']!r}")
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
                self.assertIn("svchax_backdoor=1", out)
            else:
                self.assertNotIn("--uses-svchax", out)
                self.assertIn("svchax_backdoor=0", out)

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

            backdoor_rsf = Path(tmp) / "with_backdoor.rsf"
            backdoor_rsf.write_text(
                orig.replace("    WaitSynchronizationN: 37\n", "    WaitSynchronizationN: 37\n    Backdoor: 123\n"),
                encoding="utf-8",
            )
            res_gb = subprocess.run(
                ["bash", str(BUILD_SCRIPT), "--core", "gambatte", "--rsf", str(backdoor_rsf), "--dry-run"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_gb.returncode, 0, "non-svchax core must reject RSF with Backdoor: 123")
            res_pico = subprocess.run(
                ["bash", str(BUILD_SCRIPT), "--core", "picodrive", "--rsf", str(backdoor_rsf), "--dry-run"],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_pico.returncode, 0, f"svchax core must accept Backdoor RSF: {res_pico.stderr}")

    def test_build_core_nested_makefile_runs_in_subdir_and_locates_archive(self):
        # 1. Dry-run for fbneo must invoke make in src/burner/libretro with -f Makefile.
        env = dict(os.environ)
        env["JOBS"] = "2"
        env["RA_DIR"] = "/opt/src/RetroArch"
        env["CORE_DIR"] = "/opt/src/fbneo"
        env["OUT_DIR"] = "/opt/out/fbneo"
        dry = subprocess.run(
            ["bash", str(BUILD_SCRIPT), "--core", "fbneo", "--dry-run"],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(dry.returncode, 0, msg=dry.stderr)
        self.assertIn(
            "step_core: nice make -C /opt/src/fbneo/src/burner/libretro -j2 -f Makefile platform=ctr",
            dry.stdout,
        )
        self.assertIn(
            "core_archive=/opt/src/fbneo/src/burner/libretro/fbneo_libretro_ctr.a",
            dry.stdout,
        )

        # 2. Real execution with nested makefile locates archive in build dir and falls back to CORE_DIR.
        for archive_mode in ("subdir", "root_fallback"):
            with self.subTest(archive_mode=archive_mode), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                ra_dir = tmp_dir / "RetroArch"
                core_dir = tmp_dir / "fbneo"
                out_dir = tmp_dir / "out"
                bin_dir = tmp_dir / "bin"
                for d in (ra_dir, core_dir / "src" / "burner" / "libretro", bin_dir):
                    d.mkdir(parents=True)

                git_env = dict(os.environ)
                git_env.update(
                    {
                        "GIT_AUTHOR_NAME": "Test",
                        "GIT_AUTHOR_EMAIL": "test@example.com",
                        "GIT_COMMITTER_NAME": "Test",
                        "GIT_COMMITTER_EMAIL": "test@example.com",
                    }
                )
                subprocess.run(["git", "-C", str(ra_dir), "init", "-q"], check=True, env=git_env)
                (ra_dir / "Makefile.ctr").write_text("# stub\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(ra_dir), "add", "."], check=True, env=git_env)
                subprocess.run(["git", "-C", str(ra_dir), "commit", "-q", "-m", "base"], check=True, env=git_env)
                ra_base = subprocess.check_output(
                    ["git", "-C", str(ra_dir), "rev-parse", "HEAD"], text=True
                ).strip()
                for idx in range(5):
                    (ra_dir / f"p{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(ra_dir), "add", "."], check=True, env=git_env)
                    subprocess.run(["git", "-C", str(ra_dir), "commit", "-q", "-m", f"p{idx}"], check=True, env=git_env)

                subprocess.run(["git", "-C", str(core_dir), "init", "-q"], check=True, env=git_env)
                (core_dir / "src" / "burner" / "libretro" / "Makefile").write_text("# stub\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(core_dir), "add", "."], check=True, env=git_env)
                subprocess.run(["git", "-C", str(core_dir), "commit", "-q", "-m", "core"], check=True, env=git_env)
                core_rev = subprocess.check_output(
                    ["git", "-C", str(core_dir), "rev-parse", "HEAD"], text=True
                ).strip()

                make_log = tmp_dir / "make.log"
                fake_make = bin_dir / "make"
                fake_make.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f'printf "%s\\n" "$*" >> "{make_log}"\n'
                    'cdir=""; mfile=""\n'
                    'while [ "$#" -gt 0 ]; do\n'
                    '  case "$1" in\n'
                    '    -C) cdir=$2; shift 2 ;;\n'
                    '    -f) mfile=$2; shift 2 ;;\n'
                    '    *) shift ;;\n'
                    '  esac\n'
                    'done\n'
                    'if [ "$mfile" = "Makefile.ctr" ]; then\n'
                    '  [ -f "$cdir/libretro_ctr.a" ] || { echo "missing libretro_ctr.a" >&2; exit 1; }\n'
                    '  printf "ELF" > "$cdir/retroarch_3ds.elf"\n'
                    'else\n'
                    '  [ "$mfile" = "Makefile" ] || { echo "expected basename Makefile, got $mfile" >&2; exit 1; }\n'
                    f'  if [ "{archive_mode}" = "subdir" ]; then\n'
                    '    printf "SUBDIR_ARCHIVE" > "$cdir/fbneo_libretro_ctr.a"\n'
                    '  else\n'
                    f'    printf "ROOT_ARCHIVE" > "{core_dir}/fbneo_libretro_ctr.a"\n'
                    '  fi\n'
                    'fi\n',
                    encoding="utf-8",
                )
                fake_make.chmod(0o755)

                fake_python = bin_dir / "fake_python"
                fake_python.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                fake_python.chmod(0o755)

                run_env = dict(os.environ)
                run_env.update(
                    {
                        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                        "RA_BASE_COMMIT": ra_base,
                        "CORE_REV": core_rev,
                        "PYTHON": str(fake_python),
                    }
                )
                res = subprocess.run(
                    [
                        "bash",
                        str(BUILD_SCRIPT),
                        "--core",
                        "fbneo",
                        "--ra-dir",
                        str(ra_dir),
                        "--core-dir",
                        str(core_dir),
                        "--out-dir",
                        str(out_dir),
                        "--skip-patch",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=run_env,
                )
                self.assertEqual(res.returncode, 0, msg=f"{res.stderr}\n{res.stdout}")
                log_lines = make_log.read_text(encoding="utf-8").splitlines()
                self.assertIn(f"-C {core_dir / 'src' / 'burner' / 'libretro'} -j2 -f Makefile platform=ctr", log_lines[0])
                expected_blob = b"SUBDIR_ARCHIVE" if archive_mode == "subdir" else b"ROOT_ARCHIVE"
                self.assertEqual((ra_dir / "libretro_ctr.a").read_bytes(), expected_blob)


if __name__ == "__main__":
    unittest.main(verbosity=2)
