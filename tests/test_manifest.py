#!/usr/bin/env python3
"""Unit, determinism, and validation/rejection tests for build_manifest.py."""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_SCRIPT = ROOT / "scripts" / "build_manifest.py"
CORES_TSV = ROOT / "cores.tsv"
PATCHES_DIR = ROOT / "patches" / "retroarch"

SAMPLE_RA_REV = "25c29457b6d21076e1c79d9b3b07d63945a24301"
GAMBATTE_REV = "c0d68b5558324305da54bd5d1a31af66c4b0bf5a"
SNES_REV = "1111111111111111111111111111111111111111"


def load_test_kct_helpers():
    path = ROOT / "tests" / "test_kct.py"
    spec = importlib.util.spec_from_file_location("tests.test_kct_helpers", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["tests.test_kct_helpers"] = mod
    spec.loader.exec_module(mod)
    return mod


def load_pack_module():
    path = ROOT / "scripts" / "pack_kct.py"
    spec = importlib.util.spec_from_file_location("scripts.pack_kct", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scripts.pack_kct"] = mod
    spec.loader.exec_module(mod)
    return mod


def load_manifest_module():
    path = ROOT / "scripts" / "build_manifest.py"
    spec = importlib.util.spec_from_file_location("scripts.build_manifest", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scripts.build_manifest"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBuildManifest(unittest.TestCase):
    def _make_sample_kct(
        self,
        *,
        core: str,
        core_ver: int,
        ra_rev: str,
        core_rev: str,
        license_tag: str,
        systems: str,
        flags_extra: int = 0,
    ) -> bytes:
        kct_helpers = load_test_kct_helpers()
        pack = load_pack_module()
        raw_code = b"\x00\x00\xa0\xe1" * 1024
        blz_code = kct_helpers.encode_blz_simple(raw_code)
        cxi = kct_helpers.build_synthetic_cxi(kct_helpers.build_synthetic_exheader(), blz_code)
        return pack.pack_kct_bytes_from_image(
            cxi,
            core=core,
            core_ver=core_ver,
            ra_rev=ra_rev,
            core_rev=core_rev,
            license_tag=license_tag,
            systems=systems,
            flags_extra=flags_extra,
        )

    def test_manifest_builds_deterministically_with_multiple_cores(self):
        self.assertTrue(MANIFEST_SCRIPT.is_file(), "scripts/build_manifest.py missing")
        pack = load_pack_module()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            kct_dir = tmp_dir / "kct"
            kct_dir.mkdir()

            (kct_dir / "gambatte.kct").write_bytes(
                self._make_sample_kct(
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=GAMBATTE_REV,
                    license_tag="GPL-2.0",
                    systems="gb,gbc",
                    flags_extra=0,
                )
            )
            (kct_dir / "snes9x2010.kct").write_bytes(
                self._make_sample_kct(
                    core="snes9x2010",
                    core_ver=1,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SNES_REV,
                    license_tag="Non-commercial",
                    systems="snes",
                    flags_extra=pack.FLAG_NEW_3DS_ONLY,
                )
            )

            out_a = tmp_dir / "index_a.tsv"
            out_b = tmp_dir / "index_b.tsv"
            env = dict(os.environ)
            env["SOURCE_DATE_EPOCH"] = "1700000000"

            for out_path in (out_a, out_b):
                res = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(MANIFEST_SCRIPT),
                        "--kct-dir",
                        str(kct_dir),
                        "--cores-tsv",
                        str(CORES_TSV),
                        "--patches-dir",
                        str(PATCHES_DIR),
                        "--ra-rev",
                        SAMPLE_RA_REV,
                        "--out",
                        str(out_path),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                )
                self.assertEqual(res.returncode, 0, f"build_manifest failed:\n{res.stderr}\n{res.stdout}")

            text_a = out_a.read_bytes()
            text_b = out_b.read_bytes()
            self.assertEqual(text_a, text_b, "cores.index.tsv must be byte-for-byte deterministic")

            lines = text_a.decode("utf-8").splitlines()
            self.assertEqual(
                lines[0],
                "kind\tkey\tsha256\traw_bytes\tpacked_bytes\tcore_ver\tflags\textra",
            )
            self.assertEqual(lines[1], "meta\tschema_version\t1\t0\t0\t0\t0\t")
            self.assertEqual(lines[2], "meta\tsigned_at\t1700000000\t0\t0\t0\t0\t")
            self.assertTrue(lines[3].startswith(f"meta\tra_rev\t{SAMPLE_RA_REV}\t0\t0\t0\t0\tpatches="))

            core_rows = [ln.split("\t") for ln in lines[4:]]
            self.assertEqual([r[1] for r in core_rows], ["gambatte", "snes9x2010"])
            self.assertEqual(core_rows[0][5], "2")
            self.assertEqual(core_rows[0][6], "0x0011")
            self.assertIn("license=GPL-2.0;o3ds_ok=1;systems=gb,gbc", core_rows[0][7])
            self.assertEqual(core_rows[1][5], "1")
            self.assertEqual(core_rows[1][6], "0x0013")
            self.assertIn("license=Non-commercial;o3ds_ok=0;systems=snes", core_rows[1][7])

    def test_manifest_rejects_corrupt_or_mismatched_kct(self):
        self.assertTrue(MANIFEST_SCRIPT.is_file(), "scripts/build_manifest.py missing")

        valid_gb = self._make_sample_kct(
            core="gambatte",
            core_ver=2,
            ra_rev=SAMPLE_RA_REV,
            core_rev=GAMBATTE_REV,
            license_tag="GPL-2.0",
            systems="gb,gbc",
        )

        # 1. Empty kct-dir rejected
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(MANIFEST_SCRIPT),
                    "--kct-dir",
                    tmp,
                    "--cores-tsv",
                    str(CORES_TSV),
                    "--ra-rev",
                    SAMPLE_RA_REV,
                    "--signed-at",
                    "1700000000",
                    "--out",
                    str(Path(tmp) / "out.tsv"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

        # 2. Corrupted KCT byte rejected
        with tempfile.TemporaryDirectory() as tmp:
            bad = bytearray(valid_gb)
            bad[-1] ^= 0xFF
            (Path(tmp) / "gambatte.kct").write_bytes(bytes(bad))
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(MANIFEST_SCRIPT),
                    "--kct-dir",
                    tmp,
                    "--cores-tsv",
                    str(CORES_TSV),
                    "--ra-rev",
                    SAMPLE_RA_REV,
                    "--signed-at",
                    "1700000000",
                    "--out",
                    str(Path(tmp) / "out.tsv"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

        # 3. Mismatched filename vs internal core metadata rejected
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "fceumm.kct").write_bytes(valid_gb)
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(MANIFEST_SCRIPT),
                    "--kct-dir",
                    tmp,
                    "--cores-tsv",
                    str(CORES_TSV),
                    "--ra-rev",
                    SAMPLE_RA_REV,
                    "--signed-at",
                    "1700000000",
                    "--out",
                    str(Path(tmp) / "out.tsv"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

        # 4. Mismatched NEW_3DS_ONLY vs o3ds_ok=0 rejected (snes9x2010 missing NEW_3DS_ONLY)
        with tempfile.TemporaryDirectory() as tmp:
            bad_snes = self._make_sample_kct(
                core="snes9x2010",
                core_ver=1,
                ra_rev=SAMPLE_RA_REV,
                core_rev=SNES_REV,
                license_tag="Non-commercial",
                systems="snes",
                flags_extra=0,  # missing FLAG_NEW_3DS_ONLY!
            )
            (Path(tmp) / "snes9x2010.kct").write_bytes(bad_snes)
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(MANIFEST_SCRIPT),
                    "--kct-dir",
                    tmp,
                    "--cores-tsv",
                    str(CORES_TSV),
                    "--ra-rev",
                    SAMPLE_RA_REV,
                    "--signed-at",
                    "1700000000",
                    "--out",
                    str(Path(tmp) / "out.tsv"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

    def test_manifest_rejects_unsafe_filenames_and_noncanonical_rows(self):
        manifest_mod = load_manifest_module()

        # 1. Safe vs unsafe .kct filenames
        self.assertTrue(manifest_mod.is_safe_kct_name("gambatte.kct"))
        self.assertTrue(manifest_mod.is_safe_kct_name("genesis_plus_gx.kct"))
        for bad_name in (
            "..kct",
            ".hidden.kct",
            ".kct",
            "foo..bar.kct",
            "../gambatte.kct",
            "dir/gambatte.kct",
            "GAMBATTE.kct",
            "gambatte.bin",
            "",
        ):
            self.assertFalse(
                manifest_mod.is_safe_kct_name(bad_name),
                f"unsafe filename unexpectedly accepted: {bad_name!r}",
            )

        valid_gb = self._make_sample_kct(
            core="gambatte",
            core_ver=2,
            ra_rev=SAMPLE_RA_REV,
            core_rev=GAMBATTE_REV,
            license_tag="GPL-2.0",
            systems="gb,gbc",
        )

        # 2. Dotfile / ..kct present in kct_dir rejected during build
        for bad_file in ("..kct", ".hidden.kct"):
            with tempfile.TemporaryDirectory() as tmp:
                kct_dir = Path(tmp) / "kct"
                kct_dir.mkdir()
                (kct_dir / "gambatte.kct").write_bytes(valid_gb)
                (kct_dir / bad_file).write_bytes(valid_gb)
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    manifest_mod.build_manifest_text(
                        kct_dir=kct_dir,
                        cores_tsv=CORES_TSV,
                        ra_rev=SAMPLE_RA_REV,
                        signed_at=1700000000,
                    )

        # 3. Verify round-trip valid manifest and reject every malformed / non-canonical row mutation
        with tempfile.TemporaryDirectory() as tmp:
            kct_dir = Path(tmp) / "kct"
            kct_dir.mkdir()
            (kct_dir / "gambatte.kct").write_bytes(valid_gb)
            good_text = manifest_mod.build_manifest_text(
                kct_dir=kct_dir,
                cores_tsv=CORES_TSV,
                ra_rev=SAMPLE_RA_REV,
                signed_at=1700000000,
                patches_dir=PATCHES_DIR,
            )

        manifest_mod.verify_manifest_text(good_text)

        good_lines = good_text.splitlines()
        core_cols = good_lines[4].split("\t")

        def rebuild_with_core_cols(new_cols: list[str]) -> str:
            lines = list(good_lines)
            lines[4] = "\t".join(new_cols)
            return "\n".join(lines) + "\n"

        # Leading '+' in flags, core_ver, raw_bytes, packed_bytes, signed_at, bounds, ordering
        code_blz_val = int(core_cols[7].split(";")[1].split("=")[1])
        bad_manifests = [
            ("path=..kct", good_text.replace("path=gambatte.kct;", "path=..kct;")),
            ("path=.hidden.kct", good_text.replace("path=gambatte.kct;", "path=.hidden.kct;")),
            ("path mismatch", good_text.replace("path=gambatte.kct;", "path=fceumm.kct;")),
            ("packed_bytes < overhead + code_blz", rebuild_with_core_cols(core_cols[:4] + ["1"] + core_cols[5:])),
            (
                "packed_bytes missing 1B meta",
                rebuild_with_core_cols(core_cols[:4] + [str(96 + 2048 + code_blz_val)] + core_cols[5:]),
            ),
            (
                "packed_bytes > max meta + overhead + code_blz",
                rebuild_with_core_cols(core_cols[:4] + [str(96 + 4097 + 2048 + code_blz_val)] + core_cols[5:]),
            ),
            (
                "code_blz_bytes > 32 MiB",
                good_text.replace(
                    f"code_blz_bytes={code_blz_val};",
                    f"code_blz_bytes={32 * 1024 * 1024 + 1};",
                ),
            ),
            ("flags + prefix", rebuild_with_core_cols(core_cols[:6] + ["0x+0011"] + core_cols[7:])),
            ("flags uppercase", rebuild_with_core_cols(core_cols[:6] + ["0x001A"] + core_cols[7:])),
            ("flags missing acdesc", rebuild_with_core_cols(core_cols[:6] + ["0x0001"] + core_cols[7:])),
            ("flags missing blz", rebuild_with_core_cols(core_cols[:6] + ["0x0010"] + core_cols[7:])),
            ("core_ver + prefix", rebuild_with_core_cols(core_cols[:5] + ["+2"] + core_cols[6:])),
            ("core_ver leading zero", rebuild_with_core_cols(core_cols[:5] + ["02"] + core_cols[6:])),
            ("raw_bytes + prefix", rebuild_with_core_cols(core_cols[:3] + [f"+{core_cols[3]}"] + core_cols[4:])),
            ("raw_bytes > 64 MiB", rebuild_with_core_cols(core_cols[:3] + [str(64 * 1024 * 1024 + 1)] + core_cols[4:])),
            ("signed_at zero", good_text.replace("1700000000", "0")),
            ("signed_at negative", good_text.replace("1700000000", "-1")),
            ("signed_at leading zero", good_text.replace("1700000000", "01700000000")),
            ("signed_at + prefix", good_text.replace("1700000000", "+1700000000")),
            ("duplicate core row", good_text + good_lines[4] + "\n"),
            ("duplicate system keys", good_text.replace("systems=gb,gbc", "systems=gb,gb")),
            ("unsorted core rows", good_text + good_lines[4].replace("gambatte", "fceumm") + "\n"),
            ("CRLF ending", good_text.replace("\n", "\r\n")),
        ]
        for label, bad_text in bad_manifests:
            with self.subTest(case=label), self.assertRaises(ValueError, msg=f"expected rejection for {label}"):
                manifest_mod.verify_manifest_text(bad_text)

        # 4. build_manifest_text and CLI reject signed_at <= 0.
        with tempfile.TemporaryDirectory() as tmp:
            kct_dir = Path(tmp) / "kct"
            kct_dir.mkdir()
            (kct_dir / "gambatte.kct").write_bytes(valid_gb)
            for bad_ts in (0, -1):
                with self.subTest(signed_at=bad_ts), self.assertRaisesRegex(ValueError, "signed_at"):
                    manifest_mod.build_manifest_text(
                        kct_dir=kct_dir,
                        cores_tsv=CORES_TSV,
                        ra_rev=SAMPLE_RA_REV,
                        signed_at=bad_ts,
                    )
            cli = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(MANIFEST_SCRIPT),
                    "--kct-dir",
                    str(kct_dir),
                    "--cores-tsv",
                    str(CORES_TSV),
                    "--ra-rev",
                    SAMPLE_RA_REV,
                    "--signed-at",
                    "0",
                    "--out",
                    str(Path(tmp) / "out.tsv"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cli.returncode, 0, "CLI must reject --signed-at 0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
