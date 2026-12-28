#!/usr/bin/env python3
"""Unit, round-trip, determinism, safety, and corruption-rejection tests for pack_kct.py."""

import hashlib
import importlib.util
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACK_SCRIPT = ROOT / "scripts" / "pack_kct.py"
SCHEMA_DOC = ROOT / "schemas" / "kct.md"
CORES_TSV = ROOT / "cores.tsv"

SAMPLE_RA_REV = "25c29457b6d21076e1c79d9b3b07d63945a24301"
SAMPLE_CORE_REV = "c0d68b5558324305da54bd5d1a31af66c4b0bf5a"


def load_pack_module():
    spec = importlib.util.spec_from_file_location("scripts.pack_kct", PACK_SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {PACK_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scripts.pack_kct"] = mod
    spec.loader.exec_module(mod)
    return mod


def encode_blz_simple(raw: bytes) -> bytes:
    """Minimal pure-Python 3DS backward-LZ77 encoder for test fixtures."""
    rev_stream = bytearray()
    dst = len(raw)
    while dst > 0:
        flag_idx = len(rev_stream)
        rev_stream.append(0)
        flags = 0
        for bit in range(8):
            if dst <= 0:
                break
            # Check for a valid backref at disp=4 when enough decompressed suffix exists.
            if dst + 4 <= len(raw) and dst >= 3 and raw[dst - 1] == raw[dst + 3]:
                max_len = min(18, dst)
                match_len = 0
                while match_len < max_len and raw[dst - 1 - match_len] == raw[dst + 3 - match_len]:
                    match_len += 1
                if match_len >= 3:
                    flags |= 0x80 >> bit
                    disp_enc = 4 - 3
                    len_enc = match_len - 3
                    hi = (len_enc << 4) | ((disp_enc >> 8) & 0x0F)
                    lo = disp_enc & 0xFF
                    # Decompressor reads hi at src-1 then lo at src-2; rev_stream is reversed at the end.
                    rev_stream.append(hi)
                    rev_stream.append(lo)
                    dst -= match_len
                    continue
            dst -= 1
            rev_stream.append(raw[dst])
        rev_stream[flag_idx] = flags

    payload = bytes(reversed(rev_stream))
    total_len = len(payload) + 8
    if total_len >= len(raw):
        raise AssertionError("synthetic fixture failed to shrink under BLZ")
    hdr_and_top = (8 << 24) | total_len
    inc_size = len(raw) - total_len
    return payload + struct.pack("<II", hdr_and_top, inc_size)


def build_synthetic_exheader(
    *,
    proc_name: bytes = b"TESTAPP",
    title_id: int = 0x0004000009AC3600,
    sci_flags: int = 0x03,
    services: list[str] | None = None,
    sig_fill: int = 0xAA,
) -> bytes:
    if services is None:
        services = ["APT:U", "cfg:u", "dsp::DSP", "fs:USER", "gsp::Gpu", "hid:USER", "ps:ps", "soc:U"]
    exhdr = bytearray(0x800)
    exhdr[0 : len(proc_name[:8])] = proc_name[:8]
    exhdr[0x0D] = sci_flags
    struct.pack_into("<H", exhdr, 0x0E, 2)  # remaster version
    struct.pack_into("<IIII", exhdr, 0x10, 0x100000, 1, 0x1000, 0x4000)  # text + stack
    struct.pack_into("<Q", exhdr, 0x1C0, 0x2000)  # dummy savedata size (normalized to 0 on pack)
    struct.pack_into("<Q", exhdr, 0x1C8, title_id)  # jump id
    struct.pack_into("<Q", exhdr, 0x200, title_id)  # ACI program id
    struct.pack_into("<I", exhdr, 0x208, 2)  # core version
    for idx, svc in enumerate(services):
        raw_svc = svc.encode("ascii")[:8]
        exhdr[0x250 + idx * 8 : 0x250 + idx * 8 + len(raw_svc)] = raw_svc
        exhdr[0x650 + idx * 8 : 0x650 + idx * 8 + len(raw_svc)] = raw_svc
    exhdr[0x400:0x600] = bytes([sig_fill]) * 0x200  # dummy AccessDesc signature + pubkey
    struct.pack_into("<Q", exhdr, 0x600, title_id)  # AccessDesc program id
    struct.pack_into("<I", exhdr, 0x608, 2)
    return bytes(exhdr)


def build_synthetic_cxi(exheader: bytes, code_payload: bytes, product_code: str = "CTR-H-GB9AC36") -> bytes:
    media = 0x200
    code_padded_len = ((len(code_payload) + media - 1) // media) * media
    exefs_header = bytearray(media)
    exefs_header[0:5] = b".code"
    struct.pack_into("<II", exefs_header, 8, 0, len(code_payload))
    exefs_header[0xC0 + 9 * 32 : 0xC0 + 10 * 32] = hashlib.sha256(code_payload).digest()
    exefs = bytes(exefs_header) + code_payload + bytes(code_padded_len - len(code_payload))

    exefs_off_units = (media + len(exheader)) // media
    exefs_sz_units = len(exefs) // media
    total_units = exefs_off_units + exefs_sz_units

    ncch = bytearray(media)
    ncch[0x100:0x104] = b"NCCH"
    struct.pack_into("<I", ncch, 0x104, total_units)
    raw_prod = product_code.encode("ascii")[:16]
    ncch[0x150 : 0x150 + len(raw_prod)] = raw_prod
    ncch[0x160:0x180] = hashlib.sha256(exheader[:0x400]).digest()
    struct.pack_into("<I", ncch, 0x180, 0x400)
    struct.pack_into("<III", ncch, 0x1A0, exefs_off_units, exefs_sz_units, 1)
    ncch[0x1C0:0x1E0] = hashlib.sha256(exefs[:media]).digest()
    return bytes(ncch) + exheader + exefs


def build_synthetic_cia(cxi: bytes, title_id: int = 0x0004000009AC3600, version: int = 2) -> bytes:
    def align64(n: int) -> int:
        return (n + 63) & ~63

    hdr_sz = 0x2020
    cert = bytes(0xA00)
    tik = bytearray(0x350)
    struct.pack_into(">I", tik, 0, 0x10004)  # RSA-2048 SHA-256 -> sig size 0x140
    struct.pack_into(">Q", tik, 0x140 + 0x9C, title_id)
    struct.pack_into(">H", tik, 0x140 + 0xA6, version)

    tmd = bytearray(0xB34)
    struct.pack_into(">I", tmd, 0, 0x10004)
    struct.pack_into(">Q", tmd, 0x140 + 0x4C, title_id)
    struct.pack_into(">H", tmd, 0x140 + 0x9C, version)

    cia_hdr = bytearray(hdr_sz)
    struct.pack_into(
        "<IHHIIIIQ",
        cia_hdr,
        0,
        hdr_sz,
        0,
        0,
        len(cert),
        len(tik),
        len(tmd),
        0,
        len(cxi),
    )

    out = bytearray()
    for part in (bytes(cia_hdr), cert, bytes(tik), bytes(tmd), cxi):
        out.extend(part)
        pad = align64(len(part)) - len(part)
        out.extend(bytes(pad))
    return bytes(out)


class TestKctContainerAndPacker(unittest.TestCase):
    def test_schema_and_script_exist(self):
        self.assertTrue(SCHEMA_DOC.is_file(), "schemas/kct.md missing")
        self.assertTrue(PACK_SCRIPT.is_file(), "scripts/pack_kct.py missing")

    def test_pack_verify_unpack_roundtrip_from_cia_and_cxi(self):
        self.assertTrue(PACK_SCRIPT.is_file(), "scripts/pack_kct.py missing")
        mod = load_pack_module()

        raw_code = (b"\x00\x00\xa0\xe1" * 1024) + (b"\x01\x23\x45\x67" * 512)
        blz_code = encode_blz_simple(raw_code)
        self.assertEqual(mod.decompress_blz(blz_code), raw_code)

        exhdr_a = build_synthetic_exheader(proc_name=b"GBOWN", title_id=0x0004000009AC3600, sig_fill=0x11)
        cxi_a = build_synthetic_cxi(exhdr_a, blz_code)
        cia_a = build_synthetic_cia(cxi_a, title_id=0x0004000009AC3600, version=2)

        # Second build with different dummy Title ID, Process Name, and AccessDesc signature bytes.
        exhdr_b = build_synthetic_exheader(proc_name=b"OTHER", title_id=0x0004000009123400, sig_fill=0x99)
        cxi_b = build_synthetic_cxi(exhdr_b, blz_code, product_code="CTR-H-OTHER01")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cia_path = tmp_dir / "sample.cia"
            cxi_path = tmp_dir / "sample.cxi"
            kct_a = tmp_dir / "from_cia.kct"
            kct_b = tmp_dir / "from_cxi.kct"
            unpack_dir = tmp_dir / "unpacked"
            cia_path.write_bytes(cia_a)
            cxi_path.write_bytes(cxi_b)

            for src_path, dst_path in ((cia_path, kct_a), (cxi_path, kct_b)):
                res = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(PACK_SCRIPT),
                        "pack",
                        "--input",
                        str(src_path),
                        "--core",
                        "gambatte",
                        "--cores-tsv",
                        str(CORES_TSV),
                        "--ra-rev",
                        SAMPLE_RA_REV,
                        "--out",
                        str(dst_path),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"pack failed:\n{res.stderr}\n{res.stdout}")

            # Determinism: CIA input and CXI input with different dummy Title IDs produce IDENTICAL .kct!
            self.assertEqual(kct_a.read_bytes(), kct_b.read_bytes(), "KCT output must be byte-for-byte deterministic")

            # Verify CLI
            vres = subprocess.run(
                [sys.executable, "-I", "-B", str(PACK_SCRIPT), "verify", str(kct_a)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(vres.returncode, 0, f"verify failed:\n{vres.stderr}\n{vres.stdout}")

            # Inspect CLI
            ires = subprocess.run(
                [sys.executable, "-I", "-B", str(PACK_SCRIPT), "inspect", str(kct_a)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ires.returncode, 0, f"inspect failed:\n{ires.stderr}\n{ires.stdout}")
            self.assertIn("core=gambatte", ires.stdout)
            self.assertIn(f"code_raw_size={len(raw_code)}", ires.stdout)

            # Unpack round-trip + decompressed SHA-256 verification
            ures = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(PACK_SCRIPT),
                    "unpack",
                    str(kct_a),
                    "--out-dir",
                    str(unpack_dir),
                    "--decompress-code",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ures.returncode, 0, f"unpack failed:\n{ures.stderr}\n{ures.stdout}")
            self.assertEqual((unpack_dir / "code.bin").read_bytes(), blz_code)
            self.assertEqual((unpack_dir / "code.raw.bin").read_bytes(), raw_code)
            unpacked_exhdr = (unpack_dir / "exheader.bin").read_bytes()
            self.assertEqual(len(unpacked_exhdr), 0x800)
            self.assertEqual(unpacked_exhdr[0x000:0x008], bytes(8))
            self.assertEqual(unpacked_exhdr[0x1C0:0x1D0], bytes(16))
            self.assertEqual(unpacked_exhdr[0x200:0x208], bytes(8))
            self.assertEqual(unpacked_exhdr[0x400:0x608], bytes(0x208))

    def test_pack_rejects_unsafe_exheader_and_uncompressed_code(self):
        self.assertTrue(PACK_SCRIPT.is_file(), "scripts/pack_kct.py missing")
        mod = load_pack_module()

        raw_code = b"\x00\x00\xa0\xe1" * 1024
        blz_code = encode_blz_simple(raw_code)

        # Missing ps:ps
        no_ps = build_synthetic_cxi(
            build_synthetic_exheader(services=["APT:U", "fs:USER", "soc:U"]),
            blz_code,
        )
        with self.assertRaisesRegex(ValueError, "ps:ps"):
            mod.pack_kct_bytes_from_image(
                no_ps,
                core="gambatte",
                core_ver=2,
                ra_rev=SAMPLE_RA_REV,
                core_rev=SAMPLE_CORE_REV,
                license_tag="GPL-2.0",
                systems="gb,gbc",
                flags_extra=0,
            )

        # Present am:net
        with_am = build_synthetic_cxi(
            build_synthetic_exheader(services=["APT:U", "fs:USER", "ps:ps", "am:net"]),
            blz_code,
        )
        with self.assertRaisesRegex(ValueError, "am:net"):
            mod.pack_kct_bytes_from_image(
                with_am,
                core="gambatte",
                core_ver=2,
                ra_rev=SAMPLE_RA_REV,
                core_rev=SAMPLE_CORE_REV,
                license_tag="GPL-2.0",
                systems="gb,gbc",
                flags_extra=0,
            )

        # Uncompressed SCI flags (missing 0x01)
        uncompressed = build_synthetic_cxi(
            build_synthetic_exheader(sci_flags=0x02),
            raw_code,
        )
        with self.assertRaisesRegex(ValueError, "BLZ|CompressExefsCode"):
            mod.pack_kct_bytes_from_image(
                uncompressed,
                core="gambatte",
                core_ver=2,
                ra_rev=SAMPLE_RA_REV,
                core_rev=SAMPLE_CORE_REV,
                license_tag="GPL-2.0",
                systems="gb,gbc",
                flags_extra=0,
            )

    def test_verify_rejects_every_corruption_class(self):
        self.assertTrue(PACK_SCRIPT.is_file(), "scripts/pack_kct.py missing")
        mod = load_pack_module()

        raw_code = b"\x00\x00\xa0\xe1" * 1024
        blz_code = encode_blz_simple(raw_code)
        cxi = build_synthetic_cxi(build_synthetic_exheader(), blz_code)
        valid = mod.pack_kct_bytes_from_image(
            cxi,
            core="gambatte",
            core_ver=2,
            ra_rev=SAMPLE_RA_REV,
            core_rev=SAMPLE_CORE_REV,
            license_tag="GPL-2.0",
            systems="gb,gbc",
            flags_extra=0,
        )
        parsed = mod.verify_kct_bytes(valid)
        self.assertEqual(parsed.core, "gambatte")
        self.assertEqual(parsed.code_raw_size, len(raw_code))
        self.assertEqual(parsed.code_blz_size, len(blz_code))

        # 1. Bad magic
        bad_magic = b"KCT2" + valid[4:]
        with self.assertRaisesRegex(ValueError, "magic"):
            mod.verify_kct_bytes(bad_magic)

        # 2. Bad format version
        bad_ver = bytearray(valid)
        struct.pack_into("<H", bad_ver, 4, 2)
        with self.assertRaisesRegex(ValueError, "version"):
            mod.verify_kct_bytes(bytes(bad_ver))

        # 3. Non-zero reserved field
        bad_res = bytearray(valid)
        struct.pack_into("<I", bad_res, 0x1C, 1)
        with self.assertRaisesRegex(ValueError, "reserved"):
            mod.verify_kct_bytes(bytes(bad_res))

        # 4. Unknown flag bits
        bad_flags = bytearray(valid)
        struct.pack_into("<I", bad_flags, 0x08, 0x80000011)
        with self.assertRaisesRegex(ValueError, "flag"):
            mod.verify_kct_bytes(bytes(bad_flags))

        # 5. Truncated payload
        with self.assertRaisesRegex(ValueError, "length|truncated"):
            mod.verify_kct_bytes(valid[:-1])

        # 6. Trailing garbage byte
        with self.assertRaisesRegex(ValueError, "length|trailing"):
            mod.verify_kct_bytes(valid + b"\x00")

        # 7. Corrupted .code byte (fails code_sha256)
        bad_code = bytearray(valid)
        bad_code[-1] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "code_sha256"):
            mod.verify_kct_bytes(bytes(bad_code))

        # 8. Corrupted ExHeader byte (fails exheader_sha256)
        bad_exhdr = bytearray(valid)
        meta_len = struct.unpack_from("<I", valid, 0x18)[0]
        bad_exhdr[0x60 + meta_len + 0x20] ^= 0x01
        with self.assertRaisesRegex(ValueError, "exheader_sha256"):
            mod.verify_kct_bytes(bytes(bad_exhdr))

        # 9. Valid SHA-256 over bogus BLZ payload fails BLZ decompression check
        bad_blz_blob = bytearray(valid)
        code_off = 0x60 + meta_len + 0x800
        bad_payload = b"\xff" * len(blz_code)
        bad_blz_blob[code_off:] = bad_payload
        bad_blz_blob[0x20:0x40] = hashlib.sha256(bad_payload).digest()
        with self.assertRaisesRegex(ValueError, "BLZ"):
            mod.verify_kct_bytes(bytes(bad_blz_blob))

        # 10. Valid exheader_sha256 over forged ExHeader containing am:net still rejected!
        forged_exhdr = bytearray(valid[0x60 + meta_len : code_off])
        forged_exhdr[0x250 + 8 * 8 : 0x250 + 8 * 8 + 6] = b"am:net"
        forged_exhdr[0x650 + 8 * 8 : 0x650 + 8 * 8 + 6] = b"am:net"
        forged = bytearray(valid)
        forged[0x60 + meta_len : code_off] = forged_exhdr
        forged[0x40:0x60] = hashlib.sha256(forged_exhdr).digest()
        with self.assertRaisesRegex(ValueError, "am:net"):
            mod.verify_kct_bytes(bytes(forged))


if __name__ == "__main__":
    unittest.main(verbosity=2)
