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

    def _forge_kct(
        self,
        valid: bytes,
        *,
        exheader_mutator=None,
        meta_bytes_override: bytes | None = None,
        header_mutator=None,
    ) -> bytes:
        meta_len = struct.unpack_from("<I", valid, 0x18)[0]
        exhdr_sz = struct.unpack_from("<I", valid, 0x14)[0]
        meta_bytes = valid[0x60 : 0x60 + meta_len]
        exhdr = bytearray(valid[0x60 + meta_len : 0x60 + meta_len + exhdr_sz])
        code_blz = valid[0x60 + meta_len + exhdr_sz :]
        if exheader_mutator is not None:
            exheader_mutator(exhdr)
        if meta_bytes_override is not None:
            meta_bytes = meta_bytes_override
        hdr = bytearray(valid[:0x60])
        struct.pack_into("<I", hdr, 0x14, len(exhdr))
        struct.pack_into("<I", hdr, 0x18, len(meta_bytes))
        hdr[0x20:0x40] = hashlib.sha256(code_blz).digest()
        hdr[0x40:0x60] = hashlib.sha256(exhdr).digest()
        if header_mutator is not None:
            header_mutator(hdr)
        return bytes(hdr) + meta_bytes + bytes(exhdr) + code_blz

    def _make_valid_kct(self, mod) -> tuple[bytes, bytes]:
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
        return valid, blz_code

    def test_sac_wildcards_gaps_duplicates_and_slot_format_rejected(self):
        mod = load_pack_module()
        valid, blz_code = self._make_valid_kct(mod)

        # 1. Wildcard entries (am:*, am:n*, a*, *, ps:*) rejected at pack and verify time.
        for wildcard in ("am:*", "am:n*", "a*", "*", "ps:*"):
            cxi = build_synthetic_cxi(
                build_synthetic_exheader(services=["APT:U", "fs:USER", "ps:ps", wildcard]),
                blz_code,
            )
            with self.assertRaisesRegex(ValueError, "wildcard"):
                mod.pack_kct_bytes_from_image(
                    cxi,
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SAMPLE_CORE_REV,
                    license_tag="GPL-2.0",
                    systems="gb,gbc",
                )

            raw_w = wildcard.encode("ascii").ljust(8, b"\x00")
            forged = self._forge_kct(
                valid,
                exheader_mutator=lambda e, w=raw_w: (
                    e.__setitem__(slice(0x250 + 8 * 8, 0x250 + 9 * 8), w),
                    e.__setitem__(slice(0x650 + 8 * 8, 0x650 + 9 * 8), w),
                ),
            )
            with self.assertRaisesRegex(ValueError, "wildcard"):
                mod.verify_kct_bytes(forged)

        # 2. Empty-slot gap in SAC (slot 0 empty, slot 1 ps:ps; or gap between entries).
        def put_gap_aci(e: bytearray) -> None:
            e[0x250 : 0x250 + 34 * 8] = bytes(34 * 8)
            e[0x250 + 8 : 0x250 + 13] = b"ps:ps"

        def put_gap_both(e: bytearray) -> None:
            for base in (0x250, 0x650):
                e[base : base + 34 * 8] = bytes(34 * 8)
                e[base : base + 5] = b"APT:U"
                e[base + 16 : base + 21] = b"ps:ps"

        for mut in (put_gap_aci, put_gap_both):
            raw_ex = bytearray(build_synthetic_exheader())
            mut(raw_ex)
            cxi = build_synthetic_cxi(bytes(raw_ex), blz_code)
            with self.assertRaisesRegex(ValueError, "empty slot"):
                mod.pack_kct_bytes_from_image(
                    cxi,
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SAMPLE_CORE_REV,
                    license_tag="GPL-2.0",
                    systems="gb,gbc",
                )
            forged = self._forge_kct(valid, exheader_mutator=mut)
            with self.assertRaisesRegex(ValueError, "empty slot"):
                mod.verify_kct_bytes(forged)

        # 3. Duplicate SAC entries (in ACI only, AccessDesc only, or both) must be rejected.
        def put_dup_aci_only(e: bytearray) -> None:
            e[0x250 + 8 * 8 : 0x250 + 8 * 8 + 5] = b"ps:ps"

        def put_dup_acdesc_only(e: bytearray) -> None:
            e[0x650 + 8 * 8 : 0x650 + 8 * 8 + 5] = b"ps:ps"

        def put_dup_both(e: bytearray) -> None:
            e[0x250 + 8 * 8 : 0x250 + 8 * 8 + 5] = b"ps:ps"
            e[0x650 + 8 * 8 : 0x650 + 8 * 8 + 5] = b"ps:ps"

        for mut in (put_dup_aci_only, put_dup_acdesc_only, put_dup_both):
            raw_ex = bytearray(build_synthetic_exheader())
            mut(raw_ex)
            cxi = build_synthetic_cxi(bytes(raw_ex), blz_code)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                mod.pack_kct_bytes_from_image(
                    cxi,
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SAMPLE_CORE_REV,
                    license_tag="GPL-2.0",
                    systems="gb,gbc",
                )
            forged = self._forge_kct(valid, exheader_mutator=mut)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                mod.verify_kct_bytes(forged)

        # 4. Malformed 8-byte SAC slot padding/bytes: leading NUL, embedded NUL, trailing space, non-printable.
        bad_slots = [
            (b"\x00ps:ps\x00\x00", "NUL"),
            (b"\x00am:net\x00", "NUL"),
            (b"foo\x00bar\x00", "NUL"),
            (b"am:net \x00", "invalid byte"),
            (b"ps:ps \x00\x00", "invalid byte"),
            (b" ps:ps\x00\x00", "invalid byte"),
            (b"ps:ps\x7f\x00\x00", "invalid byte"),
            (b"ps:ps\x80\x00\x00", "invalid byte"),
            (b"ps:ps\n\x00\x00", "invalid byte"),
        ]
        for raw_slot, expected_err in bad_slots:
            def put_slot(e: bytearray, slot=raw_slot) -> None:
                e[0x250 + 8 * 8 : 0x250 + 9 * 8] = slot
                e[0x650 + 8 * 8 : 0x650 + 9 * 8] = slot

            raw_ex = bytearray(build_synthetic_exheader())
            put_slot(raw_ex)
            cxi = build_synthetic_cxi(bytes(raw_ex), blz_code)
            with self.assertRaisesRegex(ValueError, expected_err):
                mod.pack_kct_bytes_from_image(
                    cxi,
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SAMPLE_CORE_REV,
                    license_tag="GPL-2.0",
                    systems="gb,gbc",
                )
            forged = self._forge_kct(valid, exheader_mutator=put_slot)
            with self.assertRaisesRegex(ValueError, expected_err):
                mod.verify_kct_bytes(forged)

        # 5. Exact 8-byte non-NUL-terminated printable ASCII service name accepted.
        cxi_full8 = build_synthetic_cxi(
            build_synthetic_exheader(services=["APT:U", "dsp::DSP", "12345678", "ps:ps"]),
            blz_code,
        )
        packed_full8 = mod.pack_kct_bytes_from_image(
            cxi_full8,
            core="gambatte",
            core_ver=2,
            ra_rev=SAMPLE_RA_REV,
            core_rev=SAMPLE_CORE_REV,
            license_tag="GPL-2.0",
            systems="gb,gbc",
        )
        info_full8 = mod.verify_kct_bytes(packed_full8)
        self.assertEqual(info_full8.meta["sac_services"], "12345678,APT:U,dsp::DSP,ps:ps")

        # 6. RSF validator also rejects wildcards, duplicates, and missing UseOnSD.
        rsf_orig = (ROOT / "templates" / "core_template.rsf").read_text(encoding="utf-8")
        mod.common.validate_hardened_rsf_text(rsf_orig, "core_template.rsf")
        for label, bad_rsf, err_re in (
            ("am:*", rsf_orig.replace("- soc:U\n", "- am:*\n"), "wildcard"),
            ("*", rsf_orig.replace("- soc:U\n", "- *\n"), "wildcard"),
            ("duplicate", rsf_orig.replace("- soc:U\n", "- ps:ps\n"), "duplicate"),
            ("UseOnSD=false", rsf_orig.replace("UseOnSD                 : true", "UseOnSD                 : false"), "UseOnSD"),
        ):
            with self.subTest(rsf_case=label), self.assertRaisesRegex(ValueError, err_re):
                mod.common.validate_hardened_rsf_text(bad_rsf, label)

    def test_exheader_sdapp_romfs_normalized_slots_and_bounds_rejected(self):
        mod = load_pack_module()
        valid, blz_code = self._make_valid_kct(mod)

        # 1. Missing SDApplication (0x00D = 0x01 without 0x02)
        cxi_no_sd = build_synthetic_cxi(build_synthetic_exheader(sci_flags=0x01), blz_code)
        with self.assertRaisesRegex(ValueError, "SDApplication"):
            mod.pack_kct_bytes_from_image(
                cxi_no_sd,
                core="gambatte",
                core_ver=2,
                ra_rev=SAMPLE_RA_REV,
                core_rev=SAMPLE_CORE_REV,
                license_tag="GPL-2.0",
                systems="gb,gbc",
            )
        forged_no_sd = self._forge_kct(valid, exheader_mutator=lambda e: e.__setitem__(0x0D, 0x01))
        with self.assertRaisesRegex(ValueError, "SDApplication"):
            mod.verify_kct_bytes(forged_no_sd)

        # 2. NOT_USE_ROMFS set in ACI (0x24F) or AccessDesc (0x64F)
        for offset in (0x24F, 0x64F):
            for attr_val in (0x01, 0x03):
                raw_ex = bytearray(build_synthetic_exheader())
                raw_ex[offset] = attr_val
                cxi_no_romfs = build_synthetic_cxi(bytes(raw_ex), blz_code)
                with self.assertRaisesRegex(ValueError, "NOT_USE_ROMFS"):
                    mod.pack_kct_bytes_from_image(
                        cxi_no_romfs,
                        core="gambatte",
                        core_ver=2,
                        ra_rev=SAMPLE_RA_REV,
                        core_rev=SAMPLE_CORE_REV,
                        license_tag="GPL-2.0",
                        systems="gb,gbc",
                    )
                forged_no_romfs = self._forge_kct(
                    valid, exheader_mutator=lambda e, o=offset, v=attr_val: e.__setitem__(o, v)
                )
                with self.assertRaisesRegex(ValueError, "NOT_USE_ROMFS"):
                    mod.verify_kct_bytes(forged_no_romfs)

        # Bit 1 (0x02) alone without NOT_USE_ROMFS bit 0 must still be accepted.
        forged_ext_attr = self._forge_kct(
            valid,
            exheader_mutator=lambda e: (e.__setitem__(0x24F, 0x02), e.__setitem__(0x64F, 0x02)),
        )
        mod.verify_kct_bytes(forged_ext_attr)

        # 3. Non-zero normalized ExHeader template fields rejected in verify_kct_bytes
        nonzero_cases = [
            (0x000, b"TESTAPP\x00", "Process Name"),
            (0x1C0, struct.pack("<Q", 0x10000), "SaveDataSize"),
            (0x1C8, struct.pack("<Q", 0x000400000F123400), "Jump ID"),
            (0x200, struct.pack("<Q", 0x000400000F123400), "ACI Program ID"),
            (0x400, b"\xaa" * 16, "AccessDesc"),
            (0x500, b"\xbb" * 16, "AccessDesc"),
            (0x600, struct.pack("<Q", 0x000400000F123400), "AccessDesc Program ID"),
        ]
        for off, payload, label in nonzero_cases:
            forged = self._forge_kct(
                valid,
                exheader_mutator=lambda e, o=off, p=payload: e.__setitem__(slice(o, o + len(p)), p),
            )
            with self.assertRaisesRegex(ValueError, label):
                mod.verify_kct_bytes(forged)

        # 4. Truncated 1024-byte ExHeader (without AccessDesc) rejected in verify_kct_bytes
        meta_len = struct.unpack_from("<I", valid, 0x18)[0]
        meta_bytes = valid[0x60 : 0x60 + meta_len]
        exhdr_1024 = valid[0x60 + meta_len : 0x60 + meta_len + 0x400]
        hdr_1024 = bytearray(valid[:0x60])
        struct.pack_into("<I", hdr_1024, 0x08, mod.FLAG_BLZ_COMPRESSED)
        struct.pack_into("<I", hdr_1024, 0x14, 0x400)
        hdr_1024[0x40:0x60] = hashlib.sha256(exhdr_1024).digest()
        kct_1024 = bytes(hdr_1024) + meta_bytes + exhdr_1024 + blz_code
        with self.assertRaisesRegex(ValueError, "HAS_EXHEADER_ACDESC|2048"):
            mod.verify_kct_bytes(kct_1024)

        # 5. Metadata sac_services mismatch / duplicate / unsorted and core_ver mismatch / non-canonical rejected
        bad_meta_sac = meta_bytes.replace(b"ps:ps", b"ps:ps,ps:ps")
        forged_dup_meta = self._forge_kct(valid, meta_bytes_override=bad_meta_sac)
        with self.assertRaisesRegex(ValueError, "sac_services|duplicate"):
            mod.verify_kct_bytes(forged_dup_meta)

        bad_meta_mismatch = meta_bytes.replace(b",soc:U", b"")
        forged_mismatch_meta = self._forge_kct(valid, meta_bytes_override=bad_meta_mismatch)
        with self.assertRaisesRegex(ValueError, "sac_services"):
            mod.verify_kct_bytes(forged_mismatch_meta)

        bad_meta_unsorted = meta_bytes.replace(b"APT:U,cfg:u", b"cfg:u,APT:U")
        forged_unsorted_meta = self._forge_kct(valid, meta_bytes_override=bad_meta_unsorted)
        with self.assertRaisesRegex(ValueError, "sorted"):
            mod.verify_kct_bytes(forged_unsorted_meta)

        for bad_ver_line in (b"core_ver=+2\n", b"core_ver=02\n", b"core_ver=3\n"):
            bad_meta_ver = meta_bytes.replace(b"core_ver=2\n", bad_ver_line)
            forged_ver_meta = self._forge_kct(valid, meta_bytes_override=bad_meta_ver)
            with self.assertRaisesRegex(ValueError, "core_ver"):
                mod.verify_kct_bytes(forged_ver_meta)

        # 6. Oversized code_blz_size (> 32 MiB) and code_raw_size (> 64 MiB) rejected
        oversized_blz = bytearray(valid)
        struct.pack_into("<I", oversized_blz, 0x10, 32 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "code_blz_size|exceeds"):
            mod.verify_kct_bytes(bytes(oversized_blz))

        oversized_raw = bytearray(valid)
        struct.pack_into("<I", oversized_raw, 0x0C, 64 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "code_raw_size|exceeds"):
            mod.verify_kct_bytes(bytes(oversized_raw))

    def test_sac_all_am_services_and_invalid_chars_rejected(self):
        mod = load_pack_module()
        valid, blz_code = self._make_valid_kct(mod)
        rsf_orig = (ROOT / "templates" / "core_template.rsf").read_text(encoding="utf-8")

        # Valid [A-Za-z0-9:_-] service names are accepted.
        cxi_ok = build_synthetic_cxi(
            build_synthetic_exheader(services=["APT:U", "dsp::DSP", "foo_bar", "ps:ps", "svc-1"]),
            blz_code,
        )
        packed_ok = mod.pack_kct_bytes_from_image(
            cxi_ok,
            core="gambatte",
            core_ver=2,
            ra_rev=SAMPLE_RA_REV,
            core_rev=SAMPLE_CORE_REV,
            license_tag="GPL-2.0",
            systems="gb,gbc",
        )
        info_ok = mod.verify_kct_bytes(packed_ok)
        self.assertEqual(info_ok.meta["sac_services"], "APT:U,dsp::DSP,foo_bar,ps:ps,svc-1")

        # All Application Manager (am:*) services must be rejected across packer, verifier, and RSF.
        for am_svc in ("am:net", "am:u", "am:sys", "am:app"):
            with self.subTest(am_service=am_svc):
                with self.assertRaisesRegex(ValueError, "am:"):
                    mod.validate_sac_service_name(am_svc)

                cxi_am = build_synthetic_cxi(
                    build_synthetic_exheader(services=["APT:U", "fs:USER", "ps:ps", am_svc]),
                    blz_code,
                )
                with self.assertRaisesRegex(ValueError, "am:"):
                    mod.pack_kct_bytes_from_image(
                        cxi_am,
                        core="gambatte",
                        core_ver=2,
                        ra_rev=SAMPLE_RA_REV,
                        core_rev=SAMPLE_CORE_REV,
                        license_tag="GPL-2.0",
                        systems="gb,gbc",
                    )

                raw_slot = am_svc.encode("ascii").ljust(8, b"\x00")
                forged = self._forge_kct(
                    valid,
                    exheader_mutator=lambda e, s=raw_slot: (
                        e.__setitem__(slice(0x250 + 8 * 8, 0x250 + 9 * 8), s),
                        e.__setitem__(slice(0x650 + 8 * 8, 0x650 + 9 * 8), s),
                    ),
                )
                with self.assertRaisesRegex(ValueError, "am:"):
                    mod.verify_kct_bytes(forged)

                bad_rsf = rsf_orig.replace("- soc:U\n", f"- {am_svc}\n")
                with self.assertRaisesRegex(ValueError, "am:"):
                    mod.common.validate_hardened_rsf_text(bad_rsf, f"rsf-{am_svc}")

        # Characters outside ASCII [A-Za-z0-9:_-] must be rejected in packer, verifier, and RSF.
        for bad_svc in ("am/u", "ps$ps", "fs.USER", "ptm+u", "a!b"):
            with self.subTest(invalid_sac=bad_svc):
                with self.assertRaisesRegex(ValueError, "invalid byte|character"):
                    mod.validate_sac_service_name(bad_svc)

                cxi_bad = build_synthetic_cxi(
                    build_synthetic_exheader(services=["APT:U", "fs:USER", "ps:ps", bad_svc]),
                    blz_code,
                )
                with self.assertRaisesRegex(ValueError, "invalid byte|character"):
                    mod.pack_kct_bytes_from_image(
                        cxi_bad,
                        core="gambatte",
                        core_ver=2,
                        ra_rev=SAMPLE_RA_REV,
                        core_rev=SAMPLE_CORE_REV,
                        license_tag="GPL-2.0",
                        systems="gb,gbc",
                    )

                raw_slot = bad_svc.encode("ascii").ljust(8, b"\x00")
                forged = self._forge_kct(
                    valid,
                    exheader_mutator=lambda e, s=raw_slot: (
                        e.__setitem__(slice(0x250 + 8 * 8, 0x250 + 9 * 8), s),
                        e.__setitem__(slice(0x650 + 8 * 8, 0x650 + 9 * 8), s),
                    ),
                )
                with self.assertRaisesRegex(ValueError, "invalid byte|character"):
                    mod.verify_kct_bytes(forged)

                bad_rsf = rsf_orig.replace("- soc:U\n", f"- {bad_svc}\n")
                with self.assertRaisesRegex(ValueError, "invalid byte|character"):
                    mod.common.validate_hardened_rsf_text(bad_rsf, f"rsf-{bad_svc}")

    def test_duplicate_system_keys_rejected_on_pack_and_verify(self):
        mod = load_pack_module()
        valid, blz_code = self._make_valid_kct(mod)
        cxi = build_synthetic_cxi(build_synthetic_exheader(), blz_code)

        for bad_systems in ("gb,gb", "gb,gbc,gb", "nes,fds,nes"):
            with self.subTest(systems=bad_systems), self.assertRaisesRegex(ValueError, "duplicate"):
                mod.pack_kct_bytes_from_image(
                    cxi,
                    core="gambatte",
                    core_ver=2,
                    ra_rev=SAMPLE_RA_REV,
                    core_rev=SAMPLE_CORE_REV,
                    license_tag="GPL-2.0",
                    systems=bad_systems,
                )

        meta_len = struct.unpack_from("<I", valid, 0x18)[0]
        meta_bytes = valid[0x60 : 0x60 + meta_len]
        forged_dup_sys = self._forge_kct(
            valid,
            meta_bytes_override=meta_bytes.replace(b"systems=gb,gbc\n", b"systems=gb,gb\n"),
        )
        with self.assertRaisesRegex(ValueError, "duplicate"):
            mod.verify_kct_bytes(forged_dup_sys)


if __name__ == "__main__":
    unittest.main(verbosity=2)
