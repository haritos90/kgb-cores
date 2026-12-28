#!/usr/bin/env python3
"""Deterministic KCT1 (KGB Core Template) container packer, verifier, inspector, and unpacker.

Extracts pre-BLZ-compressed ExeFS `/.code` and hardened ExHeader from a
`makerom`-built `.cia`/`.cxi` (or builds an intermediate `.cxi` from `.elf` +
`.rsf` via `makerom`), normalizes per-game ExHeader fields for determinism,
verifies safety and SHA-256 invariants, and packs a compact `KCT1` file for
sub-512 KiB peak RAM streaming CIA assembly on Nintendo 3DS.
"""

import argparse
import hashlib
import importlib.util
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


def _load_common():
    mod_name = "scripts.common"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name("common.py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


common = _load_common()

KCT_MAGIC = b"KCT1"
KCT_FORMAT_VERSION = 1
KCT_HEADER_FMT = "<4sHHIIIIII32s32s"
KCT_HEADER_SIZE = struct.calcsize(KCT_HEADER_FMT)  # 96 bytes (0x60)
MAX_META_LEN = 4096
MAX_CODE_BLZ_SIZE = 32 * 1024 * 1024
MAX_CODE_RAW_SIZE = 64 * 1024 * 1024
CANONICAL_POS_INT_RE = re.compile(r"^[1-9][0-9]*$")

FLAG_BLZ_COMPRESSED = 0x0000_0001
FLAG_NEW_3DS_ONLY = 0x0000_0002
FLAG_USES_SVCHAX = 0x0000_0004
FLAG_EXTENDED_MEM_80MB = 0x0000_0008
FLAG_HAS_EXHEADER_ACDESC = 0x0000_0010
VALID_FLAGS_MASK = (
    FLAG_BLZ_COMPRESSED
    | FLAG_NEW_3DS_ONLY
    | FLAG_USES_SVCHAX
    | FLAG_EXTENDED_MEM_80MB
    | FLAG_HAS_EXHEADER_ACDESC
)

REQUIRED_META_KEYS = (
    "core",
    "core_rev",
    "core_ver",
    "license",
    "ra_rev",
    "sac_services",
    "systems",
)

CIA_HEADER_SIZE = 0x2020
MEDIA_UNIT = 0x200
NCCH_MAGIC_AT = 0x100
NCCH_EXHDR_HASH_AT = 0x160
NCCH_EXHDR_SIZE_AT = 0x180
NCCH_EXEFS_OFFSET_AT = 0x1A0
EXHDR_SCI_SIZE = 0x400
EXHDR_FULL_SIZE = 0x800
EXHDR_SCI_FLAGS_AT = 0x0D
EXHDR_FLAG_COMPRESS_EXEFS_CODE = 0x01
EXHDR_FLAG_SD_APPLICATION = 0x02
EXHDR_ACI_OTHER_ATTRS_AT = 0x24F
EXHDR_ACDESC_OTHER_ATTRS_AT = 0x64F
EXHDR_ATTR_NOT_USE_ROMFS = 0x01
EXHDR_SERVICES_AT = 0x250
EXHDR_ACDESC_SERVICES_AT = 0x650
EXHDR_SERVICE_SLOTS = 34
EXHDR_NORMALIZED_ZERO_RANGES = (
    (0x000, 0x008, "Process Name"),
    (0x1C0, 0x1C8, "SaveDataSize"),
    (0x1C8, 0x1D0, "Jump ID"),
    (0x200, 0x208, "ACI Program ID"),
    (0x400, 0x600, "AccessDesc RSA signature and NCCH pubkey"),
    (0x600, 0x608, "AccessDesc Program ID"),
)


@dataclass(frozen=True)
class KctInfo:
    format_version: int
    core_ver: int
    flags: int
    code_raw_size: int
    code_blz_size: int
    exheader_sci_size: int
    meta_len: int
    code_sha256: str
    exheader_sha256: str
    meta: dict[str, str]
    exheader: bytes
    code: bytes
    total_size: int

    @property
    def core(self) -> str:
        return self.meta["core"]


def align64(value: int) -> int:
    return (value + 63) & ~63


def decompress_blz(blob: bytes) -> bytes:
    """Decompress a 3DS backward-LZ77 (BLZ) `.code` payload."""
    if len(blob) < 8:
        raise ValueError("BLZ payload too short")
    top_and_hdr, inc_size = struct.unpack_from("<II", blob, len(blob) - 8)
    hdr_len = top_and_hdr >> 24
    buf_top = top_and_hdr & 0xFFFFFF
    if hdr_len < 8 or hdr_len > len(blob) or buf_top > len(blob):
        raise ValueError(
            f"invalid BLZ footer: hdr_len={hdr_len}, buf_top={buf_top}, len={len(blob)}"
        )
    raw_len = len(blob) + inc_size
    if raw_len > MAX_CODE_RAW_SIZE:
        raise ValueError(f"BLZ decompressed size {raw_len} exceeds {MAX_CODE_RAW_SIZE} byte safety cap")
    prefix_len = len(blob) - buf_top
    out = bytearray(raw_len)
    out[:prefix_len] = blob[:prefix_len]
    src = len(blob) - hdr_len
    dst = raw_len
    while dst > prefix_len:
        if src <= 0:
            raise ValueError("BLZ stream underflow")
        src -= 1
        flags = blob[src]
        for _ in range(8):
            if dst <= prefix_len:
                break
            if flags & 0x80:
                if src < 2:
                    raise ValueError("BLZ backref underflow")
                src -= 2
                hi = blob[src + 1]
                lo = blob[src]
                length = (hi >> 4) + 3
                disp = (((hi & 0x0F) << 8) | lo) + 3
                for _ in range(length):
                    dst -= 1
                    if dst < 0 or dst + disp >= raw_len:
                        raise ValueError("BLZ backref out of bounds")
                    out[dst] = out[dst + disp]
            else:
                if src <= 0:
                    raise ValueError("BLZ literal underflow")
                src -= 1
                dst -= 1
                out[dst] = blob[src]
            flags = (flags << 1) & 0xFF
    return bytes(out)


def validate_sac_service_name(name: str, *, context: str = "ServiceAccessControl") -> None:
    """Validate one SAC service name: 1..=8 printable non-space ASCII bytes, no '*', no 'am:net'."""
    if not name or len(name) > 8:
        raise ValueError(f"{context} entry length out of range 1..=8: {name!r}")
    for ch in name:
        code = ord(ch)
        if not (0x21 <= code <= 0x7E):
            raise ValueError(f"{context} entry contains invalid byte 0x{code:02x}: {name!r}")
    if "*" in name:
        raise ValueError(f"{context} contains forbidden wildcard '*': {name!r}")
    if name == "am:net":
        raise ValueError(f"{context} contains forbidden 'am:net' service")


def extract_sac_services(exheader: bytes, base_offset: int) -> list[str]:
    """Read and strictly validate 8-byte ASCII service names from an ExHeader SAC table."""
    if base_offset < 0 or base_offset + EXHDR_SERVICE_SLOTS * 8 > len(exheader):
        raise ValueError(f"ExHeader SAC base offset 0x{base_offset:x} out of range")
    services: list[str] = []
    seen_names: set[str] = set()
    seen_empty = False
    for idx in range(EXHDR_SERVICE_SLOTS):
        slot = exheader[base_offset + idx * 8 : base_offset + (idx + 1) * 8]
        if slot == b"\x00" * 8:
            seen_empty = True
            continue
        if seen_empty:
            raise ValueError(
                f"ExHeader ServiceAccessControl has non-empty slot {idx} after empty slot"
            )
        seen_nul = False
        chars = bytearray()
        for b in slot:
            if b == 0:
                seen_nul = True
            else:
                if seen_nul:
                    raise ValueError(
                        f"ExHeader ServiceAccessControl slot {idx} has non-NUL byte after NUL padding"
                    )
                if not (0x21 <= b <= 0x7E):
                    raise ValueError(
                        f"ExHeader ServiceAccessControl slot {idx} contains invalid byte 0x{b:02x}"
                    )
                chars.append(b)
        name = chars.decode("ascii")
        if "*" in name:
            raise ValueError(
                f"ExHeader ServiceAccessControl slot {idx} contains forbidden wildcard '*': {name!r}"
            )
        if name in seen_names:
            raise ValueError(f"ExHeader ServiceAccessControl contains duplicate entry {name!r}")
        seen_names.add(name)
        services.append(name)
    return services


def validate_exheader_safety(exheader: bytes, require_compressed: bool = True) -> list[str]:
    """Validate ExHeader SCI flags, storage attributes, and SAC invariants, returning sorted services."""
    if len(exheader) != EXHDR_FULL_SIZE:
        raise ValueError(f"unexpected ExHeader length: {len(exheader)} (expected {EXHDR_FULL_SIZE})")

    sci_flags = exheader[EXHDR_SCI_FLAGS_AT]
    is_compressed = bool(sci_flags & EXHDR_FLAG_COMPRESS_EXEFS_CODE)
    is_sd_app = bool(sci_flags & EXHDR_FLAG_SD_APPLICATION)
    if require_compressed and not is_compressed:
        raise ValueError(
            f"ExHeader SCI flags 0x{sci_flags:02x} missing CompressExefsCode (0x01) for BLZ .code"
        )
    if not is_sd_app:
        raise ValueError(f"ExHeader SCI flags 0x{sci_flags:02x} missing SDApplication (0x02)")

    if exheader[EXHDR_ACI_OTHER_ATTRS_AT] & EXHDR_ATTR_NOT_USE_ROMFS:
        raise ValueError("ExHeader ACI storage attributes set forbidden NOT_USE_ROMFS (0x24F & 0x01)")
    if exheader[EXHDR_ACDESC_OTHER_ATTRS_AT] & EXHDR_ATTR_NOT_USE_ROMFS:
        raise ValueError(
            "ExHeader AccessDesc storage attributes set forbidden NOT_USE_ROMFS (0x64F & 0x01)"
        )

    aci_services = extract_sac_services(exheader, EXHDR_SERVICES_AT)
    acdesc_services = extract_sac_services(exheader, EXHDR_ACDESC_SERVICES_AT)
    for label, svc_list in (("ACI", aci_services), ("AccessDesc", acdesc_services)):
        for svc in svc_list:
            validate_sac_service_name(svc, context=f"ExHeader {label} ServiceAccessControl")
        if "ps:ps" not in svc_list:
            raise ValueError(
                f"ExHeader {label} ServiceAccessControl missing required 'ps:ps' service"
            )

    aci_sorted = sorted(aci_services)
    acdesc_sorted = sorted(acdesc_services)
    if acdesc_sorted != aci_sorted:
        raise ValueError("ExHeader ACI and AccessDesc service lists disagree")

    return aci_sorted


def validate_normalized_exheader(exheader: bytes) -> None:
    """Require SaveDataSize and every per-game template slot in a packed ExHeader to be zeroed."""
    if len(exheader) != EXHDR_FULL_SIZE:
        raise ValueError(f"unexpected ExHeader length: {len(exheader)} (expected {EXHDR_FULL_SIZE})")
    for start, end, label in EXHDR_NORMALIZED_ZERO_RANGES:
        if any(exheader[start:end]):
            raise ValueError(
                f"ExHeader template {label} (0x{start:03x}..0x{end:03x}) must be zeroed"
            )


def normalize_exheader_template(exheader: bytes) -> bytes:
    """Zero per-game Title ID, Process Name, SaveDataSize, and dummy AccessDesc RSA slots."""
    if len(exheader) != EXHDR_FULL_SIZE:
        raise ValueError(f"cannot normalize ExHeader of length {len(exheader)}")
    buf = bytearray(exheader)
    for start, end, _label in EXHDR_NORMALIZED_ZERO_RANGES:
        buf[start:end] = bytes(end - start)
    return bytes(buf)


def extract_ncch_slice(image: bytes) -> bytes:
    """Extract the plain NCCH/CXI bytes from either a `.cia` or a raw `.cxi` image."""
    if len(image) >= MEDIA_UNIT and image[NCCH_MAGIC_AT : NCCH_MAGIC_AT + 4] == b"NCCH":
        return image
    if len(image) >= 0x20:
        hdr_sz, _kind, _ver, cert_sz, tik_sz, tmd_sz, _meta_sz, content_sz = struct.unpack_from(
            "<IHHIIIIQ", image, 0
        )
        if hdr_sz == CIA_HEADER_SIZE:
            cnt_off = align64(hdr_sz) + align64(cert_sz) + align64(tik_sz) + align64(tmd_sz)
            if cnt_off + content_sz > len(image):
                raise ValueError("CIA truncated before end of NCCH content")
            ncch = image[cnt_off : cnt_off + content_sz]
            if len(ncch) < MEDIA_UNIT or ncch[NCCH_MAGIC_AT : NCCH_MAGIC_AT + 4] != b"NCCH":
                raise ValueError("CIA first content does not start with plain NCCH")
            return ncch
    raise ValueError("input is neither a valid CIA nor a plain NCCH/CXI image")


def extract_exheader_and_code_from_ncch(ncch: bytes) -> tuple[bytes, bytes]:
    """Extract and verify full 2048-byte ExHeader and ExeFS `/.code` from an NCCH image."""
    if len(ncch) < MEDIA_UNIT + EXHDR_FULL_SIZE:
        raise ValueError("NCCH image too short to hold ExHeader")
    if ncch[NCCH_MAGIC_AT : NCCH_MAGIC_AT + 4] != b"NCCH":
        raise ValueError("invalid NCCH magic")

    exhdr_sz = struct.unpack_from("<I", ncch, NCCH_EXHDR_SIZE_AT)[0]
    if exhdr_sz != EXHDR_SCI_SIZE:
        raise ValueError(f"unexpected NCCH ExHeader hashed size: 0x{exhdr_sz:x} (expected 0x400)")

    exheader = ncch[MEDIA_UNIT : MEDIA_UNIT + EXHDR_FULL_SIZE]
    expected_exhdr_hash = ncch[NCCH_EXHDR_HASH_AT : NCCH_EXHDR_HASH_AT + 32]
    if hashlib.sha256(exheader[:EXHDR_SCI_SIZE]).digest() != expected_exhdr_hash:
        raise ValueError("NCCH ExHeader SHA-256 verification failed")

    exefs_off_units, exefs_sz_units = struct.unpack_from("<II", ncch, NCCH_EXEFS_OFFSET_AT)
    if exefs_off_units == 0 or exefs_sz_units == 0:
        raise ValueError("NCCH does not contain an ExeFS section")
    ef_base = exefs_off_units * MEDIA_UNIT
    ef_end = ef_base + exefs_sz_units * MEDIA_UNIT
    if ef_end > len(ncch):
        raise ValueError("NCCH ExeFS out of bounds")

    ef_data = ef_base + MEDIA_UNIT
    code_blob: bytes | None = None
    for idx in range(10):
        raw_name = ncch[ef_base + idx * 16 : ef_base + idx * 16 + 8]
        off, size = struct.unpack_from("<II", ncch, ef_base + idx * 16 + 8)
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if name != ".code":
            continue
        if ef_data + off + size > ef_end or size == 0:
            raise ValueError("NCCH ExeFS .code entry out of bounds or empty")
        if size > MAX_CODE_BLZ_SIZE:
            raise ValueError(
                f"NCCH ExeFS .code size {size} exceeds {MAX_CODE_BLZ_SIZE} byte limit"
            )
        blob = ncch[ef_data + off : ef_data + off + size]
        expected_hash = ncch[ef_base + 0xC0 + (9 - idx) * 32 : ef_base + 0xC0 + (10 - idx) * 32]
        if hashlib.sha256(blob).digest() != expected_hash:
            raise ValueError("NCCH ExeFS .code SHA-256 verification failed")
        code_blob = blob
        break

    if code_blob is None:
        raise ValueError("NCCH ExeFS does not contain a '.code' entry")

    return exheader, code_blob


def encode_metadata(meta: dict[str, str]) -> bytes:
    """Encode deterministic sorted UTF-8 key=value\\n metadata bytes."""
    for req in REQUIRED_META_KEYS:
        if req not in meta or not meta[req]:
            raise ValueError(f"missing required metadata key: {req}")
    lines = []
    for key in sorted(meta.keys()):
        val = meta[key]
        if any(ch in key for ch in ("=", "\n", "\r", "\x00")):
            raise ValueError(f"invalid metadata key: {key!r}")
        if any(ch in val for ch in ("\n", "\r", "\x00")):
            raise ValueError(f"invalid metadata value for {key}: {val!r}")
        lines.append(f"{key}={val}\n")
    raw = "".join(lines).encode("utf-8")
    if len(raw) == 0 or len(raw) > MAX_META_LEN:
        raise ValueError(f"metadata length {len(raw)} out of range 1..={MAX_META_LEN}")
    return raw


def decode_and_validate_metadata(raw: bytes) -> dict[str, str]:
    """Parse canonical sorted UTF-8 metadata and enforce strict format rules."""
    if not raw or len(raw) > MAX_META_LEN:
        raise ValueError(f"metadata length {len(raw)} out of range 1..={MAX_META_LEN}")
    if b"\x00" in raw or b"\r" in raw:
        raise ValueError("metadata contains forbidden NUL or CR byte")
    text = raw.decode("utf-8")
    if not text.endswith("\n"):
        raise ValueError("metadata must end with LF")
    meta: dict[str, str] = {}
    prev_key = ""
    for line in text.split("\n")[:-1]:
        if "=" not in line:
            raise ValueError(f"malformed metadata line: {line!r}")
        key, val = line.split("=", 1)
        if not key or not val:
            raise ValueError(f"empty metadata key or value: {line!r}")
        if key in meta:
            raise ValueError(f"duplicate metadata key: {key!r}")
        if prev_key and key <= prev_key:
            raise ValueError(f"metadata keys not strictly sorted at {key!r}")
        prev_key = key
        meta[key] = val

    for req in REQUIRED_META_KEYS:
        if req not in meta:
            raise ValueError(f"missing required metadata key: {req}")
    if not common.CORE_KEY_RE.match(meta["core"]):
        raise ValueError(f"invalid core key: {meta['core']!r}")
    if not common.COMMIT_SHORT_OR_FULL_RE.match(meta["ra_rev"]):
        raise ValueError(f"invalid ra_rev commit hash: {meta['ra_rev']!r}")
    if not common.COMMIT_SHORT_OR_FULL_RE.match(meta["core_rev"]):
        raise ValueError(f"invalid core_rev commit hash: {meta['core_rev']!r}")
    if meta["license"] not in common.ALLOWED_LICENSES:
        raise ValueError(f"invalid license tag: {meta['license']!r}")
    if not common.SYSTEMS_RE.match(meta["systems"]):
        raise ValueError(f"invalid systems list: {meta['systems']!r}")
    if not CANONICAL_POS_INT_RE.match(meta["core_ver"]) or not (1 <= int(meta["core_ver"]) <= 65535):
        raise ValueError(f"invalid metadata core_ver: {meta['core_ver']!r}")

    sac_list = meta["sac_services"].split(",")
    if not sac_list or len(sac_list) > EXHDR_SERVICE_SLOTS:
        raise ValueError(f"invalid metadata sac_services count: {len(sac_list)}")
    prev_svc = ""
    for svc in sac_list:
        validate_sac_service_name(svc, context="metadata sac_services")
        if prev_svc:
            if svc == prev_svc:
                raise ValueError(f"metadata sac_services contains duplicate entry {svc!r}")
            if svc < prev_svc:
                raise ValueError(f"metadata sac_services not strictly sorted at {svc!r}")
        prev_svc = svc
    if "ps:ps" not in sac_list:
        raise ValueError("metadata sac_services missing required 'ps:ps'")
    return meta


def pack_kct_bytes_from_image(
    image: bytes,
    *,
    core: str,
    core_ver: int,
    ra_rev: str,
    core_rev: str,
    license_tag: str,
    systems: str,
    flags_extra: int = 0,
) -> bytes:
    """Extract ExHeader + pre-BLZ `.code` from CIA/CXI bytes and pack a verified `KCT1` container."""
    if not (1 <= core_ver <= 65535):
        raise ValueError(f"core_ver must be 1..=65535, got {core_ver}")
    if flags_extra & ~(FLAG_NEW_3DS_ONLY | FLAG_USES_SVCHAX | FLAG_EXTENDED_MEM_80MB):
        raise ValueError(f"invalid extra flags: 0x{flags_extra:x}")

    ncch = extract_ncch_slice(image)
    raw_exheader, code_blz = extract_exheader_and_code_from_ncch(ncch)
    services = validate_exheader_safety(raw_exheader, require_compressed=True)
    exheader = normalize_exheader_template(raw_exheader)

    if len(code_blz) == 0 or len(code_blz) > MAX_CODE_BLZ_SIZE:
        raise ValueError(
            f"code_blz_size {len(code_blz)} out of range 1..={MAX_CODE_BLZ_SIZE}"
        )
    code_raw = decompress_blz(code_blz)
    if len(code_raw) == 0 or len(code_raw) > MAX_CODE_RAW_SIZE:
        raise ValueError(
            f"code_raw_size {len(code_raw)} out of range 1..={MAX_CODE_RAW_SIZE}"
        )

    flags = FLAG_BLZ_COMPRESSED | FLAG_HAS_EXHEADER_ACDESC | flags_extra
    meta = {
        "core": core,
        "core_rev": core_rev,
        "core_ver": str(core_ver),
        "license": license_tag,
        "ra_rev": ra_rev,
        "sac_services": ",".join(services),
        "systems": systems,
    }
    meta_bytes = encode_metadata(meta)

    header = struct.pack(
        KCT_HEADER_FMT,
        KCT_MAGIC,
        KCT_FORMAT_VERSION,
        core_ver,
        flags,
        len(code_raw),
        len(code_blz),
        len(exheader),
        len(meta_bytes),
        0,
        common.sha256_digest(code_blz),
        common.sha256_digest(exheader),
    )
    container = header + meta_bytes + exheader + code_blz
    # Round-trip verify before returning.
    verify_kct_bytes(container, check_blz=True)
    return container


def verify_kct_bytes(data: bytes, *, check_blz: bool = True) -> KctInfo:
    """Strictly verify a `KCT1` container and return parsed contents."""
    if len(data) < KCT_HEADER_SIZE:
        raise ValueError(f"KCT file truncated: {len(data)} bytes < {KCT_HEADER_SIZE}")
    (
        magic,
        fmt_ver,
        core_ver,
        flags,
        code_raw_size,
        code_blz_size,
        exheader_sci_size,
        meta_len,
        reserved,
        code_sha256_raw,
        exheader_sha256_raw,
    ) = struct.unpack_from(KCT_HEADER_FMT, data, 0)

    if magic != KCT_MAGIC:
        raise ValueError(f"invalid KCT magic: {magic!r} (expected {KCT_MAGIC!r})")
    if fmt_ver != KCT_FORMAT_VERSION:
        raise ValueError(f"unsupported KCT format version: {fmt_ver}")
    if not (1 <= core_ver <= 65535):
        raise ValueError(f"invalid core_ver: {core_ver}")
    if reserved != 0:
        raise ValueError(f"non-zero reserved header field: 0x{reserved:x}")
    if flags & ~VALID_FLAGS_MASK:
        raise ValueError(f"unknown flag bits set: 0x{flags:08x}")
    if not (flags & FLAG_BLZ_COMPRESSED):
        raise ValueError("KCT1 container must set BLZ_COMPRESSED flag")
    if not (flags & FLAG_HAS_EXHEADER_ACDESC):
        raise ValueError("KCT1 container must set HAS_EXHEADER_ACDESC flag")

    if exheader_sci_size != EXHDR_FULL_SIZE:
        raise ValueError(
            f"exheader_sci_size must be {EXHDR_FULL_SIZE}, got {exheader_sci_size}"
        )
    if meta_len == 0 or meta_len > MAX_META_LEN:
        raise ValueError(f"meta_len {meta_len} out of range 1..={MAX_META_LEN}")
    if code_raw_size == 0 or code_blz_size == 0:
        raise ValueError("code_raw_size and code_blz_size must be non-zero")
    if code_raw_size > MAX_CODE_RAW_SIZE:
        raise ValueError(
            f"code_raw_size {code_raw_size} exceeds {MAX_CODE_RAW_SIZE} byte limit"
        )
    if code_blz_size > MAX_CODE_BLZ_SIZE:
        raise ValueError(
            f"code_blz_size {code_blz_size} exceeds {MAX_CODE_BLZ_SIZE} byte limit"
        )

    expected_total = KCT_HEADER_SIZE + meta_len + exheader_sci_size + code_blz_size
    if len(data) < expected_total:
        raise ValueError(f"KCT file truncated: {len(data)} < {expected_total}")
    if len(data) > expected_total:
        raise ValueError(f"KCT file has trailing bytes: {len(data)} > {expected_total}")

    meta_off = KCT_HEADER_SIZE
    exhdr_off = meta_off + meta_len
    code_off = exhdr_off + exheader_sci_size

    meta_bytes = data[meta_off:exhdr_off]
    exheader = data[exhdr_off:code_off]
    code_blz = data[code_off:]

    meta = decode_and_validate_metadata(meta_bytes)
    if meta["core_ver"] != str(core_ver):
        raise ValueError(f"metadata core_ver {meta['core_ver']!r} != header core_ver {core_ver}")

    if common.sha256_digest(exheader) != exheader_sha256_raw:
        raise ValueError("exheader_sha256 mismatch")
    if common.sha256_digest(code_blz) != code_sha256_raw:
        raise ValueError("code_sha256 mismatch")

    services = validate_exheader_safety(exheader, require_compressed=True)
    validate_normalized_exheader(exheader)
    if meta["sac_services"] != ",".join(services):
        raise ValueError("metadata sac_services does not match ExHeader ServiceAccessControl")

    if check_blz:
        code_raw = decompress_blz(code_blz)
        if len(code_raw) != code_raw_size:
            raise ValueError(
                f"BLZ decompressed size {len(code_raw)} != header code_raw_size {code_raw_size}"
            )

    return KctInfo(
        format_version=fmt_ver,
        core_ver=core_ver,
        flags=flags,
        code_raw_size=code_raw_size,
        code_blz_size=code_blz_size,
        exheader_sci_size=exheader_sci_size,
        meta_len=meta_len,
        code_sha256=code_sha256_raw.hex(),
        exheader_sha256=exheader_sha256_raw.hex(),
        meta=meta,
        exheader=exheader,
        code=code_blz,
        total_size=len(data),
    )


def build_cxi_from_elf(
    elf_path: Path,
    rsf_path: Path,
    *,
    makerom_bin: str,
    system_mode: str,
    system_mode_ext: str,
) -> bytes:
    """Invoke makerom to produce an intermediate NCCH/CXI with pre-BLZ `.code` and ExHeader."""
    if not elf_path.is_file():
        raise ValueError(f"ELF file not found: {elf_path}")
    if not rsf_path.is_file():
        raise ValueError(f"RSF file not found: {rsf_path}")
    rsf_text = rsf_path.read_text(encoding="utf-8")
    common.validate_hardened_rsf_text(rsf_text, str(rsf_path))

    resolved_makerom = shutil.which(makerom_bin) if "/" not in makerom_bin else makerom_bin
    if not resolved_makerom or not Path(resolved_makerom).is_file():
        raise ValueError(f"makerom binary not found: {makerom_bin}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        romfs_dir = tmp_dir / "romfs"
        romfs_dir.mkdir()
        (romfs_dir / "kgb-template.txt").write_text("schema=1\n", encoding="utf-8")
        out_cxi = tmp_dir / "template.cxi"
        cmd = [
            resolved_makerom,
            "-f",
            "ncch",
            "-o",
            str(out_cxi),
            "-rsf",
            str(rsf_path),
            "-elf",
            str(elf_path),
            "-DAPP_TITLE=KGBCORE",
            "-DAPP_PRODUCT_CODE=CTR-H-KGBCORE",
            "-DAPP_UNIQUE_ID=0x90000",
            f"-DAPP_SYSTEM_MODE={system_mode}",
            f"-DAPP_SYSTEM_MODE_EXT={system_mode_ext}",
            f"-DAPP_ROMFS={romfs_dir}",
            "-DAPP_ENCRYPTED=false",
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if res.returncode != 0:
            raise ValueError(f"makerom failed ({res.returncode}): {res.stderr or res.stdout}")
        return out_cxi.read_bytes()


def format_flags(flags: int) -> str:
    names = []
    if flags & FLAG_BLZ_COMPRESSED:
        names.append("BLZ_COMPRESSED")
    if flags & FLAG_NEW_3DS_ONLY:
        names.append("NEW_3DS_ONLY")
    if flags & FLAG_USES_SVCHAX:
        names.append("USES_SVCHAX")
    if flags & FLAG_EXTENDED_MEM_80MB:
        names.append("EXTENDED_MEM_80MB")
    if flags & FLAG_HAS_EXHEADER_ACDESC:
        names.append("HAS_EXHEADER_ACDESC")
    return f"0x{flags:04x} ({','.join(names)})"


def cmd_pack(args: argparse.Namespace) -> int:
    row: dict[str, str] = {}
    if args.cores_tsv is not None:
        cores_map = common.load_cores_map(args.cores_tsv)
        if args.core not in cores_map:
            raise ValueError(f"core {args.core!r} not found in {args.cores_tsv}")
        row = cores_map[args.core]

    core_ver = args.core_ver if args.core_ver is not None else int(row.get("core_ver", "0"))
    core_rev = args.core_rev or row.get("core_rev", "")
    license_tag = args.license or row.get("license", "")
    systems = args.systems or row.get("systems", "")
    if not core_rev or core_rev == "unpinned":
        raise ValueError("a pinned commit SHA is required via --core-rev or cores.tsv")

    flags_extra = 0
    if args.new3ds_only or (not args.allow_o3ds and row.get("o3ds_ok") == "0"):
        flags_extra |= FLAG_NEW_3DS_ONLY
    if args.uses_svchax or ("APP_USE_SVCHAX=1" in row.get("ctr_flags", "").split()):
        flags_extra |= FLAG_USES_SVCHAX
    if args.extended_mem_80mb or row.get("system_mode") == "80MB":
        flags_extra |= FLAG_EXTENDED_MEM_80MB

    if args.input is not None:
        image = args.input.read_bytes()
    else:
        image = build_cxi_from_elf(
            args.elf,
            args.rsf,
            makerom_bin=args.makerom,
            system_mode=args.system_mode or row.get("system_mode", "64MB"),
            system_mode_ext=args.system_mode_ext or row.get("system_mode_ext", "124MB"),
        )

    blob = pack_kct_bytes_from_image(
        image,
        core=args.core,
        core_ver=core_ver,
        ra_rev=args.ra_rev,
        core_rev=core_rev,
        license_tag=license_tag,
        systems=systems,
        flags_extra=flags_extra,
    )
    common.write_bytes_atomic(args.out, blob)
    info = verify_kct_bytes(blob, check_blz=True)
    ratio = info.code_blz_size / info.code_raw_size * 100.0
    print(
        f"{args.out}: core={info.core} core_ver={info.core_ver} total={info.total_size}B "
        f"code_blz={info.code_blz_size}B code_raw={info.code_raw_size}B ({ratio:.1f}%) "
        f"sha256={common.sha256_bytes(blob)}"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    blob = args.kct.read_bytes()
    info = verify_kct_bytes(blob, check_blz=not args.no_decompress_check)
    print(
        f"OK {args.kct}: core={info.core} core_ver={info.core_ver} total={info.total_size}B "
        f"flags={format_flags(info.flags)} sha256={common.sha256_bytes(blob)}"
    )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    blob = args.kct.read_bytes()
    info = verify_kct_bytes(blob, check_blz=not args.no_decompress_check)
    print(f"file={args.kct}")
    print(f"file_size={info.total_size}")
    print(f"file_sha256={common.sha256_bytes(blob)}")
    print(f"format_version={info.format_version}")
    print(f"core_ver={info.core_ver}")
    print(f"flags={format_flags(info.flags)}")
    print(f"code_raw_size={info.code_raw_size}")
    print(f"code_blz_size={info.code_blz_size}")
    print(f"exheader_sci_size={info.exheader_sci_size}")
    print(f"meta_len={info.meta_len}")
    print(f"code_sha256={info.code_sha256}")
    print(f"exheader_sha256={info.exheader_sha256}")
    for key in sorted(info.meta.keys()):
        print(f"meta.{key}={info.meta[key]}")
    print(f"core={info.core}")
    return 0


def cmd_unpack(args: argparse.Namespace) -> int:
    blob = args.kct.read_bytes()
    info = verify_kct_bytes(blob, check_blz=True)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    meta_bytes = encode_metadata(info.meta)
    (args.out_dir / "metadata.txt").write_bytes(meta_bytes)
    (args.out_dir / "exheader.bin").write_bytes(info.exheader)
    (args.out_dir / "code.bin").write_bytes(info.code)
    if args.decompress_code:
        raw_code = decompress_blz(info.code)
        (args.out_dir / "code.raw.bin").write_bytes(raw_code)
    print(f"unpacked {args.kct} -> {args.out_dir} (core={info.core}, code={info.code_blz_size}B)")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Pack, verify, inspect, or unpack KCT1 core templates.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Pack a deterministic KCT1 file from CIA/CXI or ELF+RSF.")
    src = p_pack.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", type=Path, help="Input makerom-built .cia or .cxi file")
    src.add_argument("--elf", type=Path, help="Input ARM11 .elf file (requires --rsf and makerom)")
    p_pack.add_argument("--rsf", type=Path, help="Hardened RSF template (required with --elf)")
    p_pack.add_argument("--makerom", default="makerom", help="makerom executable path")
    p_pack.add_argument("--system-mode", help="Override RSF APP_SYSTEM_MODE (default from cores.tsv or 64MB)")
    p_pack.add_argument("--system-mode-ext", help="Override RSF APP_SYSTEM_MODE_EXT (default from cores.tsv or 124MB)")
    p_pack.add_argument("--core", required=True, help="Canonical core key (e.g. gambatte)")
    p_pack.add_argument("--cores-tsv", type=Path, help="Optional cores.tsv for default metadata and flags")
    p_pack.add_argument("--core-ver", type=int, help="Monotonic core template revision (1..=65535)")
    p_pack.add_argument("--ra-rev", required=True, help="RetroArch base commit SHA")
    p_pack.add_argument("--core-rev", help="Upstream core commit SHA")
    p_pack.add_argument("--license", help="Upstream core license tag")
    p_pack.add_argument("--systems", help="Comma-separated canonical system keys")
    p_pack.add_argument("--new3ds-only", action="store_true", help="Set NEW_3DS_ONLY flag")
    p_pack.add_argument("--allow-o3ds", action="store_true", help="Do not infer NEW_3DS_ONLY from cores.tsv")
    p_pack.add_argument("--uses-svchax", action="store_true", help="Set USES_SVCHAX flag")
    p_pack.add_argument("--extended-mem-80mb", action="store_true", help="Set EXTENDED_MEM_80MB flag")
    p_pack.add_argument("--out", type=Path, required=True, help="Output .kct file path")
    p_pack.set_defaults(func=cmd_pack)

    p_verify = sub.add_parser("verify", help="Verify KCT1 header, digests, safety invariants, and BLZ.")
    p_verify.add_argument("kct", type=Path, help="Input .kct file")
    p_verify.add_argument("--no-decompress-check", action="store_true", help="Skip BLZ decompression check")
    p_verify.set_defaults(func=cmd_verify)

    p_inspect = sub.add_parser("inspect", help="Print decoded KCT1 header and metadata fields.")
    p_inspect.add_argument("kct", type=Path, help="Input .kct file")
    p_inspect.add_argument("--no-decompress-check", action="store_true", help="Skip BLZ decompression check")
    p_inspect.set_defaults(func=cmd_inspect)

    p_unpack = sub.add_parser("unpack", help="Verify and unpack KCT1 sections to a directory.")
    p_unpack.add_argument("kct", type=Path, help="Input .kct file")
    p_unpack.add_argument("--out-dir", type=Path, required=True, help="Output directory")
    p_unpack.add_argument("--decompress-code", action="store_true", help="Also write decompressed code.raw.bin")
    p_unpack.set_defaults(func=cmd_unpack)

    args = parser.parse_args(argv)
    if args.command == "pack" and args.elf is not None and args.rsf is None:
        parser.error("--elf requires --rsf")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(1) from None
