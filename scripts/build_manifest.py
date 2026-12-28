#!/usr/bin/env python3
"""Deterministic core template manifest builder (`cores.index.tsv`).

Verifies every `.kct` container in `--kct-dir` against `KCT1` integrity,
safety invariants, and `cores.tsv`, then emits a sorted 8-column UTF-8 TSV
manifest ready for Ed25519 signing at publish time. Never accesses signing
keys or the network.
"""

import argparse
import importlib.util
import os
import re
import sys
import time
from pathlib import Path


def _load_sibling(name: str):
    mod_name = f"scripts.{name}"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


common = _load_sibling("common")
pack_kct = _load_sibling("pack_kct")

INDEX_HEADER = "kind\tkey\tsha256\traw_bytes\tpacked_bytes\tcore_ver\tflags\textra"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CANONICAL_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
CANONICAL_POS_INT_RE = re.compile(r"^[1-9][0-9]*$")
CANONICAL_FLAGS_RE = re.compile(r"^0x[0-9a-f]{4}$")
MIN_PACKED_OVERHEAD = pack_kct.KCT_HEADER_SIZE + 1 + pack_kct.EXHDR_FULL_SIZE
MAX_PACKED_OVERHEAD = pack_kct.KCT_HEADER_SIZE + pack_kct.MAX_META_LEN + pack_kct.EXHDR_FULL_SIZE
REQUIRED_META_KEYS = ("schema_version", "signed_at", "ra_rev")
REQUIRED_EXTRA_KEYS = (
    "path",
    "code_blz_bytes",
    "code_sha256",
    "exheader_sha256",
    "ra_rev",
    "core_rev",
    "license",
    "o3ds_ok",
    "systems",
)


def is_safe_kct_name(name: str) -> bool:
    """Return True iff name is a safe canonical `<core>.kct` filename (no '..', no leading '.')."""
    if not name or "/" in name or "\\" in name or ".." in name:
        return False
    if name.startswith(".") or not name.endswith(".kct"):
        return False
    stem = name[:-4]
    if not stem or stem.startswith("."):
        return False
    return bool(common.CORE_KEY_RE.match(stem))


def validate_safe_kct_name(name: str) -> str:
    """Validate `<core>.kct` filename safety and return its canonical core stem."""
    if not is_safe_kct_name(name):
        raise ValueError(f"unsafe .kct filename: {name!r}")
    return name[:-4]


def verify_and_format_kct_row(
    kct_path: Path,
    *,
    cores_map: dict[str, dict[str, str]],
    expected_ra_rev: str,
) -> str:
    """Verify one `.kct` against KCT1 rules and cores.tsv, returning its manifest row."""
    stem = validate_safe_kct_name(kct_path.name)
    blob = kct_path.read_bytes()
    info = pack_kct.verify_kct_bytes(blob, check_blz=True)

    if stem != info.core:
        raise ValueError(f"{kct_path}: filename stem {stem!r} != metadata core {info.core!r}")
    if info.core not in cores_map:
        raise ValueError(f"{kct_path}: core {info.core!r} not listed in cores.tsv")
    if info.total_size < MIN_PACKED_OVERHEAD + info.code_blz_size:
        raise ValueError(
            f"{kct_path}: packed_bytes {info.total_size} < minimum {MIN_PACKED_OVERHEAD + info.code_blz_size}"
        )
    if info.total_size > MAX_PACKED_OVERHEAD + info.code_blz_size:
        raise ValueError(
            f"{kct_path}: packed_bytes {info.total_size} > maximum {MAX_PACKED_OVERHEAD + info.code_blz_size}"
        )

    row = cores_map[info.core]
    if row["n3ds_ok"] != "1":
        raise ValueError(f"{kct_path}: core {info.core!r} disabled in cores.tsv (n3ds_ok={row['n3ds_ok']})")
    if info.meta["ra_rev"] != expected_ra_rev:
        raise ValueError(
            f"{kct_path}: ra_rev {info.meta['ra_rev']!r} != expected {expected_ra_rev!r}"
        )
    if not CANONICAL_POS_INT_RE.match(row["core_ver"]):
        raise ValueError(f"{kct_path}: non-canonical cores.tsv core_ver {row['core_ver']!r}")
    expected_ver = int(row["core_ver"])
    if info.core_ver != expected_ver:
        raise ValueError(f"{kct_path}: core_ver {info.core_ver} != cores.tsv {expected_ver}")
    if info.meta["license"] != row["license"]:
        raise ValueError(f"{kct_path}: license {info.meta['license']!r} != cores.tsv {row['license']!r}")
    if info.meta["systems"] != row["systems"]:
        raise ValueError(f"{kct_path}: systems {info.meta['systems']!r} != cores.tsv {row['systems']!r}")

    want_n3ds_only = row["o3ds_ok"] == "0"
    has_n3ds_only = bool(info.flags & pack_kct.FLAG_NEW_3DS_ONLY)
    if has_n3ds_only != want_n3ds_only:
        raise ValueError(
            f"{kct_path}: NEW_3DS_ONLY flag ({has_n3ds_only}) disagrees with o3ds_ok={row['o3ds_ok']}"
        )

    want_svchax = "APP_USE_SVCHAX=1" in row["ctr_flags"].split()
    has_svchax = bool(info.flags & pack_kct.FLAG_USES_SVCHAX)
    if has_svchax != want_svchax:
        raise ValueError(
            f"{kct_path}: USES_SVCHAX flag ({has_svchax}) disagrees with ctr_flags={row['ctr_flags']!r}"
        )

    want_ext80 = row["system_mode"] == "80MB"
    has_ext80 = bool(info.flags & pack_kct.FLAG_EXTENDED_MEM_80MB)
    if has_ext80 != want_ext80:
        raise ValueError(
            f"{kct_path}: EXTENDED_MEM_80MB flag ({has_ext80}) disagrees with system_mode={row['system_mode']!r}"
        )

    kct_sha = common.sha256_bytes(blob)
    extra = (
        f"path={kct_path.name};"
        f"code_blz_bytes={info.code_blz_size};"
        f"code_sha256={info.code_sha256};"
        f"exheader_sha256={info.exheader_sha256};"
        f"ra_rev={info.meta['ra_rev']};"
        f"core_rev={info.meta['core_rev']};"
        f"license={info.meta['license']};"
        f"o3ds_ok={row['o3ds_ok']};"
        f"systems={info.meta['systems']}"
    )
    return (
        f"core\t{info.core}\t{kct_sha}\t{info.code_raw_size}\t{info.total_size}\t"
        f"{info.core_ver}\t0x{info.flags:04x}\t{extra}"
    )


def _parse_extra_fields(extra: str, lineno: int) -> dict[str, str]:
    if not extra:
        raise ValueError(f"manifest:{lineno}: empty core extra column")
    parsed: dict[str, str] = {}
    for item in extra.split(";"):
        if "=" not in item:
            raise ValueError(f"manifest:{lineno}: malformed extra item {item!r}")
        ek, ev = item.split("=", 1)
        if not ek or not ev:
            raise ValueError(f"manifest:{lineno}: empty extra key or value {item!r}")
        if ek in parsed:
            raise ValueError(f"manifest:{lineno}: duplicate extra key {ek!r}")
        parsed[ek] = ev
    if tuple(parsed.keys()) != REQUIRED_EXTRA_KEYS:
        raise ValueError(
            f"manifest:{lineno}: extra keys {tuple(parsed.keys())} != canonical {REQUIRED_EXTRA_KEYS}"
        )
    return parsed


def verify_manifest_text(text: str) -> dict[str, object]:
    """Strictly parse and verify canonical `cores.index.tsv` manifest text."""
    if not text:
        raise ValueError("manifest is empty")
    if "\r" in text or "\x00" in text:
        raise ValueError("manifest contains forbidden CR or NUL byte")
    if not text.endswith("\n"):
        raise ValueError("manifest must end with LF")

    lines = text.split("\n")[:-1]
    if not lines or lines[0] != INDEX_HEADER:
        raise ValueError("manifest header mismatch")

    meta: dict[str, str] = {}
    cores: list[dict[str, object]] = []
    seen_core = False
    prev_core_key = ""

    for lineno, line in enumerate(lines[1:], start=2):
        cols = line.split("\t")
        if len(cols) != 8:
            raise ValueError(f"manifest:{lineno}: expected 8 columns, got {len(cols)}")
        kind, key, sha256_s, raw_s, packed_s, ver_s, flags_s, extra = cols

        if kind == "meta":
            if seen_core:
                raise ValueError(f"manifest:{lineno}: meta row after core row")
            if key in meta:
                raise ValueError(f"manifest:{lineno}: duplicate meta key {key!r}")
            if (raw_s, packed_s, ver_s, flags_s) != ("0", "0", "0", "0"):
                raise ValueError(f"manifest:{lineno}: meta row numeric columns must be '0'")
            if key == "schema_version":
                if sha256_s != str(common.SCHEMA_VERSION) or extra != "":
                    raise ValueError(f"manifest:{lineno}: invalid schema_version meta row")
            elif key == "signed_at":
                if not CANONICAL_UINT_RE.match(sha256_s) or extra != "":
                    raise ValueError(f"manifest:{lineno}: invalid signed_at meta row {sha256_s!r}")
            elif key == "ra_rev":
                if not common.COMMIT40_RE.match(sha256_s):
                    raise ValueError(f"manifest:{lineno}: invalid ra_rev meta value {sha256_s!r}")
                if extra and (not extra.startswith("patches=") or not HEX64_RE.match(extra[8:])):
                    raise ValueError(f"manifest:{lineno}: invalid ra_rev patches extra {extra!r}")
            else:
                raise ValueError(f"manifest:{lineno}: unknown meta key {key!r}")
            meta[key] = sha256_s
            continue

        if kind != "core":
            raise ValueError(f"manifest:{lineno}: unknown row kind {kind!r}")

        seen_core = True
        if not common.CORE_KEY_RE.match(key):
            raise ValueError(f"manifest:{lineno}: invalid core key {key!r}")
        if prev_core_key and key <= prev_core_key:
            raise ValueError(f"manifest:{lineno}: core keys not strictly sorted at {key!r}")
        prev_core_key = key

        if not HEX64_RE.match(sha256_s):
            raise ValueError(f"manifest:{lineno}: invalid sha256 {sha256_s!r}")
        if not CANONICAL_POS_INT_RE.match(raw_s):
            raise ValueError(f"manifest:{lineno}: non-canonical raw_bytes {raw_s!r}")
        raw_bytes = int(raw_s)
        if raw_bytes > pack_kct.MAX_CODE_RAW_SIZE:
            raise ValueError(f"manifest:{lineno}: raw_bytes {raw_bytes} exceeds limit")

        if not CANONICAL_POS_INT_RE.match(packed_s):
            raise ValueError(f"manifest:{lineno}: non-canonical packed_bytes {packed_s!r}")
        packed_bytes = int(packed_s)

        if not CANONICAL_POS_INT_RE.match(ver_s):
            raise ValueError(f"manifest:{lineno}: non-canonical core_ver {ver_s!r}")
        core_ver = int(ver_s)
        if not (1 <= core_ver <= 65535):
            raise ValueError(f"manifest:{lineno}: core_ver {core_ver} out of range 1..=65535")

        if not CANONICAL_FLAGS_RE.match(flags_s):
            raise ValueError(f"manifest:{lineno}: non-canonical flags {flags_s!r}")
        flags = int(flags_s, 16)
        if flags & ~pack_kct.VALID_FLAGS_MASK:
            raise ValueError(f"manifest:{lineno}: unknown flag bits 0x{flags:04x}")
        if not (flags & pack_kct.FLAG_BLZ_COMPRESSED):
            raise ValueError(f"manifest:{lineno}: missing BLZ_COMPRESSED flag")
        if not (flags & pack_kct.FLAG_HAS_EXHEADER_ACDESC):
            raise ValueError(f"manifest:{lineno}: missing HAS_EXHEADER_ACDESC flag")

        extra_map = _parse_extra_fields(extra, lineno)
        path_stem = validate_safe_kct_name(extra_map["path"])
        if path_stem != key:
            raise ValueError(
                f"manifest:{lineno}: extra path {extra_map['path']!r} disagrees with core {key!r}"
            )
        if not CANONICAL_POS_INT_RE.match(extra_map["code_blz_bytes"]):
            raise ValueError(
                f"manifest:{lineno}: non-canonical code_blz_bytes {extra_map['code_blz_bytes']!r}"
            )
        code_blz_bytes = int(extra_map["code_blz_bytes"])
        if code_blz_bytes > pack_kct.MAX_CODE_BLZ_SIZE:
            raise ValueError(
                f"manifest:{lineno}: code_blz_bytes {code_blz_bytes} exceeds limit"
            )
        min_packed = MIN_PACKED_OVERHEAD + code_blz_bytes
        max_packed = MAX_PACKED_OVERHEAD + code_blz_bytes
        if not (min_packed <= packed_bytes <= max_packed):
            raise ValueError(
                f"manifest:{lineno}: packed_bytes {packed_bytes} out of range {min_packed}..={max_packed}"
            )
        if not HEX64_RE.match(extra_map["code_sha256"]):
            raise ValueError(f"manifest:{lineno}: invalid code_sha256")
        if not HEX64_RE.match(extra_map["exheader_sha256"]):
            raise ValueError(f"manifest:{lineno}: invalid exheader_sha256")
        if not common.COMMIT40_RE.match(extra_map["ra_rev"]):
            raise ValueError(f"manifest:{lineno}: invalid extra ra_rev")
        if "ra_rev" in meta and extra_map["ra_rev"] != meta["ra_rev"]:
            raise ValueError(f"manifest:{lineno}: extra ra_rev disagrees with meta ra_rev")
        if not common.COMMIT_SHORT_OR_FULL_RE.match(extra_map["core_rev"]):
            raise ValueError(f"manifest:{lineno}: invalid extra core_rev")
        if extra_map["license"] not in common.ALLOWED_LICENSES:
            raise ValueError(f"manifest:{lineno}: invalid extra license {extra_map['license']!r}")
        if extra_map["o3ds_ok"] not in ("0", "1"):
            raise ValueError(f"manifest:{lineno}: invalid extra o3ds_ok {extra_map['o3ds_ok']!r}")
        if bool(flags & pack_kct.FLAG_NEW_3DS_ONLY) != (extra_map["o3ds_ok"] == "0"):
            raise ValueError(f"manifest:{lineno}: NEW_3DS_ONLY disagrees with o3ds_ok")
        if not common.SYSTEMS_RE.match(extra_map["systems"]):
            raise ValueError(f"manifest:{lineno}: invalid extra systems {extra_map['systems']!r}")

        cores.append(
            {
                "key": key,
                "sha256": sha256_s,
                "raw_bytes": raw_bytes,
                "packed_bytes": packed_bytes,
                "core_ver": core_ver,
                "flags": flags,
                "extra": extra_map,
            }
        )

    for req in REQUIRED_META_KEYS:
        if req not in meta:
            raise ValueError(f"manifest missing required meta row: {req}")
    if not cores:
        raise ValueError("manifest contains no core rows")
    return {"meta": meta, "cores": cores}


def build_manifest_text(
    *,
    kct_dir: Path,
    cores_tsv: Path,
    ra_rev: str,
    signed_at: int,
    patches_dir: Path | None = None,
) -> str:
    """Verify all `.kct` containers under `kct_dir` and render deterministic `cores.index.tsv`."""
    if not common.COMMIT40_RE.match(ra_rev):
        raise ValueError(f"invalid --ra-rev SHA (expected 40 lowercase hex chars): {ra_rev!r}")
    if signed_at < 0:
        raise ValueError(f"signed_at must be non-negative: {signed_at}")
    if not kct_dir.is_dir():
        raise ValueError(f"kct directory not found: {kct_dir}")

    cores_map = common.load_cores_map(cores_tsv)
    ra_extra = ""
    if patches_dir is not None:
        base = (patches_dir / "BASE_COMMIT").read_text(encoding="utf-8").strip()
        if base != ra_rev:
            raise ValueError(f"{patches_dir}/BASE_COMMIT ({base}) != --ra-rev ({ra_rev})")
        ra_extra = f"patches={common.hash_patch_series(patches_dir)}"

    kct_files = sorted(
        (p for p in kct_dir.iterdir() if p.name.endswith(".kct") and p.is_file()),
        key=lambda p: p.name,
    )
    if not kct_files:
        raise ValueError(f"no .kct files found under {kct_dir}")

    rows = [
        INDEX_HEADER,
        f"meta\tschema_version\t{common.SCHEMA_VERSION}\t0\t0\t0\t0\t",
        f"meta\tsigned_at\t{signed_at}\t0\t0\t0\t0\t",
        f"meta\tra_rev\t{ra_rev}\t0\t0\t0\t0\t{ra_extra}",
    ]

    for kct_path in kct_files:
        rows.append(
            verify_and_format_kct_row(
                kct_path,
                cores_map=cores_map,
                expected_ra_rev=ra_rev,
            )
        )

    manifest_text = "\n".join(rows) + "\n"
    verify_manifest_text(manifest_text)
    return manifest_text


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_tsv = Path(__file__).resolve().parent.parent / "cores.tsv"
    parser = argparse.ArgumentParser(description="Build deterministic cores.index.tsv manifest.")
    parser.add_argument("--kct-dir", type=Path, required=True, help="Directory holding verified <core>.kct files")
    parser.add_argument("--cores-tsv", type=Path, default=default_tsv, help="Authoritative cores.tsv matrix")
    parser.add_argument("--patches-dir", type=Path, help="Optional patches/retroarch directory to pin digest")
    parser.add_argument("--ra-rev", required=True, help="Pinned 40-hex RetroArch base commit SHA")
    parser.add_argument(
        "--signed-at",
        type=int,
        help="UTC epoch timestamp (defaults to SOURCE_DATE_EPOCH or current UTC time)",
    )
    parser.add_argument("--out", type=Path, required=True, help="Output path for cores.index.tsv")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.signed_at is not None:
        signed_at = args.signed_at
    elif "SOURCE_DATE_EPOCH" in os.environ:
        signed_at = int(os.environ["SOURCE_DATE_EPOCH"])
    else:
        signed_at = int(time.time())

    text = build_manifest_text(
        kct_dir=args.kct_dir,
        cores_tsv=args.cores_tsv,
        ra_rev=args.ra_rev,
        signed_at=signed_at,
        patches_dir=args.patches_dir,
    )
    data = text.encode()
    common.write_bytes_atomic(args.out, data)
    print(
        f"{args.out}: {len(text.splitlines()) - 1} rows, {len(data)}B, "
        f"sha256={common.sha256_bytes(data)}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        raise SystemExit(1) from None
