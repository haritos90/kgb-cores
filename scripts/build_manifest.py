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


def verify_and_format_kct_row(
    kct_path: Path,
    *,
    cores_map: dict[str, dict[str, str]],
    expected_ra_rev: str,
) -> str:
    """Verify one `.kct` against KCT1 rules and cores.tsv, returning its manifest row."""
    blob = kct_path.read_bytes()
    info = pack_kct.verify_kct_bytes(blob, check_blz=True)

    stem = kct_path.stem
    if stem != info.core:
        raise ValueError(f"{kct_path}: filename stem {stem!r} != metadata core {info.core!r}")
    if info.core not in cores_map:
        raise ValueError(f"{kct_path}: core {info.core!r} not listed in cores.tsv")

    row = cores_map[info.core]
    if row["n3ds_ok"] != "1":
        raise ValueError(f"{kct_path}: core {info.core!r} disabled in cores.tsv (n3ds_ok={row['n3ds_ok']})")
    if info.meta["ra_rev"] != expected_ra_rev:
        raise ValueError(
            f"{kct_path}: ra_rev {info.meta['ra_rev']!r} != expected {expected_ra_rev!r}"
        )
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

    kct_files = sorted(p for p in kct_dir.glob("*.kct") if p.is_file())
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

    return "\n".join(rows) + "\n"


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
