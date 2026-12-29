#!/usr/bin/env bash
# Reproducibly builds a hardened, pruned, -O3 RetroArch + libretro core ELF
# and packs a deterministic pre-BLZ-compressed KCT1 core template (.kct).
#
# Usage:
#   bash scripts/build_core.sh --core <name> [--dry-run] [--ra-dir DIR]
#                              [--core-dir DIR | --core-lib FILE]
#                              [--out-dir DIR] [--rsf FILE] [--jobs N]
#                              [--skip-patch]
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORES_TSV=${CORES_TSV:-"$REPO_ROOT/cores.tsv"}
RSF_PATH=${RSF_PATH:-"$REPO_ROOT/templates/core_template.rsf"}
PATCH_DIR=${PATCH_DIR:-"$REPO_ROOT/patches/retroarch"}
RA_BASE_COMMIT=${RA_BASE_COMMIT:-"$(tr -d '[:space:]' < "$PATCH_DIR/BASE_COMMIT")"}
PYTHON=${PYTHON:-python3}
MAKEROM=${MAKEROM:-makerom}
JOBS=${JOBS:-${CARGO_BUILD_JOBS:-2}}

CORE=""
RA_DIR=${RA_DIR:-""}
CORE_DIR=${CORE_DIR:-""}
CORE_LIB=${CORE_LIB:-""}
OUT_DIR=${OUT_DIR:-""}
CORE_REV_OVERRIDE=${CORE_REV:-""}
DRY_RUN=0
SKIP_PATCH=0

usage() {
  cat >&2 <<'EOF'
Usage: build_core.sh --core <name> [options]

Options:
  --core <name>       Core key from cores.tsv (required)
  --ra-dir <dir>      RetroArch checkout directory (default: work/RetroArch)
  --core-dir <dir>    Core checkout directory (default: work/<core>)
  --core-lib <file>   Prebuilt <core>_libretro_ctr.a (skips core compile)
  --out-dir <dir>     Output directory (default: out/<core>)
  --rsf <file>        Hardened RSF template (default: templates/core_template.rsf)
  --cores-tsv <file>  Core matrix path (default: cores.tsv)
  --jobs <n>          Parallel make jobs (default: 2)
  --skip-patch        Assume patches/retroarch/ are already applied in --ra-dir
  --dry-run           Validate matrix, RSF, and flags and print commands only
  -h, --help          Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --core) CORE=${2:-}; shift 2 ;;
    --ra-dir) RA_DIR=${2:-}; shift 2 ;;
    --core-dir) CORE_DIR=${2:-}; shift 2 ;;
    --core-lib) CORE_LIB=${2:-}; shift 2 ;;
    --out-dir) OUT_DIR=${2:-}; shift 2 ;;
    --rsf) RSF_PATH=${2:-}; shift 2 ;;
    --cores-tsv) CORES_TSV=${2:-}; shift 2 ;;
    --jobs) JOBS=${2:-}; shift 2 ;;
    --skip-patch) SKIP_PATCH=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$CORE" ]; then
  echo "error: --core is required" >&2
  usage
  exit 2
fi

if [ ! -f "$CORES_TSV" ]; then
  echo "error: cores matrix not found: $CORES_TSV" >&2
  exit 1
fi

if [ ! -f "$RSF_PATH" ]; then
  echo "error: RSF template not found: $RSF_PATH" >&2
  exit 1
fi

# Validate hardened RSF invariants before any dry-run or compile.
if ! grep -Eq '^[[:space:]]*EnableCompress[[:space:]]*:[[:space:]]*true([[:space:]]|#|$)' "$RSF_PATH"; then
  echo "error: RSF must set EnableCompress: true ($RSF_PATH)" >&2
  exit 1
fi
if ! grep -Eq '^[[:space:]]*-[[:space:]]*ps:ps([[:space:]]|#|$)' "$RSF_PATH"; then
  echo "error: RSF must include '- ps:ps' in ServiceAccessControl ($RSF_PATH)" >&2
  exit 1
fi
if grep -Eq '^[[:space:]]*-[[:space:]]*am:' "$RSF_PATH"; then
  echo "error: RSF must NOT include any 'am:' service in ServiceAccessControl ($RSF_PATH)" >&2
  exit 1
fi

# Look up the exact row in cores.tsv.
ROW=""
while IFS= read -r line; do
  key=${line%%	*}
  if [ "$key" = "$CORE" ]; then
    ROW=$line
    break
  fi
done < <(tail -n +2 "$CORES_TSV")

if [ -z "$ROW" ]; then
  echo "error: core '$CORE' not found in $CORES_TSV" >&2
  exit 1
fi

IFS=$'\t' read -r \
  ROW_CORE DISPLAY_NAME SYSTEMS UPSTREAM_REPO ROW_CORE_REV CORE_MAKEFILE \
  CORE_MAKE_FLAGS SYSTEM_MODE SYSTEM_MODE_EXT CTR_FLAGS LICENSE \
  O3DS_OK N3DS_OK RA_SUPPORTED CORE_VER <<< "$ROW"

if [ "$N3DS_OK" != "1" ]; then
  echo "error: core '$ROW_CORE' is not enabled for 3DS builds (n3ds_ok=$N3DS_OK)" >&2
  exit 1
fi

CORE_REV_EFFECTIVE=${CORE_REV_OVERRIDE:-"$ROW_CORE_REV"}
RA_DIR=${RA_DIR:-"$REPO_ROOT/work/RetroArch"}
CORE_DIR=${CORE_DIR:-"$REPO_ROOT/work/$ROW_CORE"}
OUT_DIR=${OUT_DIR:-"$REPO_ROOT/out/$ROW_CORE"}
CORE_MAKEFILE_DIR=$(dirname "$CORE_MAKEFILE")
CORE_MAKEFILE_NAME=$(basename "$CORE_MAKEFILE")
if [ "$CORE_MAKEFILE_DIR" = "." ] || [ -z "$CORE_MAKEFILE_DIR" ]; then
  CORE_BUILD_DIR="$CORE_DIR"
else
  CORE_BUILD_DIR="$CORE_DIR/$CORE_MAKEFILE_DIR"
fi
CORE_ARCHIVE=${CORE_LIB:-"$CORE_BUILD_DIR/${ROW_CORE}_libretro_ctr.a"}

# Pruned, hardened RetroArch 3DS flags (keeps -O3, RGUI, PNG badges, networking, RetroSSL, rcheevos).
RA_MAKE_FLAGS=(
  "LIBRETRO=$ROW_CORE"
  "BUILD_3DSX=0"
  "BUILD_CIA=0"
  "APP_VERSION_MAJOR=0"
  "APP_VERSION_MINOR=0"
  "APP_VERSION_MICRO=$CORE_VER"
  "APP_SYSTEM_MODE=$SYSTEM_MODE"
  "APP_SYSTEM_MODE_EXT=$SYSTEM_MODE_EXT"
  "KGB_SINGLE_TITLE=1"
  "HAVE_PIX16=0"
  "HAVE_OZONE=0"
  "HAVE_MATERIALUI=0"
  "HAVE_XMB=0"
  "HAVE_RGUI=1"
  "HAVE_RWEBP=0"
  "HAVE_RDDS=0"
  "HAVE_RJPEG=0"
  "HAVE_RBMP=0"
  "HAVE_RTGA=0"
  "HAVE_RGIF=0"
  "HAVE_RPNG=1"
  "HAVE_RETRONFS=0"
  "HAVE_RETROSMB=0"
  "HAVE_CLOUDSYNC=0"
  "HAVE_RAR=0"
  "HAVE_7ZIP=0"
  "HAVE_STATIC_VIDEO_FILTERS=0"
  "HAVE_STATIC_AUDIO_FILTERS=0"
  "HAVE_VIDEO_FILTER=0"
  "HAVE_DSP_FILTER=0"
  "HAVE_LIBRETRODB=0"
  "HAVE_ONLINE_UPDATER=0"
  "HAVE_UPDATE_CORES=0"
  "HAVE_UPDATE_CORE_INFO=0"
  "HAVE_RAC3=0"
  "HAVE_RLPCM=0"
  "HAVE_RDTS=0"
  "HAVE_SUBTITLES=0"
  "HAVE_FILTERS_BUILTIN=0"
  "HAVE_CHEEVOS=1"
  "HAVE_NETWORKING=1"
  "HAVE_RETROSSL=1"
)

PACK_EXTRA_FLAGS=()
USES_SVCHAX=0
if [ "$CTR_FLAGS" != "-" ] && [ -n "$CTR_FLAGS" ]; then
  read -r -a EXTRA_CTR_ARR <<< "$CTR_FLAGS"
  for flag in "${EXTRA_CTR_ARR[@]}"; do
    RA_MAKE_FLAGS+=("$flag")
    if [ "$flag" = "APP_USE_SVCHAX=1" ]; then
      USES_SVCHAX=1
      PACK_EXTRA_FLAGS+=("--uses-svchax")
    fi
  done
fi
if [ "$USES_SVCHAX" -eq 0 ] && grep -Eq '^[[:space:]]*Backdoor[[:space:]]*:' "$RSF_PATH"; then
  echo "error: RSF must NOT enable Backdoor (SVC 0x7B) for non-svchax core '$ROW_CORE' ($RSF_PATH)" >&2
  exit 1
fi
if [ "$O3DS_OK" = "0" ]; then
  PACK_EXTRA_FLAGS+=("--new3ds-only")
fi
if [ "$SYSTEM_MODE" = "80MB" ]; then
  PACK_EXTRA_FLAGS+=("--extended-mem-80mb")
fi

PATCH_FILES=()
while IFS= read -r p; do
  [ -n "$p" ] || continue
  PATCH_FILES+=("$PATCH_DIR/$p")
done < "$PATCH_DIR/series"

PACK_CMD=(
  "$PYTHON" -I -B "$REPO_ROOT/scripts/pack_kct.py" pack
  --elf "$OUT_DIR/retroarch_3ds.elf"
  --rsf "$RSF_PATH"
  --makerom "$MAKEROM"
  --system-mode "$SYSTEM_MODE"
  --system-mode-ext "$SYSTEM_MODE_EXT"
  --core "$ROW_CORE"
  --cores-tsv "$CORES_TSV"
  --core-ver "$CORE_VER"
  --ra-rev "$RA_BASE_COMMIT"
  --core-rev "$CORE_REV_EFFECTIVE"
  --license "$LICENSE"
  --systems "$SYSTEMS"
  "${PACK_EXTRA_FLAGS[@]}"
  --out "$OUT_DIR/${ROW_CORE}.kct"
)

if [ "$DRY_RUN" -eq 1 ]; then
  echo "core=$ROW_CORE"
  echo "display_name=$DISPLAY_NAME"
  echo "systems=$SYSTEMS"
  echo "upstream_repo=$UPSTREAM_REPO"
  echo "license=$LICENSE"
  echo "o3ds_ok=$O3DS_OK n3ds_ok=$N3DS_OK ra_supported=$RA_SUPPORTED core_ver=$CORE_VER"
  echo "ra_base_commit=$RA_BASE_COMMIT"
  echo "core_rev=$CORE_REV_EFFECTIVE"
  echo "rsf=$RSF_PATH"
  echo "svchax_backdoor=$USES_SVCHAX"
  echo "patches=${#PATCH_FILES[@]}"
  if [ -z "$CORE_LIB" ]; then
    echo "step_core: nice make -C $CORE_BUILD_DIR -j$JOBS -f $CORE_MAKEFILE_NAME $CORE_MAKE_FLAGS"
    echo "core_archive=$CORE_ARCHIVE"
  else
    echo "step_core: prebuilt $CORE_ARCHIVE"
  fi
  printf 'step_retroarch: nice make -C %s -j%s -f Makefile.ctr' "$RA_DIR" "$JOBS"
  printf ' %s' "${RA_MAKE_FLAGS[@]}"
  printf ' retroarch_3ds.elf\n'
  printf 'step_pack:'
  printf ' %s' "${PACK_CMD[@]}"
  printf '\n'
  exit 0
fi

# Real build reproducibility checks.
if ! [[ "$CORE_REV_EFFECTIVE" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: real builds require a 40-hex core commit pin (got '$CORE_REV_EFFECTIVE'; set CORE_REV or pin in cores.tsv)" >&2
  exit 1
fi
if [ ! -d "$RA_DIR/.git" ]; then
  echo "error: RetroArch git repository not found at $RA_DIR" >&2
  exit 1
fi
if [ -n "$(git -C "$RA_DIR" status --porcelain)" ]; then
  echo "error: RetroArch working tree at $RA_DIR is not clean" >&2
  exit 1
fi

if [ "$SKIP_PATCH" -eq 0 ]; then
  actual_ra=$(git -C "$RA_DIR" rev-parse HEAD)
  if [ "$actual_ra" != "$RA_BASE_COMMIT" ]; then
    echo "error: RetroArch HEAD ($actual_ra) != pinned base ($RA_BASE_COMMIT)" >&2
    exit 1
  fi
  for p in "${PATCH_FILES[@]}"; do
    git -C "$RA_DIR" apply --check "$p"
    git -C "$RA_DIR" apply "$p"
  done
else
  actual_base=$(git -C "$RA_DIR" rev-parse "HEAD~${#PATCH_FILES[@]}")
  if [ "$actual_base" != "$RA_BASE_COMMIT" ]; then
    echo "error: RetroArch base HEAD~${#PATCH_FILES[@]} ($actual_base) != pinned base ($RA_BASE_COMMIT)" >&2
    exit 1
  fi
fi

if [ -z "$CORE_LIB" ]; then
  if [ ! -d "$CORE_DIR/.git" ]; then
    echo "error: core git repository not found at $CORE_DIR" >&2
    exit 1
  fi
  if [ -n "$(git -C "$CORE_DIR" status --porcelain)" ]; then
    echo "error: core working tree at $CORE_DIR is not clean" >&2
    exit 1
  fi
  actual_core=$(git -C "$CORE_DIR" rev-parse HEAD)
  if [ "$actual_core" != "$CORE_REV_EFFECTIVE" ]; then
    echo "error: core HEAD ($actual_core) != pinned core_rev ($CORE_REV_EFFECTIVE)" >&2
    exit 1
  fi
  read -r -a CORE_FLAGS_ARR <<< "$CORE_MAKE_FLAGS"
  # Keep GCC 14 devkitARM compatible with legacy C cores (32-bit int* vs long* and libctru 2.x void* SVCs).
  CFLAGS="${CFLAGS:+${CFLAGS} }-Wno-error=incompatible-pointer-types -Wno-error=int-conversion" \
    nice make -C "$CORE_BUILD_DIR" "-j$JOBS" -f "$CORE_MAKEFILE_NAME" "${CORE_FLAGS_ARR[@]}"
fi

if [ -z "$CORE_LIB" ]; then
  if [ -f "$CORE_BUILD_DIR/${ROW_CORE}_libretro_ctr.a" ]; then
    CORE_ARCHIVE="$CORE_BUILD_DIR/${ROW_CORE}_libretro_ctr.a"
  elif [ "$CORE_BUILD_DIR" != "$CORE_DIR" ] && [ -f "$CORE_DIR/${ROW_CORE}_libretro_ctr.a" ]; then
    CORE_ARCHIVE="$CORE_DIR/${ROW_CORE}_libretro_ctr.a"
  else
    matches=()
    for candidate in "$CORE_BUILD_DIR"/*_libretro_ctr.a; do
      [ -f "$candidate" ] && matches+=("$candidate")
    done
    if [ "${#matches[@]}" -eq 1 ]; then
      CORE_ARCHIVE="${matches[0]}"
    elif [ "$CORE_BUILD_DIR" != "$CORE_DIR" ]; then
      matches=()
      for candidate in "$CORE_DIR"/*_libretro_ctr.a; do
        [ -f "$candidate" ] && matches+=("$candidate")
      done
      if [ "${#matches[@]}" -eq 1 ]; then
        CORE_ARCHIVE="${matches[0]}"
      fi
    fi
  fi
fi

if [ ! -f "$CORE_ARCHIVE" ]; then
  echo "error: expected static core library not found: $CORE_ARCHIVE" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
cp "$CORE_ARCHIVE" "$RA_DIR/libretro_ctr.a"

nice make -C "$RA_DIR" "-j$JOBS" -f Makefile.ctr "${RA_MAKE_FLAGS[@]}" retroarch_3ds.elf
cp "$RA_DIR/retroarch_3ds.elf" "$OUT_DIR/retroarch_3ds.elf"
[ -f "$RA_DIR/.map" ] && cp "$RA_DIR/.map" "$OUT_DIR/retroarch_3ds.map"

"${PACK_CMD[@]}"
