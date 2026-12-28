"""Shared deterministic hashing, TSV loading, RSF validation, and module helpers."""

import hashlib
import importlib.util
import re
import sys
from pathlib import Path

SCHEMA_VERSION = 1

COMMIT40_RE = re.compile(r"^[0-9a-f]{40}$")
COMMIT_SHORT_OR_FULL_RE = re.compile(r"^[0-9a-f]{7,40}$")
CORE_KEY_RE = re.compile(r"^[a-z0-9_]+$")
SYSTEMS_RE = re.compile(r"^[a-z0-9]+(?:,[a-z0-9]+)*$")

ALLOWED_LICENSES = frozenset(
    {"GPL-2.0", "GPL-3.0", "LGPL-2.1", "MIT", "Zlib", "Non-commercial", "MAME"}
)
SAC_ALLOWED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:_-"
)
FORBIDDEN_SAC_PREFIX = "am:"


def is_valid_sac_byte(byte: int) -> bool:
    """Whether `byte` is an allowed ASCII ServiceAccessControl character `[A-Za-z0-9:_-]`."""
    return byte in SAC_ALLOWED_BYTES


def validate_systems_list(systems: str, *, context: str = "systems") -> list[str]:
    """Validate comma-separated canonical system keys with no duplicates."""
    if not SYSTEMS_RE.match(systems):
        raise ValueError(f"{context}: invalid systems list: {systems!r}")
    parts = systems.split(",")
    seen: set[str] = set()
    for part in parts:
        if part in seen:
            raise ValueError(f"{context}: duplicate system key {part!r} in {systems!r}")
        seen.add(part)
    return parts


def validate_sac_service_name(name: str, *, context: str = "ServiceAccessControl") -> None:
    """Validate one SAC service name: 1..=8 ASCII `[A-Za-z0-9:_-]` bytes, no '*', no 'am:*'."""
    if not name or len(name) > 8:
        raise ValueError(f"{context} entry length out of range 1..=8: {name!r}")
    if "*" in name:
        raise ValueError(f"{context} contains forbidden wildcard '*': {name!r}")
    for ch in name:
        code = ord(ch)
        if not is_valid_sac_byte(code):
            raise ValueError(f"{context} entry contains invalid byte 0x{code:02x}: {name!r}")
    if name.startswith(FORBIDDEN_SAC_PREFIX):
        raise ValueError(f"{context} contains forbidden 'am:' service: {name!r}")


def load_sibling(caller_file: str, name: str):
    """Load a sibling module cleanly even under `python3 -I` isolated mode."""
    mod_name = f"scripts.{name}"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    path = Path(caller_file).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load sibling module {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def write_bytes_atomic(path: Path, data: bytes) -> None:
    """Create parent folders and atomically replace target file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def read_tsv_dicts(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read a UTF-8 TSV file strictly verifying column counts."""
    raw = path.read_text(encoding="utf-8")
    if not raw:
        raise ValueError(f"empty TSV file: {path}")
    lines = raw.splitlines()
    header = lines[0].split("\t")
    rows = []
    for lineno, line in enumerate(lines[1:], start=2):
        cols = line.split("\t")
        if len(cols) != len(header):
            raise ValueError(f"{path}:{lineno}: expected {len(header)} columns, got {len(cols)}")
        rows.append(dict(zip(header, cols)))
    return header, rows


def load_cores_map(cores_tsv: Path) -> dict[str, dict[str, str]]:
    """Load cores.tsv keyed by canonical core identifier."""
    _, rows = read_tsv_dicts(cores_tsv)
    by_core: dict[str, dict[str, str]] = {}
    for row in rows:
        core = row["core"]
        if core in by_core:
            raise ValueError(f"duplicate core in {cores_tsv}: {core}")
        by_core[core] = row
    return by_core


def validate_hardened_rsf_text(
    text: str, source_name: str = "RSF", *, allow_backdoor: bool = False
) -> None:
    """Enforce RSF safety invariants: EnableCompress, UseOnSD, ps:ps present, no am:*, gated Backdoor."""
    if not re.search(r"^\s*EnableCompress\s*:\s*true(?:\s|#|$)", text, re.MULTILINE):
        raise ValueError(f"{source_name}: EnableCompress must be true")
    if not re.search(r"^\s*UseOnSD\s*:\s*true(?:\s|#|$)", text, re.MULTILINE):
        raise ValueError(f"{source_name}: UseOnSD must be true")

    services: list[str] = []
    seen: set[str] = set()
    in_sac = False
    sac_indent = 0
    in_svc = False
    svc_indent = 0
    has_backdoor = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if stripped == "ServiceAccessControl:":
            in_sac = True
            sac_indent = indent
            in_svc = False
            continue
        if stripped == "SystemCallAccess:":
            in_svc = True
            svc_indent = indent
            in_sac = False
            continue
        if in_sac:
            if stripped.startswith("-") and indent >= sac_indent:
                svc = stripped[1:].strip()
                validate_sac_service_name(svc, context=f"{source_name}: ServiceAccessControl")
                if svc in seen:
                    raise ValueError(f"{source_name}: duplicate ServiceAccessControl entry: {svc!r}")
                seen.add(svc)
                services.append(svc)
                continue
            in_sac = False
        if in_svc:
            if ":" in stripped and indent > svc_indent:
                svc_name, svc_num = (part.strip() for part in stripped.split(":", 1))
                try:
                    num = int(svc_num, 0)
                except ValueError:
                    num = -1
                if svc_name == "Backdoor" or num == 123:
                    has_backdoor = True
                continue
            in_svc = False

    if "ps:ps" not in seen:
        raise ValueError(f"{source_name}: ServiceAccessControl must include '- ps:ps'")
    if len(services) > 34:
        raise ValueError(f"{source_name}: ServiceAccessControl exceeds 34 services ({len(services)})")
    if has_backdoor and not allow_backdoor:
        raise ValueError(f"{source_name}: Backdoor (SVC 0x7B) is only allowed when APP_USE_SVCHAX=1")


def render_rsf_for_core(
    rsf_text: str, *, uses_svchax: bool, source_name: str = "RSF"
) -> str:
    """Render an RSF template with Backdoor: 123 (SVC 0x7B) present iff `uses_svchax` is True."""
    validate_hardened_rsf_text(rsf_text, source_name, allow_backdoor=True)
    lines = rsf_text.splitlines(keepends=True)
    out: list[str] = []
    in_svc = False
    svc_indent = 0
    entry_indent = "    "
    has_backdoor = False
    last_svc_out_idx: int | None = None

    for raw in lines:
        code = raw.split("#", 1)[0].rstrip()
        stripped = code.strip()
        indent = len(code) - len(code.lstrip(" ")) if stripped else 0

        if stripped == "SystemCallAccess:":
            in_svc = True
            svc_indent = indent
            out.append(raw)
            continue

        if in_svc and stripped:
            if ":" in stripped and indent > svc_indent:
                entry_indent = " " * indent
                svc_name, svc_num = (part.strip() for part in stripped.split(":", 1))
                try:
                    num = int(svc_num, 0)
                except ValueError:
                    num = -1
                if svc_name == "Backdoor" or num == 123:
                    if not uses_svchax:
                        continue
                    has_backdoor = True
                out.append(raw)
                last_svc_out_idx = len(out) - 1
                continue
            in_svc = False

        out.append(raw)

    if uses_svchax and not has_backdoor:
        if last_svc_out_idx is None:
            raise ValueError(f"{source_name}: missing SystemCallAccess section for Backdoor: 123")
        newline = "\n"
        if not out[last_svc_out_idx].endswith("\n"):
            out[last_svc_out_idx] += newline
        out.insert(last_svc_out_idx + 1, f"{entry_indent}Backdoor: 123{newline}")

    rendered = "".join(out)
    validate_hardened_rsf_text(rendered, source_name, allow_backdoor=uses_svchax)
    return rendered


def hash_patch_series(patches_dir: Path) -> str:
    """Compute a deterministic SHA-256 over BASE_COMMIT, series, and all listed patches."""
    base_file = patches_dir / "BASE_COMMIT"
    series_file = patches_dir / "series"
    if not base_file.is_file() or not series_file.is_file():
        raise ValueError(f"{patches_dir}: missing BASE_COMMIT or series")
    h = hashlib.sha256()
    base = base_file.read_text(encoding="utf-8").strip()
    h.update(f"BASE_COMMIT={base}\n".encode("ascii"))
    listed = [
        line.strip()
        for line in series_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not listed:
        raise ValueError(f"{series_file}: patch series is empty")
    for name in listed:
        p = patches_dir / name
        if not p.is_file():
            raise ValueError(f"{patches_dir}: listed patch missing: {name}")
        blob = p.read_bytes()
        h.update(f"PATCH={name} LEN={len(blob)}\n".encode())
        h.update(blob)
    return h.hexdigest()
