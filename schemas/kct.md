# KCT1 Binary Container and Manifest Specification

This document defines the byte-level layout of `.kct` (KGB Core Template) files and the `cores.index.tsv` manifest verified by KGB on Nintendo 3DS custom firmware. Every multi-byte integer in `.kct` is unsigned little-endian. All published outputs are byte-for-byte deterministic.

## Design goals

- **Zero on-console BLZ compression**: Host CI runs `makerom` once per core with `EnableCompress: true`, extracting the pre-BLZ-compressed `.code` payload and hardened 2 KiB ExHeader into `<core>.kct` (~3.0 MiB for Gambatte).
- **Sub-512 KiB peak RAM on 3DS**: KGB reads the 96-byte header, <= 4 KiB metadata, and 2 KiB ExHeader into RAM, patches only per-game Title ID and Process Name fields, and streams `.code` directly from `.kct` in 128 KiB chunks in two passes into `AM_StartCiaInstall` or `AM_StartCiaInstallOverwrite`.
- **Fail-closed integrity and kernel hardening**: Both packer and verifier reject any container whose SHA-256 digests mismatch, whose BLZ stream fails decompression, whose ExHeader lacks `CompressExefsCode` or `SDApplication`, whose ExHeader sets `NOT_USE_ROMFS`, whose ExHeader lacks `ps:ps`, or whose ServiceAccessControl table contains any `am:` Application Manager service (`am:net`, `am:u`, `am:sys`, `am:app`, etc.), any `*` wildcard, duplicates, empty-slot gaps, bytes outside ASCII `[A-Za-z0-9:_-]`, or malformed slot padding.

## KCT1 file layout

A valid `KCT1` file consists of four contiguous sections with no padding and zero trailing bytes (`total_bytes == 96 + meta_len + exheader_sci_size + code_blz_size`):

| Order | Offset | Size (bytes) | Section |
| --- | --- | --- | --- |
| 1 | `0x00` | `96` (`0x60`) | Fixed `KCT1` binary header |
| 2 | `0x60` | `meta_len` (`1..=4096`) | Canonical sorted UTF-8 `key=value\n` metadata |
| 3 | `0x60 + meta_len` | `exheader_sci_size` (`2048`) | Normalized 3DS NCCH Extended Header template (SCI+ACI+AccessDesc) |
| 4 | `0x60 + meta_len + exheader_sci_size` | `code_blz_size` (`1..=33554432`) | Pre-BLZ-compressed ExeFS `/.code` payload (max 32 MiB) |

### Fixed header (96 bytes)

| Offset | Size | Type | Field | Constraints |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `[u8; 4]` | `magic` | Exact ASCII bytes `KCT1` (`4B 43 54 31`) |
| `0x04` | 2 | `u16` LE | `format_version` | Must equal `1` |
| `0x06` | 2 | `u16` LE | `core_ver` | Monotonic core template revision (`1..=65535`), copied to CIA TMD/Ticket `version` and RomFS `/kgb-core.txt` |
| `0x08` | 4 | `u32` LE | `flags` | Bitfield defined below; all undefined bits (`0xFFFFFFE0`) must be `0` |
| `0x0C` | 4 | `u32` LE | `code_raw_size` | Exact decompressed byte size of `/.code` (`1..=67108864`, max 64 MiB) |
| `0x10` | 4 | `u32` LE | `code_blz_size` | Exact stored byte size of `/.code` section (`1..=33554432`, max 32 MiB) |
| `0x14` | 4 | `u32` LE | `exheader_sci_size` | Exact byte size of ExHeader template (`2048`; full SCI+ACI+AccessDesc required) |
| `0x18` | 4 | `u32` LE | `meta_len` | Exact byte length of UTF-8 metadata section (`1..=4096`) |
| `0x1C` | 4 | `u32` LE | `reserved` | Must equal `0` |
| `0x20` | 32 | `[u8; 32]` | `code_sha256` | SHA-256 of the exact stored `code_blz_size` payload (equals NCCH ExeFS `/.code` hash) |
| `0x40` | 32 | `[u8; 32]` | `exheader_sha256` | SHA-256 of the exact stored `exheader_sci_size` ExHeader template bytes |

### Header flags bitfield (`flags: u32`)

| Bit | Mask | Name | Meaning |
| --- | --- | --- | --- |
| 0 | `0x00000001` | `BLZ_COMPRESSED` | `/.code` payload is 3DS backward-LZ77 (BLZ) compressed; required on all `KCT1` templates and must match ExHeader SCI flag bit `0x01` |
| 1 | `0x00000002` | `NEW_3DS_ONLY` | Core requires New 3DS hardware (`o3ds_ok=0` in `cores.tsv`); KGB marks SMDH `New3dsOnly` (`0x1000`) and warns on Old 3DS |
| 2 | `0x00000004` | `USES_SVCHAX` | Core compiled with `APP_USE_SVCHAX=1` for ARM dynarec (`Backdoor: 123`) |
| 3 | `0x00000008` | `EXTENDED_MEM_80MB` | Core requests Old 3DS `80MB` `SystemMode` extended memory |
| 4 | `0x00000010` | `HAS_EXHEADER_ACDESC` | ExHeader section holds the full 2048-byte (`0x800`) SCI+ACI+AccessDesc block; required on all `KCT1` templates |

### Metadata section (`meta_len` bytes)

The metadata section is UTF-8 text using LF (`\n`) line endings only, with no empty lines, no NUL bytes, no duplicate keys, and keys strictly sorted in ascending ASCII order. Every line has the form `key=value\n`. Standard `KCT1` files include these seven required keys:

| Key | Format | Description |
| --- | --- | --- |
| `core` | `^[a-z0-9_]+$` | Canonical core key matching `cores.tsv` (for example `gambatte`) |
| `core_rev` | `^[0-9a-f]{7,40}$` | Pinned upstream libretro core commit SHA (40 lowercase hex chars recommended) |
| `core_ver` | Decimal `1..=65535` | Monotonic core template revision matching header `core_ver` |
| `license` | Allowed license tag | Upstream core license tag (`GPL-2.0`, `GPL-3.0`, `LGPL-2.1`, `MIT`, `Zlib`, `Non-commercial`, `MAME`) |
| `ra_rev` | `^[0-9a-f]{7,40}$` | Pinned upstream RetroArch base commit SHA (40 lowercase hex chars recommended) |
| `sac_services` | Comma-separated sorted names | Exact sorted list of `ServiceAccessControl` services encoded in the ExHeader template |
| `systems` | Comma-separated system keys | Canonical system keys served by this core (for example `gb,gbc`) |

### Normalized ExHeader template (`exheader_sci_size` bytes)

Every `KCT1` template stores `2048` (`0x800`) bytes (`0x000..0x400` SCI+ACI plus `0x400..0x800` AccessDesc) with `HAS_EXHEADER_ACDESC` set. To guarantee title-agnostic byte-for-byte determinism across builds and fail-closed safety on 3DS, the packer zeros every per-game slot before computing `exheader_sha256` and the verifier enforces every invariant below:

| ExHeader Offset | Length | Field | Stored Template Value | On-Console KGB Patch Action |
| --- | --- | --- | --- | --- |
| `0x000..0x008` | 8 | Process Name | All `0x00` | Write 8-byte ASCII process name padded with `0x00` |
| `0x00D` | 1 | SCI Flags | `0x03` (`CompressExefsCode` + `SDApplication`) | Preserve byte-for-byte |
| `0x1C0..0x1C8` | 8 | SaveData Size | All `0x00` (`0`) | Preserve `0` (saves live on SD under RetroArch) |
| `0x1C8..0x1D0` | 8 | Jump ID | All `0x00` | Write 64-bit little-endian game Title ID |
| `0x200..0x208` | 8 | ACI Program ID | All `0x00` | Write 64-bit little-endian game Title ID |
| `0x24F` | 1 | ACI Storage OtherAttributes | Bit `0x01` (`NOT_USE_ROMFS`) clear (`0`) | Preserve byte-for-byte (RomFS `/path.txt` required) |
| `0x250..0x360` | 272 | ACI ServiceAccessControl | Hardened contiguous service list (`ps:ps` present, no `am:` services, ASCII `[A-Za-z0-9:_-]` only, no `*` wildcards, no duplicates) | Preserve byte-for-byte |
| `0x400..0x600` | 512 | AccessDesc Signature & Pubkey | All `0x00` | Preserve `0x00` (unsigned homebrew on CFW) |
| `0x600..0x608` | 8 | AccessDesc Program ID | All `0x00` | Write 64-bit little-endian game Title ID |
| `0x64F` | 1 | AccessDesc Storage OtherAttributes | Bit `0x01` (`NOT_USE_ROMFS`) clear (`0`) | Preserve byte-for-byte (RomFS `/path.txt` required) |
| `0x650..0x760` | 272 | AccessDesc ServiceAccessControl | Identical sorted service list to ACI (`ps:ps` present, no `am:` services, ASCII `[A-Za-z0-9:_-]` only, no `*` wildcards, no duplicates) | Preserve byte-for-byte |

Each 8-byte `ServiceAccessControl` slot must either be all-zero or consist solely of ASCII `[A-Za-z0-9:_-]` bytes followed only by NUL (`0x00`) padding, with no non-empty slot appearing after an all-zero slot, no duplicate service names, no `am:` Application Manager services, and no `*` prefix wildcards.

## On-console streaming CIA assembly (< 512 KiB peak RAM)

KGB builds a complete valid self-contained CIA on 3DS without holding `/.code` in RAM:

| Buffer / State | Peak RAM | Purpose |
| --- | --- | --- |
| `.code` streaming buffer | 128 KiB | Two-pass chunked read from `.kct` offset `96 + meta_len + exheader_sci_size` |
| Per-game CBMD banner (`banner.bnr`) | <= 80 KiB | Generated 2D HOME Menu banner texture and silent audio |
| Fixed IVFC RomFS image | 16 KiB | Holds `/path.txt` (SD ROM path, <= 511 rewritten bytes) and `/kgb-core.txt` |
| Per-game SMDH icon (`icon.smdh`) | 14 KiB | 48x48 + 24x24 RGB565 Morton-tiled icons and title strings |
| `KCT1` metadata + ExHeader + CIA headers | <= 14 KiB | 96 B header, <= 4 KiB metadata, 2 KiB patched ExHeader, NCCH/ExeFS/TMD/Ticket/SHA-256 state |
| Total peak packaging heap | **<= 252 KiB** | Safely below the 512 KiB budget on both Old 3DS and New 3DS |

## Update metadata (`/kgb-core.txt` and TMD `version`)

Every self-contained CIA packed from a `.kct` template encodes its revision in two places: the 16-bit TMD and Ticket `version` field equals `header.core_ver`, and RomFS contains `/kgb-core.txt` (`schema=1\ncore=<core>\ncore_ver=<core_ver>\nra=<ra_rev_short>\ncore_rev=<core_rev_short>\nmode=own\n`). KGB checks `AM_TitleEntry.version` against `cores.index.tsv` to detect outdated icons in milliseconds and updates them in-place via `AM_StartCiaInstallOverwrite` without modifying SD ROMs, saves, HOME Menu layout, or Activity Log history.

## Signed manifest format (`cores.index.tsv`)

`scripts/build_manifest.py` verifies every `<core>.kct` in a directory against `cores.tsv` and emits a deterministic 8-column UTF-8 TSV file (LF-only, sorted lexicographically by `key`) ready for detached Ed25519 signing (`cores.index.tsv.sig`):

```text
kind	key	sha256	raw_bytes	packed_bytes	core_ver	flags	extra
meta	schema_version	1	0	0	0	0	
meta	signed_at	1700000000	0	0	0	0	
meta	ra_rev	25c29457b6d21076e1c79d9b3b07d63945a24301	0	0	0	0	patches=<sha256>
core	gambatte	<kct_sha256>	<code_raw_size>	<kct_bytes>	2	0x0011	path=gambatte.kct;code_blz_bytes=<n>;code_sha256=<hex>;exheader_sha256=<hex>;ra_rev=<hex>;core_rev=<hex>;license=GPL-2.0;o3ds_ok=1;systems=gb,gbc
```

All `extra` key-value pairs are semicolon-separated in fixed field order so identical inputs and `SOURCE_DATE_EPOCH` always emit byte-identical `cores.index.tsv` files. Every `<core>.kct` filename must match `^[a-z0-9_]+\.kct$` (no `..` sequences and no leading `.`), numeric and hex columns must use canonical formatting without leading `+` signs, and each core row must satisfy `96 + 1 + 2048 + code_blz_bytes <= packed_bytes <= 96 + 4096 + 2048 + code_blz_bytes`.
