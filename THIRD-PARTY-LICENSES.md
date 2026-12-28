# Third-Party Licenses and Source Attribution

This repository contains build tooling, patch series, container specifications, and verification scripts licensed under the GNU General Public License v3.0 or later ([`LICENSE`](LICENSE)). Binary core templates (`.kct`) produced by these scripts link RetroArch with individual libretro emulation cores from third-party upstream repositories. No ROMs, BIOS files, copyrighted artwork, encryption keys, or proprietary Nintendo binaries are included in this repository or in any released template.

## Corresponding source and reproducibility

Every released `.kct` template records the exact upstream RetroArch commit SHA (`ra_rev`), the exact upstream libretro core commit SHA (`core_rev`), and its core license tag inside its binary metadata section, and `cores.index.tsv` pins both commit SHAs alongside the patch series digest. Full corresponding source code for every distributed GPL and LGPL binary consists of the pinned upstream RetroArch and core commits plus the patches in [`patches/retroarch/`](patches/retroarch/) and build scripts in [`scripts/`](scripts/).

## RetroArch frontend

| Component | Upstream Repository | Pinned Base Commit | License | Upstream Attribution |
| --- | --- | --- | --- | --- |
| RetroArch (3DS CTR frontend + libretro-common + rcheevos) | <https://github.com/libretro/RetroArch> | `25c29457b6d21076e1c79d9b3b07d63945a24301` | GPL-3.0-or-later | Team Libretro and RetroArch contributors |

Local patches applied on top of the pinned RetroArch base commit live in [`patches/retroarch/`](patches/retroarch/) and are licensed under GPL-3.0-or-later to match RetroArch.

## Libretro emulation cores

Each row in [`cores.tsv`](cores.tsv) corresponds to one upstream libretro core below. When linked statically with RetroArch into a 3DS `.code` binary, combined redistribution must satisfy both GPL-3.0-or-later (for RetroArch) and the core's upstream license terms.

| Core (`cores.tsv`) | Upstream Repository | Upstream License | Upstream Attribution | Commit Pin Status |
| --- | --- | --- | --- | --- |
| `gambatte` | <https://github.com/libretro/gambatte-libretro> | GPL-2.0-only (`GPL-2.0`) | Sinamas and Libretro contributors | Pinned (`c0d68b5558324305da54bd5d1a31af66c4b0bf5a`) |
| `fceumm` | <https://github.com/libretro/libretro-fceumm> | GPL-2.0-or-later (`GPL-2.0`) | FCEU Team, CaH4e3, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `quicknes` | <https://github.com/libretro/QuickNES_Core> | LGPL-2.1-or-later (`LGPL-2.1`) | blargg, kode54, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `snes9x2010` | <https://github.com/libretro/snes9x2010> | Non-commercial (Snes9x license) | Snes9x Team and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `genesis_plus_gx` | <https://github.com/libretro/Genesis-Plus-GX> | Non-commercial (Genesis Plus GX license) | Charles McDonald, Eke-Eke, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `picodrive` | <https://github.com/libretro/picodrive> | MAME license (`MAME`) | notaz, fdave, irixxxx, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `mednafen_pce_fast` | <https://github.com/libretro/beetle-pce-fast-libretro> | GPL-2.0-only (`GPL-2.0`) | Mednafen Team and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `pcsx_rearmed` | <https://github.com/libretro/pcsx_rearmed> | GPL-2.0-only (`GPL-2.0`) | PCSX Team, notaz, Exophase, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `mednafen_ngp` | <https://github.com/libretro/beetle-ngp-libretro> | GPL-2.0-or-later (`GPL-2.0`) | neopop_uk, Mednafen Team, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `mednafen_wswan` | <https://github.com/libretro/beetle-wswan-libretro> | GPL-2.0-or-later (`GPL-2.0`) | Dox, Mednafen Team, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `stella2014` | <https://github.com/libretro/stella2014-libretro> | GPL-2.0-only (`GPL-2.0`) | Stephen Anthony, Bradford Mott, Eckhard Stolberg, Brian Watson, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `prosystem` | <https://github.com/libretro/prosystem-libretro> | GPL-2.0-or-later (`GPL-2.0`) | Greg Stanton, Brian Berlin, Leonis, Greg DeMent, and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `handy` | <https://github.com/libretro/libretro-handy> | Zlib (`Zlib`) | K. Wilkins and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |
| `fbneo` | <https://github.com/libretro/FBNeo> | Non-commercial (FBNeo license) | Team FBNeo and Libretro contributors | Recorded in `cores.tsv` and `.kct` metadata at build time |

## Non-commercial and MAME-licensed core policy

- **Non-commercial cores (`snes9x2010`, `genesis_plus_gx`, `fbneo`)**: Upstream licenses for Snes9x 2010, Genesis Plus GX, and FinalBurn Neo strictly prohibit commercial use, commercial bundling, or charging any fee for distribution. KGB and `kgb-cores` are strictly non-commercial free software distributed free of charge with full source attribution and reproducible build scripts, matching the Libretro buildbot distribution model. Any downstream commercial redistribution MUST omit `snes9x2010`, `genesis_plus_gx`, and `fbneo` binaries and templates.
- **MAME-licensed core (`picodrive`)**: PicoDrive incorporates components governed by the MAME license (which includes legacy non-commercial redistribution restrictions alongside attribution and source availability requirements). KGB distributes PicoDrive templates strictly non-commercially, at zero cost, with upstream attribution to <https://github.com/libretro/picodrive> and full reproducible build instructions. Any downstream commercial redistribution MUST omit `picodrive` binaries and templates.
- **Permissive and copyleft cores (`gambatte`, `fceumm`, `quicknes`, `mednafen_pce_fast`, `pcsx_rearmed`, `mednafen_ngp`, `mednafen_wswan`, `stella2014`, `prosystem`, `handy`)**: Licensed under GPL-2.0, LGPL-2.1, or Zlib upstream; when distributed as compiled `.kct` templates statically linked with RetroArch, the combined work is provided with complete corresponding source instructions under GPL-3.0-or-later and each core's upstream license.

## Toolchain dependencies

Cross-compilation of 3DS binaries uses devkitPro / devkitARM, `libctru`, `makerom`, and `bannertool` at build time. Those tools are external build dependencies and are not vendored in this repository.
