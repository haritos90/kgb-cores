# kgb-cores

Reproducible build scripts, RetroArch 3DS patch series, hardened RSF template, deterministic `.kct` (KGB Core Template) binary packer, and manifest generator for self-contained Nintendo 3DS HOME Menu emulator templates used by KGB. Everything in this repository is source patches, metadata, schemas, and build tooling only; no ROMs, BIOS files, copyrighted artwork, signing keys, or prebuilt binaries are committed here.

## Repository layout

| Path | Holds |
| --- | --- |
| [`cores.tsv`](cores.tsv) | Authoritative core build matrix covering upstream repos, build flags, hardware compatibility, RetroAchievements support, licenses, and monotonic `core_ver` revisions |
| [`patches/retroarch/`](patches/retroarch/) | Five verified `git format-patch` commits on top of RetroArch `25c29457b6d21076e1c79d9b3b07d63945a24301` plus the ordered `series` file |
| [`templates/core_template.rsf`](templates/core_template.rsf) | Hardened 3DS RSF template enabling pre-computed NCCH BLZ compression (`EnableCompress: true`), granting `ps:ps` for TLS RNG, and excluding all `am:` Application Manager services |
| [`schemas/kct.md`](schemas/kct.md) | Byte-level binary specification for `KCT1` `.kct` core template containers and `cores.index.tsv` signed manifests |
| [`scripts/build_core.sh`](scripts/build_core.sh) | Reproducible core builder with `--dry-run` validation and environment overrides (`-O3` preserved, dead features pruned at compile time) |
| [`scripts/pack_kct.py`](scripts/pack_kct.py) | Deterministic `.kct` packer, verifier, inspector, and unpacker accepting `makerom`-built `.cia`/`.cxi` or `.elf` + `.rsf` inputs |
| [`scripts/build_manifest.py`](scripts/build_manifest.py) | Deterministic `cores.index.tsv` manifest builder verifying every `.kct` container before Ed25519 signing at publish time |
| [`.github/workflows/release-cores.yml`](.github/workflows/release-cores.yml) | Hardened manual GitHub Actions workflow that builds pinned cores inside `devkitpro/devkitarm`, packs and verifies `.kct` templates, builds `cores.index.tsv`, signs it in an isolated `release` environment, and publishes a GitHub Release |
| [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md) | Upstream license attribution and strict non-commercial / MAME core distribution notices |
| [`tests/`](tests/) | Automated lint, shell syntax, RSF safety, matrix schema, `.kct` round-trip/corruption/determinism, manifest, and public hygiene test suite |

## How KGB core templates work

Self-contained HOME Menu emulator titles on Nintendo 3DS CFW require a patched RetroArch + libretro core `.code` binary, a hardened 2 KiB ExHeader, per-game SMDH/banner assets, and a tiny 16 KiB IVFC RomFS containing `/path.txt` (pointing to the SD ROM) and `/kgb-core.txt` (recording `core`, `core_ver`, `ra`, and `core_rev`). Because NCCH BLZ `.code` compression takes tens of seconds on desktop CPUs and would exhaust 3DS memory and time budgets on-device, host CI pre-computes the BLZ-compressed `.code` payload and hardened ExHeader once per core into a compact `.kct` container (~3.0 MiB for Gambatte).

On the console, KGB downloads and verifies `<core>.kct` against the Ed25519-signed `cores.index.tsv`, patches only the per-game fields inside the 2 KiB ExHeader in RAM (Process Name, SaveDataSize, Jump ID, ACI Program ID, and AccessDesc Program ID), generates the game's SMDH/banner and 16 KiB RomFS, and streams `.code` directly from `.kct` in 128 KiB chunks into `AM_StartCiaInstall` or `AM_StartCiaInstallOverwrite` using under 512 KiB peak heap RAM. Core updates bump the 16-bit TMD `version` and `/kgb-core.txt` `core_ver` so KGB can overwrite installed icons in-place without touching saves, SD ROMs, HOME Menu layout, or Activity Log history.

## RetroArch 3DS patch series

All five patches under [`patches/retroarch/`](patches/retroarch/) apply cleanly on top of RetroArch `25c29457b6d21076e1c79d9b3b07d63945a24301` while keeping `-O3` optimization untouched:

1. **RomFS launch and single-title hardening (`0001`)**: Reads `romfs:/path.txt` (clamped to 511 rewritten `sdmc:/` bytes with explicit truncation rejection) and optional `romfs:/kgb-core.txt`; under `KGB_SINGLE_TITLE=1`, disables core forking/exec, hides Load Core and Restart RetroArch, skips `retroarch-salamander.cfg` writes, and defaults Close Content to return cleanly to HOME Menu.
2. **Threaded audio HOME-close deadlock fix (`0002`)**: Guards `aptMainLoop()` inside `ctr_dsp_audio_write()` with `!threadGetCurrent()` so only the main thread polls APT, with host mock unit tests covering both main and worker threads.
3. **3DS hardware RNG and TLS handshake fix (`0003`)**: Initializes and tears down `ps:ps` in `frontend_ctr_init`/`frontend_ctr_deinit`, checks `PS_GenerateRandomBytes` return status in `libretro-common/crypto/kdf.c`, and adds `ps:ps` to `ServiceAccessControl` so RetroSSL HTTPS and RetroAchievements handshakes succeed reliably.
4. **Keychain persistence under core overrides (`0004`)**: Persists newly acquired `cheevos_token` credentials to `retroarch-keychain.cfg` even when per-core overrides (`RUNLOOP_FLAG_OVERRIDES_ACTIVE`) prevent overwriting `retroarch.cfg`.
5. **Compile-time dead-feature pruning (`0005`)**: Adds default-on build gates for unused media codecs (AC3, LPCM, DTS), subtitle parsers, RAR archives, built-in filters, and Online/Core Updater while preserving RGUI, PNG badges, networking, RetroSSL, and RetroAchievements.

## Building and verifying locally

Preview the exact build commands and flags for any core without compiling:

```sh
bash scripts/build_core.sh --core gambatte --dry-run
```

Pack and verify a `.kct` container from a `makerom`-built `.cia` or `.cxi`:

```sh
python3 -I -B scripts/pack_kct.py pack \
  --input path/to/gambatte.cia \
  --core gambatte \
  --cores-tsv cores.tsv \
  --ra-rev 25c29457b6d21076e1c79d9b3b07d63945a24301 \
  --out out/gambatte.kct

python3 -I -B scripts/pack_kct.py verify out/gambatte.kct
```

Generate a deterministic `cores.index.tsv` manifest ready for Ed25519 signing at publish time:

```sh
SOURCE_DATE_EPOCH=1700000000 python3 -I -B scripts/build_manifest.py \
  --kct-dir out \
  --cores-tsv cores.tsv \
  --patches-dir patches/retroarch \
  --ra-rev 25c29457b6d21076e1c79d9b3b07d63945a24301 \
  --out out/cores.index.tsv
```

When signed at release time with an Ed25519 key matching `cores.pub`, clients verify `cores.index.tsv` with OpenSSL 3+ or `ed25519-compact`:

```sh
openssl pkeyutl -verify -pubin -inkey cores.pub -rawin -in cores.index.tsv -sigfile cores.index.tsv.sig
```

Run the offline automated test suite and linter:

```sh
bash tests/run.sh
```

## GitHub Actions core builds and signing

Trigger [`.github/workflows/release-cores.yml`](.github/workflows/release-cores.yml) manually (`workflow_dispatch`) to build and verify core templates reproducibly inside the digest-pinned `devkitpro/devkitarm` container with pinned `libctru v2.7.1` and `makerom-v0.19.0`:

- `cores`: comma-separated core keys from [`cores.tsv`](cores.tsv) (for example `gambatte` or `gambatte,fceumm,quicknes`), or `all` to build all 14 pinned cores.
- `publish`: defaults to `false` for dry-run builds that test, compile, verify `.kct` containers, and upload `kct-<core>`, `cores-bundle` (`*.kct` and `cores.index.tsv`), and `cores-index` (`cores.index.tsv`) without requiring signing keys or creating a release.
- `tag`: required when `publish` is `true` on `refs/heads/main` (for example `cores-2026.12.29` or `v1`); both `plan` and `publish` fail fast if the git tag or GitHub Release already exists.

When `publish` is `true` on `refs/heads/main`, the repository root must hold the Ed25519 public key at `cores.pub` and the protected `release` environment must define the matching private PEM in `CORES_SIGNING_KEY`. Signing runs in an isolated `sign` job that sparse-checkouts only `/cores.pub` (no build scripts), downloads only `cores-index`, strictly validates `out/cores.index.tsv` before writing `CORES_SIGNING_KEY` to a `0600` temp file under `$RUNNER_TEMP`, signs atomically with `openssl pkeyutl -sign -rawin`, and verifies the 64-byte `out/cores.index.tsv.sig` against `cores.pub` before a separate `publish` job verifies every `out/*.kct` file 1-to-1 (size and SHA-256) against the signed manifest and creates the GitHub Release attaching `out/*.kct`, `out/cores.index.tsv`, and `out/cores.index.tsv.sig`.

## License

Build scripts, patches, schemas, and tests in this repository are licensed under the GNU General Public License v3.0 or later ([`LICENSE`](LICENSE)). Upstream libretro cores carry their own licenses — including strict non-commercial terms for `snes9x2010`, `genesis_plus_gx`, and `fbneo`, and MAME license terms for `picodrive`; see [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md) for full notices and attribution.
