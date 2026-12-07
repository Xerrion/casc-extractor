# casc-extractor

[![CI](https://github.com/Xerrion/casc-extractor/actions/workflows/ci.yml/badge.svg)](https://github.com/Xerrion/casc-extractor/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/casc-lib.svg)](https://crates.io/crates/casc-lib)
[![docs.rs](https://docs.rs/casc-lib/badge.svg)](https://docs.rs/casc-lib)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Overview

A pure Rust CLI tool and library for reading World of Warcraft CASC (Content Addressable Storage Container) archives. Built from scratch with no external CASC library dependencies - every layer of the extraction pipeline is implemented natively in Rust.

## Features

- **BLTE decoding** - supports N (plain), Z (zlib), 4 (LZ4), and F (recursive frame) compression modes
- **TACT encryption** - Salsa20 and ARC4 decryption with configurable key stores
- **LZ4 sub-block decompression** - handles chunked BLTE frames with LZ4 compression
- **Parallel extraction** - multi-threaded file extraction powered by rayon
- **Metadata indexing** - generates JSONL and CSV metadata indexes during extraction
- **Glob filtering** - extract or list only files matching a glob pattern
- **Listfile integration** - automatic community listfile download for FDID-to-path mapping
- **Multi-product support** - select Retail, Classic, Anniversary, or WoW Forever storage

## Installation

Install the CLI tool:

```sh
cargo install casc-cli
```

Add the library to your project:

```sh
cargo add casc-lib
```

## CLI Usage

The binary is called `casc-extractor` and provides four subcommands:

### Extract all files

```sh
casc-extractor extract "E:\World of Warcraft" -o ./extracted -p wow
```

Extract with filtering, checksum verification, and encrypted file skipping:

```sh
casc-extractor extract "E:\World of Warcraft" -o ./extracted -p wow \
    --filter "world/maps/**" --verify --skip-encrypted -j 8
```

### List files

```sh
casc-extractor list "E:\World of Warcraft" -p wow --filter "interface/icons/*"
```

### Show storage info

```sh
casc-extractor info "E:\World of Warcraft" -p wow
```

### Extract a single file by FileDataID

```sh
casc-extractor get 136235 -i "E:\World of Warcraft" -o icon.blp -p wow
```

### CLI options and output

Use `casc-extractor <command> --help` for the full option list. The install path is positional for `info`, `list`, and `extract`; `get` uses `-i, --input`. All default to the current directory. Use `-v` or `-vv` for more detailed logs.

- `info` without `-p` discovers products from `.build.info` without opening the CASC archives. Add `-p` to show the selected build, root format and entry counts.
- `list` prints a tab-separated FileDataID and path, followed by a total. Use `--filter` to match known paths; without a filter, entries absent from the listfile are shown as `unknown`.
- `get` accepts a numeric FileDataID or a case-insensitive listfile path. It writes one file to the required `-o, --output` path.
- `extract` requires an output directory. It supports `-j, --threads`, `--filter`, `--verify` (check output against the content key) and `--skip-encrypted`. Unnamed files go under `unknown/<FileDataID>.dat`. By default it writes `.casc-meta/index.jsonl`, `.casc-meta/index.csv`, and `.casc-meta/summary.json`. `--no-metadata` disables those reports; the console counters are not populated in that mode.
- `-l, --locale` applies to `get`, `list` and `extract`. It defaults to `enUS` and accepts `all` or a numeric mask (for example `0x2`). `all` still returns at most one matching entry per FileDataID.
- `--listfile <PATH>` uses a local `FileDataID;Path` listfile instead of downloading one. Use it for offline operation or to resolve paths missing from the community listfile. `--keyfile <PATH>` loads additional TACT keys for encrypted data.

Extract by path from a WoW Forever install using a local listfile:

```sh
casc-extractor get "interface/icons/inv_misc_questionmark.blp" \
    -i "E:\World of Warcraft" -o icon.blp -p wowf --listfile listfile.csv
```

### Current CLI limitations

- There is no `get` by CKey or EKey. For CKey reads, use the library’s `CascStorage::read_by_ckey`.
- `info` and `list` do not have a JSON output option. The JSONL and CSV metadata files come from `extract`.
- The CLI reads locally installed CASC archives. It does not retrieve missing archive data from Blizzard’s CDN; the automatic download is for the community listfile only.

## Library Usage

```rust
use casc_lib::extract::{CascStorage, OpenConfig, list_files};
use casc_lib::root::flags::LocaleFlags;

// Open a CASC storage directory
let config = OpenConfig {
    install_dir: "E:\\World of Warcraft".into(),
    product: Some("wow".into()),
    keyfile: None,
    listfile: None,
    output_dir: None,
};
let storage = CascStorage::open(&config)?;

// Read a file by FileDataID
let data = storage.read_by_fdid(136235, LocaleFlags::EN_US)?;
println!("Read {} bytes", data.len());

// List all files matching a filter
let files = list_files(&storage, LocaleFlags::EN_US.0, Some("interface/icons/*"));
for (fdid, path) in &files {
    println!("{}\t{}", fdid, path);
}
```

## Supported Products

| Product           | Flag                | Description                      |
|-------------------|---------------------|----------------------------------|
| Retail            | `wow`               | The War Within, current live     |
| Classic           | `wow_classic`       | Current classic expansion        |
| Classic Era       | `wow_classic_era`   | Vanilla Classic (1.x)            |
| Anniversary       | `wow_anniversary`   | 20th Anniversary edition         |
| WoW Forever       | `wowf`              | Also accepts `forever`           |
| Retail PTR        | `wowt`              | Public Test Realm                |
| Classic PTR       | `wow_classic_ptr`   | Classic PTR                      |

Any product present in `.build.info` is supported. Use `casc-extractor info <path>` to list installed products.

Pass the product flag with `-p` on the CLI, or set it via `OpenConfig::product` in the library. For WoW Forever, use `-p wowf` (or `-p forever`) and point to the installation root containing `.build.info` and `Data`, not the `_forever_` client directory:

```sh
casc-extractor info "E:\World of Warcraft" -p wowf
```

## Building from Source

```sh
git clone https://github.com/Xerrion/casc-extractor.git
cd casc-extractor
cargo build --release
```

The compiled binary will be at `target/release/casc-extractor` (or `casc-extractor.exe` on Windows).

## Project Structure

```
casc-extractor/
  crates/
    casc-lib/    # Core library - BLTE, TACT, encoding, root, storage
    casc-cli/    # CLI binary wrapping casc-lib with clap
  Cargo.toml     # Workspace root
```

## License

Licensed under the [MIT License](LICENSE).

## Release preparation

Release notes are generated from [Conventional Commits](https://www.conventionalcommits.org/) with git-cliff. To preview locally after fetching tags:

```sh
git cliff --offline --unreleased --bump --strip all
```

Run **Prepare Release** from `master` to open a version-bump PR. Review the changelog and CI before merging; if GitHub requires approval for the bot-triggered checks, approve them in the PR. Merging tags the release, builds the Windows and Linux binaries, and publishes both crates. Add a `Release-credit: Name (@handle)` commit footer to credit an original contributor in the generated notes. Standard `Co-authored-by` footers also render the name without the email address.
