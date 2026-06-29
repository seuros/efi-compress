# efi-compress

Rust port of EDK2's `BaseTools/Source/C/Common/Decompress.c`.

Decompresses firmware sections encoded with the two EFI/Tiano compression variants
used throughout UEFI firmware images.

## Compression types

| Variant | `Compression` | Container | Notes |
|---------|---------------|-----------|-------|
| EFI Standard | `EfiStandard` | 8-byte EFI header | Position bits = 4 (UEFI spec) |
| Tiano | `Tiano` | 8-byte EFI header | Position bits = 5 (EDK2 extension) |
| LZMA | `Lzma` | `.lzma` alone | `LzmaCustomDecompressGuid` sections |

EFI Standard and Tiano share the same LZSS + adaptive Huffman algorithm and the
same 8-byte header; only the position-code width differs. `Lzma` is raw LZMA1
(the `.lzma` "alone" container), decoded via the pure-Rust
[`lzma-rust2`](https://crates.io/crates/lzma-rust2) crate — no C dependency.

## Header format

Every compressed blob starts with an 8-byte header:

```
[0..4]  CompressedSize  u32 LE  — byte count of the payload that follows
[4..8]  OriginalSize    u32 LE  — byte count of the decompressed output
```

## Usage

```rust
use efi_compress::{decompress, parse_header, Compression};

// Decompress an EFI/Tiano blob (8-byte header + payload).
let blob: &[u8] = /* ... */;
let output = decompress(blob, Compression::EfiStandard)?;

// Decompress an LZMA section (.lzma alone container).
let section: &[u8] = /* ... */;
let output = decompress(section, Compression::Lzma)?;

// Inspect the EFI header without decompressing.
let header = parse_header(blob)?;
println!(
    "compressed {} bytes → {} bytes",
    header.compressed_size,
    header.original_size,
);
```

## Safety limits

`decompress` caps decoded output at 64 MiB to prevent denial-of-service via
crafted firmware images. For EFI/Tiano this rejects any header whose
`OriginalSize` exceeds the cap; for LZMA the cap is enforced on the decoded
output regardless of the size declared in the header (including the
unknown-size sentinel).

## License

BSD-2-Clause-Patent — the same license used by the EDK2 project from which
the algorithm is derived.
