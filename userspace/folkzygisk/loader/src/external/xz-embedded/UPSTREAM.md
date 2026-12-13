# xz-embedded provenance

Vendored from https://github.com/tukaani-project/xz-embedded (0BSD).

Files flattened from upstream:

- `linux/include/linux/xz.h` → `xz.h`
- `userspace/xz_config.h` → `xz_config.h`
- `linux/lib/xz/xz_crc32.c`, `xz_dec_lzma2.c`, `xz_dec_stream.c`
- `linux/lib/xz/xz_lzma2.h`, `xz_private.h`, `xz_stream.h`

Used only to decompress ELF `.gnu_debugdata` for ZN `symbolLookup`.
