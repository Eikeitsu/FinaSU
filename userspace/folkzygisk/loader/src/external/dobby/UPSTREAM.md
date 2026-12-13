# Dobby (vendored)

Source: https://github.com/jmpews/Dobby
Commit: 0932d69c320e786672361ab53825ba8f4245e9d3

Vendored for FolkZygisk ZN `inlineHook` / `inlineUnhook`.
Built as a static library via the local Makefile (Android NDK CMake).

Pinned to the last community-known compilable tip before the incomplete
`CodeBuffer` → `CodeMemBuffer` migration (later tips such as `5dfc854`
drop ARM/x86 CodeBuffer headers while leaving those assemblers unported).

Local changes:
- Keep `Makefile` tracked (`!Makefile` in `.gitignore`).
