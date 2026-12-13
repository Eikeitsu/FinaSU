# Dobby (vendored)

Source: https://github.com/jmpews/Dobby
Commit: 5dfc8546954ce3b3198132ab13fddb89ee92cdd7

Vendored for FolkZygisk ZN `inlineHook` / `inlineUnhook`.
Built as a static library via the local Makefile (Android NDK CMake).

Local changes:
- Keep `Makefile` tracked (`!Makefile` in `.gitignore`).
- `closure_bridge_arm64.asm`: use GOT ADRP/LDR on Android so NDK
  Clang accepts the external `common_closure_bridge_handler` relocation.
