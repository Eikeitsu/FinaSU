# Dobby (vendored)

Source: https://github.com/jmpews/Dobby
Commit: 5dfc8546954ce3b3198132ab13fddb89ee92cdd7

Vendored for FolkZygisk ZN `inlineHook` / `inlineUnhook`.
Built as a static library via the local Makefile (Android NDK CMake).

Local changes:
- Keep `Makefile` tracked (`!Makefile` in `.gitignore`).
- `closure_bridge_arm64.asm`: use GOT ADRP/LDR on Android so NDK
  Clang accepts the external `common_closure_bridge_handler` relocation.
- Drop unused missing `core/arch/Cpu.h` include from
  `code-patch-tool-posix.cc`; add a thin `Cpu.h` shim that includes
  `CpuRegister.h` for remaining arm/x86 includes.
- Align `RuntimeModule` field use to `base` (ProcessRuntime + ELF
  symbol resolver) and compare `MemRange` via `start()`.
- Break `common.h` ↔ `platform.h` include cycle in `os_arch_features.h`
  by using `mprotect`/`sysconf` directly for Android.
- Build only matching-arch trampoline `.asm` sources, and enable
  `-x assembler-with-cpp` for x86/x86_64 so asm macros preprocess.
