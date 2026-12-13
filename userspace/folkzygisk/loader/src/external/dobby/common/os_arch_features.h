#pragma once

#include <sys/types.h>
#include <stddef.h>
#include "pac_kit.h"

#if defined(ANDROID)
#include <sys/mman.h>
#include <unistd.h>
#endif

#if defined(__arm64e__) && __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

#if !defined(ALIGN_FLOOR)
#define ALIGN_FLOOR(address, range) ((uintptr_t)address & ~((uintptr_t)range - 1))
#endif

namespace features {

template <typename T> inline T arm_thumb_fix_addr(T &addr) {
#if defined(__arm__) || defined(__aarch64__)
  addr = (T)((uintptr_t)addr & ~1);
#endif
  return addr;
}

namespace apple {
template <typename T> inline T arm64e_pac_strip(T &addr) {
  return pac_strip(addr);
}

template <typename T> inline T arm64e_pac_sign(T &addr) {
  return pac_sign(addr);
}

template <typename T> inline T arm64e_pac_strip_and_sign(T &addr) {
  return pac_strip_and_sign(addr);
}
} // namespace apple

namespace android {
inline void make_memory_readable(void *address, size_t size) {
  (void)size;
#if defined(ANDROID)
  // Avoid including platform.h here: common.h -> os_arch_features.h ->
  // platform.h -> common.h leaves OSMemory incomplete.
  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) return;
  auto page = (void *)ALIGN_FLOOR(address, (size_t)page_size);
  mprotect(page, (size_t)page_size, PROT_READ | PROT_EXEC);
#endif
}
} // namespace android
} // namespace features
