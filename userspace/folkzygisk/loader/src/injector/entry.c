#include "daemon.h"
#include "folkzygisk_paths.h"
#include "logging.h"
#include "misc.h"

#include <sys/stat.h>

#include "hook.h"
#include "ptrace_clear.h"
#include "zn_api.h"

#define INJECT_FLAG_TANGO (1 << 0)
#define INJECT_FLAG_ZN    (1 << 1)

typedef int (*main_fn_t)(int, char **, char **);

static main_fn_t g_zn_orig_main = NULL;

static int zn_main_trampoline(int argc, char **argv, char **envp) {
  zn_entry();
  if (g_zn_orig_main) {
    return g_zn_orig_main(argc, argv, envp);
  }
  return 0;
}

__attribute__((visibility("default")))
void *entry(void *addr, size_t size, int inject_flags, void *orig_main, int clear_ptrace_msg) {
  bool is_tango = (inject_flags & INJECT_FLAG_TANGO) != 0;
  bool is_zn = (inject_flags & INJECT_FLAG_ZN) != 0;

  LOGD("ReZygisk%s library injected, version %s", is_tango ? " [TANGO]" : "", ZKSU_VERSION);

  start_addr = addr;
  block_size = size;

  if (is_zn) {
    g_zn_orig_main = (main_fn_t)orig_main;

    if (clear_ptrace_msg) {
      LOGD("Stale ptrace_message detected, sending seccomp event");

      perform_ptrace_message_clear();
    }

    LOGD("ZN trampoline armed, orig_main: %p", orig_main);
    return (void *)zn_main_trampoline;
  }

  struct stat self_stat;
  if (stat(FOLKZYGISK_ENGINE_DIR "/lib" LP_SELECT("", "64") "/libzygisk.so", &self_stat) != 0) {
    PLOGE("Failed to stat self library");

    return NULL;
  }

  self_dev = self_stat.st_dev;
  self_ino = self_stat.st_ino;

  LOGD("start plt hooking");
  hook_functions();

  if (clear_ptrace_msg) {
    LOGD("Stale ptrace_message detected, sending seccomp event");

    perform_ptrace_message_clear();
  }

  if (!rezygiskd_zygote_injected()) {
    LOGE("ReZygiskd is not running");

    return NULL;
  }

  LOGD("Zygisk library execution done, addr: %p, size: %zu", addr, size);
  return NULL;
}
