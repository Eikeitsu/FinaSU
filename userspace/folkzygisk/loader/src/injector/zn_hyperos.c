#include "zn_hyperos.h"

#ifndef __LP64__

bool zn_hyperos_prepare(void) {
  return false;
}

void zn_hyperos_finish(void) {}

bool zn_hyperos_is_active(void) {
  return false;
}

bool zn_hyperos_in_child(void) {
  return false;
}

const struct ZygiskNextRuntime *zn_hyperos_get_runtime(void) {
  return NULL;
}

#else

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PATH_MAX
#include <linux/limits.h>
#endif

#include "dobby.h"
#include "elf_util.h"
#include "folkzygisk_paths.h"
#include "logging.h"
#include "zn_api.h"

#define MAX_HYPEROS_MODULES 32

typedef int (*selinux_setcontext_fn)(uid_t uid, bool is_system_server,
                                     const char *seinfo, const char *pkgname);
typedef int (*setname_fn)(pthread_t thread, const char *name);

static pthread_mutex_t g_hyperos_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_hyperos_registration_open = false;
static bool g_hyperos_hooks_ready = false;
static bool g_hyperos_hooks_failed = false;

static bool g_hyperos_active = false;
static bool g_hyperos_sealed = false;
static bool g_hyperos_fired = false;
static pid_t g_spawner_pid = -1;

static struct ZygiskNextHyosModule g_hyperos_modules[MAX_HYPEROS_MODULES];
static size_t g_hyperos_module_count = 0;

static void *g_next_setcontext = NULL;
static void *g_next_setname = NULL;
static uintptr_t g_hook_ehdr = 0;
static bool g_setcontext_plt_hooked = false;
static bool g_setname_plt_hooked = false;
static void *g_inline_setcontext_target = NULL;

static char g_captured_name[256];
static bool g_captured_valid = false;

static pid_t current_raw_pid(void) {
  return (pid_t)syscall(SYS_getpid);
}

bool zn_hyperos_in_child(void) {
  pid_t spawner = __atomic_load_n(&g_spawner_pid, __ATOMIC_ACQUIRE);
  return spawner > 0 && current_raw_pid() != spawner;
}

static bool ends_with(const char *s, const char *suffix) {
  size_t slen = strlen(s);
  size_t xlen = strlen(suffix);
  return slen >= xlen && strcmp(s + slen - xlen, suffix) == 0;
}

static bool is_spawner_label(const char *name) {
  if (!name || name[0] == '\0') return true;
  if (strcmp(name, "usap64") == 0 || strcmp(name, "usap32") == 0 ||
      strcmp(name, "hyos_spawner") == 0 ||
      strcmp(name, FOLKZYGISK_ZN_HYPEROS_SPAWNER) == 0) {
    return true;
  }
  return ends_with(name, "/hyos_spawner");
}

static bool read_cmdline_name(char *buf, size_t size) {
  if (!buf || size == 0) return false;

  int fd;
  do {
    fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return false;

  ssize_t n;
  do {
    n = read(fd, buf, size - 1);
  } while (n < 0 && errno == EINTR);
  close(fd);
  if (n <= 0) return false;

  buf[n] = '\0';
  return !is_spawner_label(buf);
}

static int hook_selinux_android_setcontext(uid_t uid, bool is_system_server,
                                           const char *seinfo, const char *pkgname);
static int hook_pthread_setname_np(pthread_t thread, const char *name);

static void hyperos_uninstall_hooks(void) {
  if (g_inline_setcontext_target) {
    DobbyDestroy(g_inline_setcontext_target);
    g_inline_setcontext_target = NULL;
  }

  if (g_setcontext_plt_hooked && g_hook_ehdr) {
    zn_plt_host_unhook(g_hook_ehdr, "selinux_android_setcontext", (void *)hook_selinux_android_setcontext);
    g_setcontext_plt_hooked = false;
  }

  if (g_setname_plt_hooked && g_hook_ehdr) {
    zn_plt_host_unhook(g_hook_ehdr, "pthread_setname_np", (void *)hook_pthread_setname_np);
    g_setname_plt_hooked = false;
  }
}

static void dispatch_app_specialized(const char *seinfo, const char *pkgname) {
  if (!__atomic_load_n(&g_hyperos_sealed, __ATOMIC_ACQUIRE)) return;
  if (__atomic_exchange_n(&g_hyperos_fired, true, __ATOMIC_ACQ_REL)) return;

  char process_buf[256] = { 0 };
  char package_buf[256] = { 0 };
  char se_info_buf[512] = { 0 };

  snprintf(package_buf, sizeof(package_buf), "%s", pkgname ? pkgname : "");
  snprintf(se_info_buf, sizeof(se_info_buf), "%s", seinfo ? seinfo : "");

  if (!read_cmdline_name(process_buf, sizeof(process_buf))) {
    char comm[32] = { 0 };

    if (g_captured_valid && !is_spawner_label(g_captured_name)) {
      snprintf(process_buf, sizeof(process_buf), "%s", g_captured_name);
    } else if (prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && !is_spawner_label(comm)) {
      snprintf(process_buf, sizeof(process_buf), "%s", comm);
    } else if (package_buf[0] != '\0') {
      snprintf(process_buf, sizeof(process_buf), "%s", package_buf);
    }
  }

  hyperos_uninstall_hooks();

  if (process_buf[0] == '\0') {
    LOGW("zn_hyperos: process name unavailable, callback skipped");
    return;
  }

  if (package_buf[0] == '\0') {
    snprintf(package_buf, sizeof(package_buf), "%s", process_buf);
  }

  struct ZnHyosAppSpecializeArgs args = {
    .process_name = process_buf,
    .package_name = package_buf,
    .se_info = se_info_buf,
  };

  LOGD("zn_hyperos: specialize process=%s package=%s modules=%zu",
       process_buf, package_buf, g_hyperos_module_count);
  for (size_t i = 0; i < g_hyperos_module_count; i++) {
    g_hyperos_modules[i].onAppSpecialized(&args);
  }
}

static int hook_selinux_android_setcontext(uid_t uid, bool is_system_server,
                                           const char *seinfo, const char *pkgname) {
  selinux_setcontext_fn next = (selinux_setcontext_fn)zn_plt_load_original(&g_next_setcontext);
  int rc = next ? next(uid, is_system_server, seinfo, pkgname) : -1;

  if (!zn_hyperos_in_child()) return rc;

  if (rc != 0) {
    LOGW("zn_hyperos: selinux_android_setcontext failed (%d)", rc);
  } else if (!is_system_server) {
    dispatch_app_specialized(seinfo, pkgname);
  }
  return rc;
}

static int hook_pthread_setname_np(pthread_t thread, const char *name) {
  setname_fn next = (setname_fn)zn_plt_load_original(&g_next_setname);
  int rc = next ? next(thread, name) : EINVAL;

  if (rc == 0 && name && thread == pthread_self() && zn_hyperos_in_child() &&
      !is_spawner_label(name)) {
    snprintf(g_captured_name, sizeof(g_captured_name), "%s", name);
    g_captured_valid = true;
  }
  return rc;
}

static int phdr_find_spawner_image(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  uintptr_t *ehdr_addr = (uintptr_t *)data;
  if (!info) return 0;

  const char *name = info->dlpi_name ? info->dlpi_name : "";
  if (!is_spawner_label(name)) return 0;

  uintptr_t addr = elf_phdr_ehdr_addr(info);
  if (!addr) return 0;

  *ehdr_addr = addr;
  return 1;
}

static void *resolve_setcontext_addr(void) {
  void *handle = dlopen("libselinux.so", RTLD_NOW | RTLD_NOLOAD);
  if (!handle) handle = dlopen("libselinux.so", RTLD_NOW);
  if (handle) {
    void *sym = dlsym(handle, "selinux_android_setcontext");
    if (sym) return sym;
  }

  ElfImg *img = ElfImg_create("libselinux.so", NULL);
  if (!img) return NULL;
  void *addr = NULL;
  size_t size = 0;
  if (!getSymbInfo(img, "selinux_android_setcontext", false, &addr, &size)) {
    addr = NULL;
  }
  ElfImg_destroy(img);
  return addr;
}

static bool install_inline_setcontext_hook(void) {
  void *target = resolve_setcontext_addr();
  if (!target) {
    LOGW("hyperos: selinux_android_setcontext not found for inline hook");
    return false;
  }

  if (DobbyHook(target, (void *)hook_selinux_android_setcontext, &g_next_setcontext) != 0) {
    LOGE("hyperos: DobbyHook(selinux_android_setcontext) failed");
    return false;
  }

  g_inline_setcontext_target = target;
  LOGD("hyperos: hooked selinux_android_setcontext via inline at %p", target);
  return true;
}

static bool hyperos_install_hooks(void) {
  uintptr_t ehdr_addr = 0;
  dl_iterate_phdr(phdr_find_spawner_image, &ehdr_addr);

  if (ehdr_addr &&
      zn_plt_host_hook(ehdr_addr, "selinux_android_setcontext",
                       (void *)hook_selinux_android_setcontext, &g_next_setcontext)) {
    g_hook_ehdr = ehdr_addr;
    g_setcontext_plt_hooked = true;
    LOGD("hyperos: hooked selinux_android_setcontext via PLT");
  } else {
    LOGW("hyperos: PLT setcontext missed, trying inline");
    if (!install_inline_setcontext_hook()) return false;
  }

  if (ehdr_addr &&
      zn_plt_host_hook(ehdr_addr, "pthread_setname_np",
                       (void *)hook_pthread_setname_np, &g_next_setname)) {
    g_hook_ehdr = ehdr_addr;
    g_setname_plt_hooked = true;
    LOGD("hyperos: hooked pthread_setname_np via PLT");
  }

  return true;
}

static int hyperos_register_module(const void *module) {
  if (!module) return ZN_FAILED;

  if (__atomic_load_n(&g_hyperos_sealed, __ATOMIC_ACQUIRE)) return ZN_FAILED;

  const struct ZygiskNextHyosModule *mod = (const struct ZygiskNextHyosModule *)module;
  if (mod->target_api_version != ZYGISK_NEXT_HYOS_API_VERSION || !mod->onAppSpecialized) {
    return ZN_FAILED;
  }

  int rc = ZN_FAILED;

  pthread_mutex_lock(&g_hyperos_lock);
  if (g_hyperos_registration_open && g_hyperos_module_count < MAX_HYPEROS_MODULES) {
    if (!g_hyperos_hooks_ready && !g_hyperos_hooks_failed) {
      g_hyperos_hooks_ready = hyperos_install_hooks();
      g_hyperos_hooks_failed = !g_hyperos_hooks_ready;
    }

    if (g_hyperos_hooks_ready) {
      g_hyperos_modules[g_hyperos_module_count++] = *mod;
      rc = ZN_SUCCESS;
    }
  }
  pthread_mutex_unlock(&g_hyperos_lock);

  return rc;
}

static const struct ZygiskNextRuntime g_hyperos_runtime = {
  .type = ZN_RUNTIME_HYOS,
  .api_version = ZYGISK_NEXT_HYOS_API_VERSION,
  .registerModule = hyperos_register_module,
};

bool zn_hyperos_prepare(void) {
  pthread_mutex_lock(&g_hyperos_lock);
  g_hyperos_registration_open = true;
  pthread_mutex_unlock(&g_hyperos_lock);

  __atomic_store_n(&g_spawner_pid, current_raw_pid(), __ATOMIC_RELEASE);
  __atomic_store_n(&g_hyperos_active, true, __ATOMIC_RELEASE);
  return true;
}

void zn_hyperos_finish(void) {
  pthread_mutex_lock(&g_hyperos_lock);
  g_hyperos_registration_open = false;
  size_t module_count = g_hyperos_module_count;
  pthread_mutex_unlock(&g_hyperos_lock);

  if (module_count == 0) {
    LOGD("hyperos: no registered modules, bridge not installed");
    return;
  }

  __atomic_store_n(&g_hyperos_sealed, true, __ATOMIC_RELEASE);
  LOGD("hyperos: sealed with %zu module(s)", module_count);
}

bool zn_hyperos_is_active(void) {
  return __atomic_load_n(&g_hyperos_active, __ATOMIC_ACQUIRE);
}

const struct ZygiskNextRuntime *zn_hyperos_get_runtime(void) {
  if (!zn_hyperos_is_active()) return NULL;
  return &g_hyperos_runtime;
}

#endif
