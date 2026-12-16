#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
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
#include "logging.h"
#include "plti.h"
#include "zn_hyos.h"

#define MAX_HYOS_MODULES 32

typedef int (*selinux_setcontext_fn)(uid_t uid, bool is_system_server,
                                     const char *seinfo, const char *pkgname);

static pthread_mutex_t g_hyos_lock = PTHREAD_MUTEX_INITIALIZER;

static bool g_hyos_active = false;
static bool g_hyos_registration_open = false;
static bool g_hyos_bridge_ok = false;
static bool g_hyos_fired = false;
static pid_t g_spawner_pid = -1;

static struct ZygiskNextHyosModule g_hyos_modules[MAX_HYOS_MODULES];
static size_t g_hyos_module_count = 0;

static struct plti g_hyos_plti;
static bool g_hyos_plti_ready = false;
static char *g_plt_lib_name = NULL;
static void *g_plt_original = NULL;

typedef pid_t (*fork_fn)(void);

static selinux_setcontext_fn g_orig_setcontext = NULL;
static void *g_inline_setcontext_target = NULL;
static fork_fn g_orig_fork = NULL;
static void *g_fork_plt_original = NULL;
static uid_t g_spawner_uid = 0;
static bool g_stash_valid = false;
static char g_stash_pkg[256];
static char g_stash_seinfo[512];

static pid_t current_raw_pid(void) {
  return (pid_t)syscall(SYS_getpid);
}

bool zn_hyos_in_child(void) {
  pthread_mutex_lock(&g_hyos_lock);
  pid_t spawner = g_spawner_pid;
  pthread_mutex_unlock(&g_hyos_lock);
  return spawner > 0 && current_raw_pid() != spawner;
}

static int hyos_register_module(const void *module) {
  if (!module) return ZN_FAILED;

  pthread_mutex_lock(&g_hyos_lock);
  if (!g_hyos_active || !g_hyos_bridge_ok || !g_hyos_registration_open ||
      g_hyos_module_count >= MAX_HYOS_MODULES) {
    pthread_mutex_unlock(&g_hyos_lock);
    return ZN_FAILED;
  }

  const struct ZygiskNextHyosModule *mod = (const struct ZygiskNextHyosModule *)module;
  if (mod->target_api_version < 1 || mod->target_api_version > ZYGISK_NEXT_HYOS_API_VERSION ||
      !mod->onAppSpecialized) {
    pthread_mutex_unlock(&g_hyos_lock);
    return ZN_FAILED;
  }

  g_hyos_modules[g_hyos_module_count++] = *mod;
  pthread_mutex_unlock(&g_hyos_lock);
  return ZN_SUCCESS;
}

static const struct ZygiskNextRuntime g_hyos_runtime = {
  .type = ZN_RUNTIME_HYOS,
  .api_version = ZYGISK_NEXT_HYOS_API_VERSION,
  .registerModule = hyos_register_module,
};

static void remove_plt_hook(const char *symbol, void **original) {
  if (!g_hyos_plti_ready || !g_plt_lib_name || !original || !*original) return;
  plti_remove_hook(&g_hyos_plti, g_plt_lib_name, symbol, original);
  *original = NULL;
}

static void uninstall_hooks(void) {
  if (g_inline_setcontext_target) {
    DobbyDestroy(g_inline_setcontext_target);
    g_inline_setcontext_target = NULL;
  }

  remove_plt_hook("selinux_android_setcontext", &g_plt_original);
  remove_plt_hook("fork", &g_fork_plt_original);
  g_orig_fork = NULL;

  if (g_hyos_plti_ready) {
    plti_deinit(&g_hyos_plti);
    g_hyos_plti_ready = false;
  }

  free(g_plt_lib_name);
  g_plt_lib_name = NULL;
  g_orig_setcontext = NULL;
}

static void stash_specialize(const char *seinfo, const char *pkgname) {
  pthread_mutex_lock(&g_hyos_lock);
  snprintf(g_stash_pkg, sizeof(g_stash_pkg), "%s", pkgname ? pkgname : "");
  snprintf(g_stash_seinfo, sizeof(g_stash_seinfo), "%s", seinfo ? seinfo : "");
  g_stash_valid = true;
  pthread_mutex_unlock(&g_hyos_lock);
}

static bool ends_with(const char *s, const char *suffix) {
  size_t slen = strlen(s);
  size_t xlen = strlen(suffix);
  return slen >= xlen && strcmp(s + slen - xlen, suffix) == 0;
}

static bool is_spawner_label(const char *name, bool empty_is_spawner) {
  if (!name) return false;
  if (name[0] == '\0') return empty_is_spawner;
  if (strcmp(name, "usap64") == 0 || strcmp(name, "usap32") == 0 ||
      strcmp(name, "hyos_spawner") == 0 ||
      strcmp(name, "/system_ext/bin/hyos_spawner") == 0) {
    return true;
  }
  return ends_with(name, "/hyos_spawner");
}

static bool read_process_name(char *buf, size_t size) {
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
  return !is_spawner_label(buf, true);
}

static void dispatch_app_specialized(const char *seinfo, const char *pkgname) {
  struct ZygiskNextHyosModule modules[MAX_HYOS_MODULES];
  size_t module_count = 0;

  pthread_mutex_lock(&g_hyos_lock);
  if (g_hyos_fired || g_hyos_module_count == 0) {
    pthread_mutex_unlock(&g_hyos_lock);
    return;
  }
  g_hyos_fired = true;
  module_count = g_hyos_module_count;
  memcpy(modules, g_hyos_modules, module_count * sizeof(modules[0]));
  pthread_mutex_unlock(&g_hyos_lock);

  char process_buf[256] = { 0 };
  char package_buf[256] = { 0 };
  char se_info_buf[512] = { 0 };

  snprintf(package_buf, sizeof(package_buf), "%s", pkgname ? pkgname : "");
  snprintf(se_info_buf, sizeof(se_info_buf), "%s", seinfo ? seinfo : "");

  if (!read_process_name(process_buf, sizeof(process_buf))) {
    char comm[32] = { 0 };
    if (prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && !is_spawner_label(comm, true)) {
      snprintf(process_buf, sizeof(process_buf), "%s", comm);
    } else if (package_buf[0] != '\0') {
      snprintf(process_buf, sizeof(process_buf), "%s", package_buf);
    } else {
      snprintf(process_buf, sizeof(process_buf), "hyos_app");
    }
  }

  if (package_buf[0] == '\0') {
    snprintf(package_buf, sizeof(package_buf), "%s", process_buf);
  }

  struct ZnHyosAppSpecializeArgs args = {
    .process_name = process_buf,
    .package_name = package_buf,
    .se_info = se_info_buf,
  };

  LOGD("zn_hyos: specialize process=%s package=%s modules=%zu",
       process_buf, package_buf, module_count);
  for (size_t i = 0; i < module_count; i++) {
    if (modules[i].onAppSpecialized) {
      modules[i].onAppSpecialized(&args);
    }
  }
}

static pid_t hook_fork(void) {
  fork_fn orig = g_orig_fork;
  if (!orig) return -1;

  pid_t pid = orig();
  if (pid != 0) return pid;

  pthread_mutex_t fresh_lock = PTHREAD_MUTEX_INITIALIZER;
  g_hyos_lock = fresh_lock;

  bool fire = false;
  char pkg[256];
  char seinfo[512];
  if (!g_hyos_fired && g_stash_valid && getuid() != g_spawner_uid) {
    snprintf(pkg, sizeof(pkg), "%s", g_stash_pkg);
    snprintf(seinfo, sizeof(seinfo), "%s", g_stash_seinfo);
    fire = true;
  }
  if (fire) {
    dispatch_app_specialized(seinfo, pkg);
    uninstall_hooks();
  }
  return 0;
}

static int hook_selinux_android_setcontext(uid_t uid, bool is_system_server,
                                           const char *seinfo, const char *pkgname) {
  selinux_setcontext_fn orig = g_orig_setcontext;
  int rc = orig ? orig(uid, is_system_server, seinfo, pkgname) : -1;
  if (rc != 0) {
    if (zn_hyos_in_child()) {
      LOGW("zn_hyos: selinux_android_setcontext failed (%d)", rc);
    }
    return rc;
  }

  if (zn_hyos_in_child()) {
    dispatch_app_specialized(seinfo, pkgname);
    uninstall_hooks();
    return rc;
  }

  if (!is_spawner_label(pkgname, false)) {
    stash_specialize(seinfo, pkgname);
  }
  return rc;
}

static bool install_spawner_fork(const char *name) {
  if (g_fork_plt_original || !g_hyos_plti_ready) return g_fork_plt_original != NULL;

  void *fork_orig = NULL;
  if (!plti_add_hook(&g_hyos_plti, name, "fork", (void *)hook_fork, &fork_orig) || !fork_orig) {
    return false;
  }

  if (!g_plt_lib_name) {
    char *lib_dup = strdup(name);
    if (!lib_dup) {
      plti_remove_hook(&g_hyos_plti, name, "fork", &fork_orig);
      return false;
    }
    g_plt_lib_name = lib_dup;
  }

  g_orig_fork = (fork_fn)fork_orig;
  g_fork_plt_original = fork_orig;
  LOGD("hyos: hooked fork via PLT in %s", name);
  return true;
}

static int phdr_install_setcontext(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  bool *hooked = (bool *)data;
  if (!info || (*hooked && g_fork_plt_original)) return 1;

  const char *name = info->dlpi_name ? info->dlpi_name : "";
  if (!is_spawner_label(name, true)) return 0;
  if (name[0] == '\0') name = "/system_ext/bin/hyos_spawner";

  uintptr_t ehdr_addr = elf_phdr_ehdr_addr(info);
  if (!plti_add_manual_lib(&g_hyos_plti, name, ehdr_addr)) return 0;

  if (!*hooked) {
    char *lib_dup = strdup(name);
    if (lib_dup) {
      void *orig = NULL;
      if (plti_add_hook(&g_hyos_plti, lib_dup, "selinux_android_setcontext",
                        (void *)hook_selinux_android_setcontext, &orig) &&
          orig) {
        g_plt_lib_name = lib_dup;
        g_plt_original = orig;
        g_orig_setcontext = (selinux_setcontext_fn)orig;
        *hooked = true;
        LOGD("hyos: hooked selinux_android_setcontext via PLT in %s", name);
      } else {
        free(lib_dup);
      }
    }
  }

  install_spawner_fork(name);
  return (*hooked || g_fork_plt_original) ? 1 : 0;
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
    LOGW("hyos: selinux_android_setcontext not found for inline hook");
    return false;
  }

  void *orig = NULL;
  if (DobbyHook(target, (void *)hook_selinux_android_setcontext, &orig) != 0) {
    LOGE("hyos: DobbyHook(selinux_android_setcontext) failed");
    return false;
  }

  g_orig_setcontext = (selinux_setcontext_fn)orig;
  g_inline_setcontext_target = target;
  LOGD("hyos: hooked selinux_android_setcontext via inline at %p", target);
  return true;
}

static bool install_bridge(void) {
  bool hooked = false;

  if (plti_init(&g_hyos_plti)) {
    g_hyos_plti_ready = true;
    dl_iterate_phdr(phdr_install_setcontext, &hooked);
    if (!hooked && !g_fork_plt_original) {
      plti_deinit(&g_hyos_plti);
      g_hyos_plti_ready = false;
    }
  } else {
    LOGE("hyos: plti_init failed");
  }

  if (!hooked) {
    LOGW("hyos: PLT setcontext missed, trying inline");
    hooked = install_inline_setcontext_hook();
  }

  if (!hooked) {
    uninstall_hooks();
    return false;
  }
  return true;
}

bool zn_hyos_prepare(void) {
#ifndef __LP64__
  return false;
#else
  pthread_mutex_lock(&g_hyos_lock);
  g_spawner_pid = current_raw_pid();
  g_spawner_uid = getuid();
  g_stash_valid = false;
  g_hyos_active = true;
  g_hyos_registration_open = false;
  g_hyos_bridge_ok = false;
  g_hyos_module_count = 0;
  g_hyos_fired = false;
  pthread_mutex_unlock(&g_hyos_lock);

  if (!install_bridge()) {
    pthread_mutex_lock(&g_hyos_lock);
    g_hyos_active = false;
    g_spawner_pid = -1;
    pthread_mutex_unlock(&g_hyos_lock);
    return false;
  }

  pthread_mutex_lock(&g_hyos_lock);
  g_hyos_bridge_ok = true;
  g_hyos_registration_open = true;
  pthread_mutex_unlock(&g_hyos_lock);
  LOGD("hyos: bridge ready");
  return true;
#endif
}

void zn_hyos_finish(void) {
  pthread_mutex_lock(&g_hyos_lock);
  g_hyos_registration_open = false;
  size_t module_count = g_hyos_module_count;
  bool active = g_hyos_active;
  bool bridge_ok = g_hyos_bridge_ok;
  pthread_mutex_unlock(&g_hyos_lock);

  if (!active) return;

  if (module_count == 0 || !bridge_ok) {
    uninstall_hooks();
    pthread_mutex_lock(&g_hyos_lock);
    g_hyos_active = false;
    g_hyos_bridge_ok = false;
    g_hyos_module_count = 0;
    g_spawner_pid = -1;
    pthread_mutex_unlock(&g_hyos_lock);
    LOGD("hyos: no registered modules; torn down");
    return;
  }

  LOGD("hyos: finish with %zu module(s)", module_count);
}

bool zn_hyos_is_active(void) {
  pthread_mutex_lock(&g_hyos_lock);
  bool active = g_hyos_active && g_hyos_bridge_ok;
  pthread_mutex_unlock(&g_hyos_lock);
  return active;
}

const struct ZygiskNextRuntime *zn_hyos_get_runtime(void) {
  if (!zn_hyos_is_active()) return NULL;
  return &g_hyos_runtime;
}
