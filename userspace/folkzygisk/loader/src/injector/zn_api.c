#include <dlfcn.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef PATH_MAX
#include <linux/limits.h>
#endif

#include "daemon.h"
#include "dobby.h"
#include "elf_util.h"
#include "logging.h"
#include "plti.h"
#include "zn_api.h"
#include "zn_hyos.h"
#include "zygisk_next_api.h"

#define MAX_LOADED_ZN_MODULES 64

struct loaded_zn_module {
  void *dl_handle;
  size_t daemon_index;
  int broker_fd;
};

static struct loaded_zn_module g_loaded_modules[MAX_LOADED_ZN_MODULES];
static size_t g_loaded_count = 0;
static pthread_mutex_t g_loaded_lock = PTHREAD_MUTEX_INITIALIZER;

static pthread_mutex_t g_plt_lock = PTHREAD_MUTEX_INITIALIZER;
static struct plti g_zn_plti;
static bool g_zn_plti_ready = false;

struct phdr_find_ctx {
  uintptr_t base;
  uintptr_t ehdr_addr;
  const char *name;
  bool found;
};

static int phdr_find_by_base(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  struct phdr_find_ctx *ctx = (struct phdr_find_ctx *)data;
  if (!info) return 0;

  uintptr_t ehdr_addr = elf_phdr_ehdr_addr(info);
  if ((uintptr_t)info->dlpi_addr == ctx->base || ehdr_addr == ctx->base) {
    ctx->name = info->dlpi_name;
    ctx->ehdr_addr = ehdr_addr;
    ctx->found = true;
    return 1;
  }
  return 0;
}

#define MAX_PLT_RECS 64

struct plt_rec {
  char *lib_name;
  char *symbol;
  void *backup;
};

static struct plt_rec g_plt_recs[MAX_PLT_RECS];
static size_t g_plt_rec_count = 0;

static void plt_rec_forget(size_t idx) {
  if (idx >= g_plt_rec_count) return;
  free(g_plt_recs[idx].lib_name);
  free(g_plt_recs[idx].symbol);
  g_plt_recs[idx] = g_plt_recs[g_plt_rec_count - 1];
  memset(&g_plt_recs[g_plt_rec_count - 1], 0, sizeof(g_plt_recs[0]));
  g_plt_rec_count--;
}

static bool plt_rec_remember(const char *lib_name, const char *symbol, void *backup) {
  if (g_plt_rec_count >= MAX_PLT_RECS || !lib_name || !symbol || !backup) return false;
  char *lib_dup = strdup(lib_name);
  char *sym_dup = strdup(symbol);
  if (!lib_dup || !sym_dup) {
    free(lib_dup);
    free(sym_dup);
    return false;
  }
  g_plt_recs[g_plt_rec_count].lib_name = lib_dup;
  g_plt_recs[g_plt_rec_count].symbol = sym_dup;
  g_plt_recs[g_plt_rec_count].backup = backup;
  g_plt_rec_count++;
  return true;
}

static int zn_plt_hook(void *base_addr, const char *symbol, void *hook_handler, void **original) {
  if (!base_addr || !symbol || !hook_handler) return ZN_FAILED;

  pthread_mutex_lock(&g_plt_lock);
  if (!g_zn_plti_ready) {
    if (!plti_init(&g_zn_plti)) {
      pthread_mutex_unlock(&g_plt_lock);
      return ZN_FAILED;
    }
    g_zn_plti_ready = true;
  }

  struct phdr_find_ctx find = {
    .base = (uintptr_t)base_addr,
    .ehdr_addr = 0,
    .name = NULL,
    .found = false,
  };
  dl_iterate_phdr(phdr_find_by_base, &find);
  if (!find.found) {
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  const char *lib_name = find.name;
  char fallback_name[64];
  if (!lib_name || lib_name[0] == '\0') {
    snprintf(fallback_name, sizeof(fallback_name), "base_%p", base_addr);
    lib_name = fallback_name;
  }

  for (size_t i = 0; i < g_plt_rec_count; i++) {
    if (g_plt_recs[i].backup != hook_handler) continue;
    if (strcmp(g_plt_recs[i].symbol, symbol) != 0) continue;
    void *orig = g_plt_recs[i].backup;
    bool ok = plti_remove_hook(&g_zn_plti, g_plt_recs[i].lib_name, symbol, &orig);
    if (ok) {
      if (original) *original = orig;
      plt_rec_forget(i);
    }
    pthread_mutex_unlock(&g_plt_lock);
    return ok ? ZN_SUCCESS : ZN_FAILED;
  }

  if (!plti_add_manual_lib(&g_zn_plti, lib_name, find.ehdr_addr)) {
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  void *backup = NULL;
  bool ok = plti_add_hook(&g_zn_plti, lib_name, symbol, hook_handler, &backup);
  if (ok) {
    if (original) *original = backup;
    if (backup) plt_rec_remember(lib_name, symbol, backup);
  }

  pthread_mutex_unlock(&g_plt_lock);
  return ok ? ZN_SUCCESS : ZN_FAILED;
}

#define MAX_INLINE_HOOKS 64

static pthread_mutex_t g_inline_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_inline_targets[MAX_INLINE_HOOKS];
static size_t g_inline_count = 0;

static bool inline_target_tracked(void *target) {
  for (size_t i = 0; i < g_inline_count; i++) {
    if (g_inline_targets[i] == target) return true;
  }
  return false;
}

static bool inline_track_target(void *target) {
  if (g_inline_count >= MAX_INLINE_HOOKS) return false;
  g_inline_targets[g_inline_count++] = target;
  return true;
}

static void inline_untrack_target(void *target) {
  for (size_t i = 0; i < g_inline_count; i++) {
    if (g_inline_targets[i] != target) continue;
    g_inline_targets[i] = g_inline_targets[g_inline_count - 1];
    g_inline_count--;
    return;
  }
}

static int zn_inline_hook(void *target, void *addr, void **original) {
  if (!target || !addr) return ZN_FAILED;

  pthread_mutex_lock(&g_inline_lock);
  if (inline_target_tracked(target)) {
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }
  if (!inline_track_target(target)) {
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }

  int rc = DobbyHook(target, addr, original);
  if (rc != 0) {
    inline_untrack_target(target);
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }

  pthread_mutex_unlock(&g_inline_lock);
  return ZN_SUCCESS;
}

static int zn_inline_unhook(void *target) {
  if (!target) return ZN_FAILED;

  pthread_mutex_lock(&g_inline_lock);
  if (!inline_target_tracked(target)) {
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }

  int rc = DobbyDestroy(target);
  if (rc == 0) {
    inline_untrack_target(target);
  }
  pthread_mutex_unlock(&g_inline_lock);
  return rc == 0 ? ZN_SUCCESS : ZN_FAILED;
}

struct ZnSymbolResolver {
  ElfImg *img;
};

static struct ZnSymbolResolver *zn_new_symbol_resolver(const char *path, void *base_addr) {
  if (!path || path[0] == '\0') return NULL;

  ElfImg *img = ElfImg_create(path, base_addr);
  if (!img) return NULL;

  struct ZnSymbolResolver *resolver = calloc(1, sizeof(struct ZnSymbolResolver));
  if (!resolver) {
    ElfImg_destroy(img);
    return NULL;
  }
  resolver->img = img;
  return resolver;
}

static void zn_free_symbol_resolver(struct ZnSymbolResolver *resolver) {
  if (!resolver) return;
  if (resolver->img) ElfImg_destroy(resolver->img);
  free(resolver);
}

static void *zn_get_base_address(struct ZnSymbolResolver *resolver) {
  if (!resolver || !resolver->img) return NULL;
  return resolver->img->base;
}

static void *zn_symbol_lookup(struct ZnSymbolResolver *resolver, const char *name,
                              bool prefix, size_t *size) {
  if (!resolver || !resolver->img || !name) {
    if (size) *size = 0;
    return NULL;
  }

  void *addr = NULL;
  size_t sym_size = 0;
  if (!getSymbInfo(resolver->img, name, prefix, &addr, &sym_size)) {
    if (size) *size = 0;
    return NULL;
  }
  if (size) *size = sym_size;
  return addr;
}

static void zn_for_each_symbols(struct ZnSymbolResolver *resolver,
                                bool (*callback)(const char *name, void *addr, size_t size, void *data),
                                void *data) {
  if (!resolver || !resolver->img || !callback) return;
  forEachSymb(resolver->img, callback, data);
}

static int zn_connect_companion(void *handle) {
  if (!handle) return -1;

  size_t daemon_index = 0;
  int broker_fd = -1;
  bool found = false;

  pthread_mutex_lock(&g_loaded_lock);
  for (size_t i = 0; i < g_loaded_count; i++) {
    if (g_loaded_modules[i].dl_handle == handle) {
      daemon_index = g_loaded_modules[i].daemon_index;
      broker_fd = g_loaded_modules[i].broker_fd;
      found = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_loaded_lock);

  if (!found) return -1;

  if (broker_fd >= 0) {
    int fd = rezygiskd_connect_zn_via_broker(broker_fd);
    if (fd >= 0) return fd;
    if (zn_hyos_in_child()) return -1;
  }
  return rezygiskd_connect_zn_companion(daemon_index);
}

static const struct ZygiskNextAPI g_zn_api = {
  .pltHook = zn_plt_hook,
  .inlineHook = zn_inline_hook,
  .inlineUnhook = zn_inline_unhook,
  .newSymbolResolver = zn_new_symbol_resolver,
  .freeSymbolResolver = zn_free_symbol_resolver,
  .getBaseAddress = zn_get_base_address,
  .symbolLookup = zn_symbol_lookup,
  .forEachSymbols = zn_for_each_symbols,
  .connectCompanion = zn_connect_companion,
  .getRuntime = zn_hyos_get_runtime,
};

static const struct ZygiskNextAPI *api_for_version(int version) {
  static struct ZygiskNextAPI api_v3;
  static bool api_v3_ready = false;
  if (version >= 4) return &g_zn_api;
  if (!api_v3_ready) {
    api_v3 = g_zn_api;
    api_v3.getRuntime = NULL;
    api_v3_ready = true;
  }
  return &api_v3;
}

void zn_entry(void) {
  char program[PATH_MAX];
  ssize_t n = readlink("/proc/self/exe", program, sizeof(program) - 1);
  if (n <= 0) {
    LOGE("zn: readlink /proc/self/exe failed");
    return;
  }
  program[n] = '\0';

  char resolved_program[PATH_MAX];
  const char *prog = program;
  if (realpath(program, resolved_program)) {
    prog = resolved_program;
  }

  if (strcmp(prog, "/system_ext/bin/hyos_spawner") == 0) {
    zn_hyos_init();
  }

  struct zn_modules_list list = { 0 };
  if (!rezygiskd_read_zn_modules(prog, &list)) {
    LOGE("zn: failed to query modules for %s", prog);
    return;
  }

  LOGI("zn: %s matched %zu module(s)", prog, list.count);

  for (size_t i = 0; i < list.count; i++) {
    const char *lib_path = list.entries[i].lib_path;

    pthread_mutex_lock(&g_loaded_lock);
    bool full = g_loaded_count >= MAX_LOADED_ZN_MODULES;
    pthread_mutex_unlock(&g_loaded_lock);
    if (full) {
      LOGE("zn: module table full, skipping %s", lib_path);
      continue;
    }

    void *handle = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
      LOGE("zn: dlopen %s failed: %s", lib_path, dlerror());
      continue;
    }

    struct ZygiskNextModule *mod = (struct ZygiskNextModule *)dlsym(handle, "zn_module");
    if (!mod) {
      LOGE("zn: missing zn_module in %s", lib_path);
      dlclose(handle);
      continue;
    }

    if (mod->target_api_version < 1 || mod->target_api_version > ZYGISK_NEXT_API_VERSION) {
      LOGE("zn: unsupported api version %d in %s", mod->target_api_version, lib_path);
      dlclose(handle);
      continue;
    }

    int broker_fd = -1;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) == 0) {
      if (rezygiskd_register_zn_broker(list.entries[i].index, sv[1])) {
        broker_fd = sv[0];
        close(sv[1]);
      } else {
        close(sv[0]);
        close(sv[1]);
        LOGW("zn: broker register failed for %s", lib_path);
      }
    } else {
      PLOGE("zn: socketpair for broker");
    }

    bool registered = false;
    pthread_mutex_lock(&g_loaded_lock);
    if (g_loaded_count < MAX_LOADED_ZN_MODULES) {
      g_loaded_modules[g_loaded_count].dl_handle = handle;
      g_loaded_modules[g_loaded_count].daemon_index = list.entries[i].index;
      g_loaded_modules[g_loaded_count].broker_fd = broker_fd;
      g_loaded_count++;
      registered = true;
    }
    pthread_mutex_unlock(&g_loaded_lock);

    if (!registered) {
      LOGE("zn: module table full after dlopen, skipping %s", lib_path);
      if (broker_fd >= 0) close(broker_fd);
      dlclose(handle);
      continue;
    }

    if (mod->onModuleLoaded) {
      LOGI("zn: calling onModuleLoaded for %s", lib_path);
      mod->onModuleLoaded(handle, api_for_version(mod->target_api_version));
    }
  }

  free_zn_modules(&list);

  if (zn_hyos_is_active()) {
    zn_hyos_install_hooks();
  }
}
