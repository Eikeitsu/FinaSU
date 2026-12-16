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
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <android/dlext.h>

#ifndef PATH_MAX
#include <linux/limits.h>
#endif

#ifndef NAME_MAX
#define NAME_MAX 255
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#include "daemon.h"
#include "dobby.h"
#include "elf_util.h"
#include "logging.h"
#include "plti.h"
#include "zn_api.h"
#include "zn_hyos.h"
#include "zygisk_next_api.h"

struct loaded_zn_module {
  void *dl_handle;
  size_t daemon_index;
  int broker_fd;
  char *mod_name;
  bool has_companion;
};

static struct loaded_zn_module *g_loaded_modules = NULL;
static size_t g_loaded_count = 0;
static size_t g_loaded_cap = 0;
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

struct plt_rec {
  uintptr_t base;
  char *lib_name;
  char *symbol;
  void *handler;
  void *original;
};

static struct plt_rec *g_plt_recs = NULL;
static size_t g_plt_rec_count = 0;
static size_t g_plt_rec_cap = 0;

static void plt_rec_forget(size_t idx) {
  if (idx >= g_plt_rec_count) return;
  free(g_plt_recs[idx].lib_name);
  free(g_plt_recs[idx].symbol);
  g_plt_recs[idx] = g_plt_recs[g_plt_rec_count - 1];
  memset(&g_plt_recs[g_plt_rec_count - 1], 0, sizeof(g_plt_recs[0]));
  g_plt_rec_count--;
}

static bool plt_rec_remember(uintptr_t base, const char *lib_name, const char *symbol,
                             void *handler, void *original) {
  if (!lib_name || !symbol || !handler || !original) return false;
  if (g_plt_rec_count == g_plt_rec_cap) {
    size_t ncap = g_plt_rec_cap ? g_plt_rec_cap * 2 : 16;
    struct plt_rec *grown = realloc(g_plt_recs, ncap * sizeof(*grown));
    if (!grown) return false;
    g_plt_recs = grown;
    g_plt_rec_cap = ncap;
  }
  char *lib_dup = strdup(lib_name);
  char *sym_dup = strdup(symbol);
  if (!lib_dup || !sym_dup) {
    free(lib_dup);
    free(sym_dup);
    return false;
  }
  g_plt_recs[g_plt_rec_count].base = base;
  g_plt_recs[g_plt_rec_count].lib_name = lib_dup;
  g_plt_recs[g_plt_rec_count].symbol = sym_dup;
  g_plt_recs[g_plt_rec_count].handler = handler;
  g_plt_recs[g_plt_rec_count].original = original;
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

  uintptr_t base = (uintptr_t)base_addr;

  for (size_t i = 0; i < g_plt_rec_count; i++) {
    if (g_plt_recs[i].base != base) continue;
    if (strcmp(g_plt_recs[i].symbol, symbol) != 0) continue;

    if (g_plt_recs[i].handler == hook_handler) {
      if (original) *original = g_plt_recs[i].original;
      pthread_mutex_unlock(&g_plt_lock);
      return ZN_SUCCESS;
    }

    if (hook_handler == g_plt_recs[i].original) {
      void *saved = g_plt_recs[i].original;
      bool ok = plti_remove_hook(&g_zn_plti, g_plt_recs[i].lib_name, symbol, &saved);
      if (ok) {
        if (original) *original = saved;
        plt_rec_forget(i);
      }
      pthread_mutex_unlock(&g_plt_lock);
      return ok ? ZN_SUCCESS : ZN_FAILED;
    }

    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  if (!plti_add_manual_lib(&g_zn_plti, lib_name, find.ehdr_addr)) {
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  if (plti_count_plt_slots(&g_zn_plti, lib_name, symbol) != 1) {
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  void *backup = NULL;
  bool ok = plti_add_hook(&g_zn_plti, lib_name, symbol, hook_handler, &backup);
  if (!ok || !backup) {
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  if (!plt_rec_remember(base, lib_name, symbol, hook_handler, backup)) {
    plti_remove_hook(&g_zn_plti, lib_name, symbol, &backup);
    pthread_mutex_unlock(&g_plt_lock);
    return ZN_FAILED;
  }

  if (original) *original = backup;
  pthread_mutex_unlock(&g_plt_lock);
  return ZN_SUCCESS;
}

static void **g_inline_targets = NULL;
static size_t g_inline_count = 0;
static size_t g_inline_cap = 0;
static pthread_mutex_t g_inline_lock = PTHREAD_MUTEX_INITIALIZER;

static bool process_is_single_threaded(void) {
  FILE *fp = fopen("/proc/self/status", "r");
  if (!fp) return false;
  char line[256];
  bool single = false;
  while (fgets(line, sizeof(line), fp)) {
    if (strncmp(line, "Threads:", 8) != 0) continue;
    int threads = 0;
    if (sscanf(line + 8, "%d", &threads) == 1) single = (threads == 1);
    break;
  }
  fclose(fp);
  return single;
}

static bool inline_target_tracked(void *target) {
  for (size_t i = 0; i < g_inline_count; i++) {
    if (g_inline_targets[i] == target) return true;
  }
  return false;
}

static bool inline_track_target(void *target) {
  if (g_inline_count == g_inline_cap) {
    size_t ncap = g_inline_cap ? g_inline_cap * 2 : 16;
    void **grown = realloc(g_inline_targets, ncap * sizeof(*grown));
    if (!grown) return false;
    g_inline_targets = grown;
    g_inline_cap = ncap;
  }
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
  if (!process_is_single_threaded()) return ZN_FAILED;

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
  if (!process_is_single_threaded()) return ZN_FAILED;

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
  bool has_companion = false;
  bool found = false;

  pthread_mutex_lock(&g_loaded_lock);
  for (size_t i = 0; i < g_loaded_count; i++) {
    if (g_loaded_modules[i].dl_handle == handle) {
      daemon_index = g_loaded_modules[i].daemon_index;
      broker_fd = g_loaded_modules[i].broker_fd;
      has_companion = g_loaded_modules[i].has_companion;
      found = true;
      break;
    }
  }
  pthread_mutex_unlock(&g_loaded_lock);

  if (!found || !has_companion) return -1;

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

static bool module_id_already_loaded(const char *mod_name) {
  if (!mod_name || mod_name[0] == '\0') return false;
  for (size_t i = 0; i < g_loaded_count; i++) {
    if (g_loaded_modules[i].mod_name &&
        strcmp(g_loaded_modules[i].mod_name, mod_name) == 0) {
      return true;
    }
  }
  return false;
}

static bool register_loaded_module(void *handle, size_t index, int broker_fd,
                                   const char *mod_name, bool has_companion) {
  if (g_loaded_count == g_loaded_cap) {
    size_t ncap = g_loaded_cap ? g_loaded_cap * 2 : 8;
    struct loaded_zn_module *grown = realloc(g_loaded_modules, ncap * sizeof(*grown));
    if (!grown) return false;
    g_loaded_modules = grown;
    g_loaded_cap = ncap;
  }

  char *name_dup = mod_name ? strdup(mod_name) : NULL;
  if (mod_name && !name_dup) return false;

  g_loaded_modules[g_loaded_count].dl_handle = handle;
  g_loaded_modules[g_loaded_count].daemon_index = index;
  g_loaded_modules[g_loaded_count].broker_fd = broker_fd;
  g_loaded_modules[g_loaded_count].mod_name = name_dup;
  g_loaded_modules[g_loaded_count].has_companion = has_companion;
  g_loaded_count++;
  return true;
}

static void report_result(size_t index, enum zn_inject_state state) {
  if (!rezygiskd_report_zn_inject(index, state)) {
    LOGW("zn: failed to report inject result for index %zu", index);
  }
}

static const char *path_basename(const char *path) {
  if (!path || path[0] == '\0') return "lib.so";
  const char *slash = strrchr(path, '/');
  const char *base = slash ? slash + 1 : path;
  return base[0] ? base : "lib.so";
}

static bool generic_so_name(const char *base) {
  return strcmp(base, "arm64-v8a.so") == 0 || strcmp(base, "armeabi-v7a.so") == 0 ||
         strcmp(base, "x86.so") == 0 || strcmp(base, "x86_64.so") == 0 ||
         strcmp(base, "zygisk.so") == 0 || strcmp(base, "lib.so") == 0;
}

static bool generic_dir_name(const char *name) {
  return strcmp(name, "zygisk") == 0 || strcmp(name, "lib") == 0 ||
         strcmp(name, "lib64") == 0 || strcmp(name, "bin") == 0 ||
         strcmp(name, "arm64-v8a") == 0 || strcmp(name, "armeabi-v7a") == 0;
}

static void library_load_name(const char *lib_path, char *out, size_t out_size) {
  const char *base = path_basename(lib_path);
  if (!lib_path || !generic_so_name(base)) {
    snprintf(out, out_size, "%s", base);
    return;
  }

  char tmp[PATH_MAX];
  snprintf(tmp, sizeof(tmp), "%s", lib_path);
  char *slash = strrchr(tmp, '/');
  if (!slash) {
    snprintf(out, out_size, "%s", base);
    return;
  }
  *slash = '\0';

  const char *dir = "lib";
  for (int i = 0; i < 4; i++) {
    char *sep = strrchr(tmp, '/');
    const char *part = sep ? sep + 1 : tmp;
    if (part[0] != '\0' && !generic_dir_name(part)) {
      dir = part;
      break;
    }
    if (!sep) break;
    *sep = '\0';
  }
  snprintf(out, out_size, "%s.so", dir);
}

static int zn_memfd_from_fd(int src_fd, const char *name) {
  if (src_fd < 0) return -1;

  int memfd = (int)syscall(__NR_memfd_create, name && name[0] ? name : "lib.so", MFD_CLOEXEC);
  if (memfd < 0) {
    PLOGE("zn: memfd_create");
    return -1;
  }

  if (lseek(src_fd, 0, SEEK_SET) < 0) {
    PLOGE("zn: lseek library fd");
    close(memfd);
    return -1;
  }

  char buf[16384];
  for (;;) {
    ssize_t n = read(src_fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      PLOGE("zn: read library fd");
      close(memfd);
      return -1;
    }
    if (n == 0) break;

    size_t off = 0;
    while (off < (size_t)n) {
      ssize_t w = write(memfd, buf + off, (size_t)n - off);
      if (w < 0) {
        if (errno == EINTR) continue;
        PLOGE("zn: write memfd");
        close(memfd);
        return -1;
      }
      off += (size_t)w;
    }
  }

  if (lseek(memfd, 0, SEEK_SET) < 0) {
    PLOGE("zn: lseek memfd");
    close(memfd);
    return -1;
  }
  return memfd;
}

static void *zn_dlopen_library(int lib_fd, const char *lib_path, size_t daemon_index) {
  (void)daemon_index;
  char base[NAME_MAX];
  library_load_name(lib_path, base, sizeof(base));
  if (lib_fd >= 0) {
    int load_fd = zn_memfd_from_fd(lib_fd, base);
    if (load_fd >= 0) {
      int linker_fd = fcntl(load_fd, F_DUPFD_CLOEXEC, 0);
      if (linker_fd >= 0) {
        android_dlextinfo info = {
          .flags = ANDROID_DLEXT_USE_LIBRARY_FD,
          .library_fd = linker_fd,
        };
        void *handle = android_dlopen_ext(base, RTLD_NOW | RTLD_LOCAL, &info);
        if (handle) {
          close(load_fd);
          return handle;
        }
        LOGW("zn: android_dlopen_ext(memfd) failed: %s", dlerror());
      }
      close(load_fd);
    }

    char fd_path[64];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", lib_fd);
    void *handle = dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
    if (handle) return handle;
    LOGW("zn: dlopen(fd) failed: %s", dlerror());
  }

  if (lib_path && lib_path[0] != '\0') {
    void *handle = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (handle) return handle;
    LOGE("zn: dlopen(%s) failed: %s", base, dlerror());
  }
  return NULL;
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

  bool hyos = (strcmp(prog, "/system_ext/bin/hyos_spawner") == 0);
  if (hyos) {
    zn_hyos_prepare();
  }

  struct zn_modules_list list = { 0 };
  if (!rezygiskd_read_zn_modules(prog, &list)) {
    LOGE("zn: failed to query modules for %s", prog);
    if (hyos) zn_hyos_finish();
    return;
  }

  LOGD("zn: %s matched %zu module(s)", prog, list.count);

  for (size_t i = 0; i < list.count; i++) {
    const char *lib_path = list.entries[i].lib_path;
    const char *mod_name = list.entries[i].mod_name;
    size_t daemon_index = list.entries[i].index;
    bool has_companion = list.entries[i].has_companion;
    int lib_fd = list.entries[i].lib_fd;

    pthread_mutex_lock(&g_loaded_lock);
    bool already = module_id_already_loaded(mod_name);
    pthread_mutex_unlock(&g_loaded_lock);
    if (already) {
      LOGD("zn: module id %s already loaded, skipping",
           mod_name ? mod_name : "?");
      report_result(daemon_index, ZN_INJECT_OK);
      continue;
    }

    void *handle = zn_dlopen_library(lib_fd, lib_path, daemon_index);
    if (lib_fd >= 0) {
      close(lib_fd);
      list.entries[i].lib_fd = -1;
    }
    if (!handle) {
      report_result(daemon_index, ZN_INJECT_FAILED);
      continue;
    }

    struct ZygiskNextModule *mod = (struct ZygiskNextModule *)dlsym(handle, "zn_module");
    if (!mod || mod->target_api_version < 3 ||
        mod->target_api_version > ZYGISK_NEXT_API_VERSION) {
      LOGE("zn: invalid zn_module in %s (api=%d)",
           mod_name ? mod_name : "?",
           mod ? mod->target_api_version : -1);
      dlclose(handle);
      report_result(daemon_index, ZN_INJECT_FAILED);
      continue;
    }

    int broker_fd = -1;
    if (has_companion) {
      int sv[2] = { -1, -1 };
      if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) == 0) {
        if (rezygiskd_register_zn_broker(daemon_index, sv[1])) {
          broker_fd = sv[0];
          close(sv[1]);
        } else {
          close(sv[0]);
          close(sv[1]);
          LOGW("zn: broker register failed for %s",
               mod_name ? mod_name : "?");
        }
      } else {
        PLOGE("zn: socketpair for broker");
      }
    }

    bool registered = false;
    pthread_mutex_lock(&g_loaded_lock);
    if (!module_id_already_loaded(mod_name)) {
      registered = register_loaded_module(handle, daemon_index, broker_fd, mod_name,
                                          has_companion);
    }
    pthread_mutex_unlock(&g_loaded_lock);

    if (!registered) {
      LOGE("zn: failed to register loaded module %s",
           mod_name ? mod_name : "?");
      if (broker_fd >= 0) close(broker_fd);
      dlclose(handle);
      report_result(daemon_index, ZN_INJECT_FAILED);
      continue;
    }

    if (mod->onModuleLoaded) {
      LOGD("zn: calling onModuleLoaded for %s", mod_name ? mod_name : "?");
      mod->onModuleLoaded(handle, api_for_version(mod->target_api_version));
    }

    report_result(daemon_index, ZN_INJECT_OK);
  }

  free_zn_modules(&list);

  if (hyos) {
    zn_hyos_finish();
  }
}
