#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
#include "folkzygisk_paths.h"
#include "logging.h"
#include "plti.h"
#include "zn_api.h"
#include "zn_hyperos.h"
#include "zn_manifest.h"
#include "zygisk_next_api.h"

struct loaded_zn_module {
  void *dl_handle;
  size_t daemon_index;
  int broker_fd;
  char *lib_path;
  bool has_companion;
};

static struct loaded_zn_module *g_loaded_modules = NULL;
static size_t g_loaded_count = 0;
static size_t g_loaded_cap = 0;
static pthread_mutex_t g_loaded_lock = PTHREAD_MUTEX_INITIALIZER;

static pthread_mutex_t g_plt_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_inline_lock = PTHREAD_MUTEX_INITIALIZER;

static void zn_atfork_child(void) {
  pthread_mutex_init(&g_loaded_lock, NULL);
  pthread_mutex_init(&g_plt_lock, NULL);
  pthread_mutex_init(&g_inline_lock, NULL);
}

typedef int (*atfork_register_fn)(void (*)(void), void (*)(void), void (*)(void));
typedef int (*legacy_atfork_register_fn)(void (*)(void), void (*)(void), void (*)(void), void *);

static void zn_register_atfork(void) {
  atfork_register_fn direct = (atfork_register_fn)dlsym(RTLD_DEFAULT, "pthread_atfork");
  if (direct != NULL && direct(NULL, NULL, zn_atfork_child) == 0) return;

  legacy_atfork_register_fn legacy = (legacy_atfork_register_fn)dlsym(RTLD_DEFAULT, "__register_atfork");
  if (legacy != NULL && legacy(NULL, NULL, zn_atfork_child, NULL) == 0) return;

  LOGW("zn: cannot register fork handler; API locks are not reset in forked children");
}

struct plt_node {
  void *handler;
  void *original;
  void **cell;
};

struct plt_chain {
  uintptr_t ehdr_addr;
  char lib_key[48];
  char *symbol;
  struct plt_node *nodes;
  size_t count;
  size_t cap;
};

static struct plti g_zn_plti;
static bool g_zn_plti_ready = false;
static struct plt_chain *g_chains = NULL;
static size_t g_chain_count = 0;
static size_t g_chain_cap = 0;

struct phdr_find_ctx {
  uintptr_t base;
  uintptr_t ehdr_addr;
  bool found;
};

static int phdr_find_by_base(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  struct phdr_find_ctx *ctx = (struct phdr_find_ctx *)data;
  if (!info) return 0;

  uintptr_t ehdr_addr = elf_phdr_ehdr_addr(info);
  if ((uintptr_t)info->dlpi_addr == ctx->base || ehdr_addr == ctx->base) {
    ctx->ehdr_addr = ehdr_addr;
    ctx->found = true;
    return 1;
  }
  return 0;
}

static void format_plt_lib_key(uintptr_t ehdr_addr, char *out, size_t out_size) {
  snprintf(out, out_size, "ehdr:0x%" PRIxPTR ";", ehdr_addr);
}

static bool ensure_plti_ready(void) {
  if (g_zn_plti_ready) return true;
  if (!plti_init(&g_zn_plti)) return false;
  g_zn_plti_ready = true;
  return true;
}

static struct plt_chain *find_chain(uintptr_t ehdr_addr, const char *symbol) {
  for (size_t i = 0; i < g_chain_count; i++) {
    if (g_chains[i].ehdr_addr == ehdr_addr && strcmp(g_chains[i].symbol, symbol) == 0) {
      return &g_chains[i];
    }
  }
  return NULL;
}

static struct plt_chain *chain_create(uintptr_t ehdr_addr, const char *lib_key, const char *symbol) {
  if (g_chain_count == g_chain_cap) {
    size_t ncap = g_chain_cap ? g_chain_cap * 2 : 8;
    struct plt_chain *grown = realloc(g_chains, ncap * sizeof(*grown));
    if (!grown) return NULL;
    g_chains = grown;
    g_chain_cap = ncap;
  }

  struct plt_chain *chain = &g_chains[g_chain_count];
  memset(chain, 0, sizeof(*chain));
  chain->ehdr_addr = ehdr_addr;
  snprintf(chain->lib_key, sizeof(chain->lib_key), "%s", lib_key);
  chain->symbol = strdup(symbol);
  if (!chain->symbol) return NULL;

  g_chain_count++;
  return chain;
}

static void chain_destroy(struct plt_chain *chain) {
  size_t idx = (size_t)(chain - g_chains);

  free(chain->nodes);
  free(chain->symbol);

  if (idx != g_chain_count - 1) g_chains[idx] = g_chains[g_chain_count - 1];
  g_chain_count--;
}

static bool chain_push_node(struct plt_chain *chain, void *handler, void *original, void **cell) {
  if (chain->count == chain->cap) {
    size_t ncap = chain->cap ? chain->cap * 2 : 4;
    struct plt_node *grown = realloc(chain->nodes, ncap * sizeof(*grown));
    if (!grown) return false;
    chain->nodes = grown;
    chain->cap = ncap;
  }

  chain->nodes[chain->count].handler = handler;
  chain->nodes[chain->count].original = original;
  chain->nodes[chain->count].cell = cell;
  chain->count++;
  return true;
}

static bool plt_set_slot(const struct plt_chain *chain, void *value, void **previous) {
  void *backup = NULL;

  if (!plti_add_hook(&g_zn_plti, chain->lib_key, chain->symbol, value, &backup)) return false;
  if (previous) *previous = backup;
  return true;
}

static bool plt_hook_locked(uintptr_t ehdr_addr, const char *symbol, void *handler,
                            void **original_out, bool strict) {
  char lib_key[48];
  void *backup = NULL;

  format_plt_lib_key(ehdr_addr, lib_key, sizeof(lib_key));
  if (!ensure_plti_ready()) return false;

  struct plt_chain *chain = find_chain(ehdr_addr, symbol);
  if (chain) {
    for (size_t i = 0; i < chain->count; i++) {
      if (chain->nodes[i].handler != handler) continue;

      if (original_out) *original_out = chain->nodes[i].original;
      return true;
    }

    void *top_handler = chain->nodes[chain->count - 1].handler;
    if (!plt_set_slot(chain, handler, &backup)) return false;
    if (backup != top_handler) {
      LOGW("zn: plt slot of %s changed behind the chain", symbol);
    }
    if (!chain_push_node(chain, handler, backup, original_out)) {
      plt_set_slot(chain, top_handler, NULL);
      return false;
    }

    if (original_out) *original_out = backup;
    return true;
  }

  if (!plti_add_manual_lib(&g_zn_plti, lib_key, ehdr_addr)) return false;

  size_t slots = plti_count_plt_slots(&g_zn_plti, lib_key, symbol);
  if (slots == 0 || (strict && slots != 1)) return false;

  chain = chain_create(ehdr_addr, lib_key, symbol);
  if (!chain) return false;

  if (!plt_set_slot(chain, handler, &backup) || !backup) {
    chain_destroy(chain);
    return false;
  }

  if (!chain_push_node(chain, handler, backup, original_out)) {
    void *real = backup;
    plti_remove_hook(&g_zn_plti, chain->lib_key, chain->symbol, &real);
    chain_destroy(chain);
    return false;
  }

  if (original_out) *original_out = backup;
  return true;
}

static bool plt_unhook_node_locked(struct plt_chain *chain, size_t idx) {
  struct plt_node node = chain->nodes[idx];

  if (chain->count == 1) {
    void *real = node.original;
    if (!plti_remove_hook(&g_zn_plti, chain->lib_key, chain->symbol, &real)) return false;
    chain_destroy(chain);
    return true;
  }

  if (idx == chain->count - 1) {
    if (!plt_set_slot(chain, chain->nodes[idx - 1].handler, NULL)) return false;
  } else {
    struct plt_node *above = &chain->nodes[idx + 1];
    if (!above->cell) return false;

    above->original = node.original;
    __atomic_store_n(above->cell, node.original, __ATOMIC_RELEASE);
  }

  memmove(&chain->nodes[idx], &chain->nodes[idx + 1], (chain->count - idx - 1) * sizeof(chain->nodes[0]));
  chain->count--;
  return true;
}

static int zn_plt_hook(void *base_addr, const char *symbol, void *hook_handler, void **original) {
  if (!base_addr || !symbol || !symbol[0] || !hook_handler) return ZN_FAILED;

  struct phdr_find_ctx find = {
    .base = (uintptr_t)base_addr,
    .ehdr_addr = 0,
    .found = false,
  };
  dl_iterate_phdr(phdr_find_by_base, &find);
  if (!find.found || !find.ehdr_addr) return ZN_FAILED;

  bool ok = false;

  pthread_mutex_lock(&g_plt_lock);
  struct plt_chain *chain = find_chain(find.ehdr_addr, symbol);
  size_t unhook_idx = SIZE_MAX;
  if (chain) {
    for (size_t i = 0; i < chain->count; i++) {
      if (chain->nodes[i].original == hook_handler) {
        unhook_idx = i;
        break;
      }
    }
  }

  if (unhook_idx != SIZE_MAX) {
    ok = plt_unhook_node_locked(chain, unhook_idx);
  } else {
    ok = plt_hook_locked(find.ehdr_addr, symbol, hook_handler, original, true);
  }
  pthread_mutex_unlock(&g_plt_lock);

  return ok ? ZN_SUCCESS : ZN_FAILED;
}

bool zn_plt_host_hook(uintptr_t ehdr_addr, const char *symbol, void *hook_handler, void **original) {
  if (!ehdr_addr || !symbol || !hook_handler || !original) return false;

  pthread_mutex_lock(&g_plt_lock);
  bool ok = plt_hook_locked(ehdr_addr, symbol, hook_handler, original, false);
  pthread_mutex_unlock(&g_plt_lock);

  return ok;
}

bool zn_plt_host_unhook(uintptr_t ehdr_addr, const char *symbol, void *hook_handler) {
  if (!ehdr_addr || !symbol || !hook_handler) return false;

  bool ok = false;

  pthread_mutex_lock(&g_plt_lock);
  if (g_zn_plti_ready) {
    struct plt_chain *chain = find_chain(ehdr_addr, symbol);
    if (chain) {
      for (size_t i = 0; i < chain->count; i++) {
        if (chain->nodes[i].handler != hook_handler) continue;

        ok = plt_unhook_node_locked(chain, i);
        break;
      }
    }
  }
  pthread_mutex_unlock(&g_plt_lock);

  return ok;
}

static void **g_inline_targets = NULL;
static size_t g_inline_count = 0;
static size_t g_inline_cap = 0;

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

  pthread_mutex_lock(&g_inline_lock);
  if (inline_target_tracked(target) || !inline_track_target(target)) {
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }

  int rc = DobbyHook(target, addr, original);
  if (rc != 0) inline_untrack_target(target);
  pthread_mutex_unlock(&g_inline_lock);

  return rc == 0 ? ZN_SUCCESS : ZN_FAILED;
}

static int zn_inline_unhook(void *target) {
  if (!target) return ZN_FAILED;

  pthread_mutex_lock(&g_inline_lock);
  if (!inline_target_tracked(target)) {
    pthread_mutex_unlock(&g_inline_lock);
    return ZN_FAILED;
  }

  int rc = DobbyDestroy(target);
  if (rc == 0) inline_untrack_target(target);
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

    if (zn_hyperos_in_child()) return -1;
  }
  return rezygiskd_connect_zn_companion(daemon_index);
}

static const struct ZygiskNextAPI g_zn_api_v1 = {
  .pltHook = zn_plt_hook,
  .inlineHook = zn_inline_hook,
  .inlineUnhook = zn_inline_unhook,
};

static const struct ZygiskNextAPI g_zn_api_v2 = {
  .pltHook = zn_plt_hook,
  .inlineHook = zn_inline_hook,
  .inlineUnhook = zn_inline_unhook,
  .newSymbolResolver = zn_new_symbol_resolver,
  .freeSymbolResolver = zn_free_symbol_resolver,
  .getBaseAddress = zn_get_base_address,
  .symbolLookup = zn_symbol_lookup,
  .forEachSymbols = zn_for_each_symbols,
};

static const struct ZygiskNextAPI g_zn_api_v3 = {
  .pltHook = zn_plt_hook,
  .inlineHook = zn_inline_hook,
  .inlineUnhook = zn_inline_unhook,
  .newSymbolResolver = zn_new_symbol_resolver,
  .freeSymbolResolver = zn_free_symbol_resolver,
  .getBaseAddress = zn_get_base_address,
  .symbolLookup = zn_symbol_lookup,
  .forEachSymbols = zn_for_each_symbols,
  .connectCompanion = zn_connect_companion,
};

static const struct ZygiskNextAPI g_zn_api_v4 = {
  .pltHook = zn_plt_hook,
  .inlineHook = zn_inline_hook,
  .inlineUnhook = zn_inline_unhook,
  .newSymbolResolver = zn_new_symbol_resolver,
  .freeSymbolResolver = zn_free_symbol_resolver,
  .getBaseAddress = zn_get_base_address,
  .symbolLookup = zn_symbol_lookup,
  .forEachSymbols = zn_for_each_symbols,
  .connectCompanion = zn_connect_companion,
  .getRuntime = zn_hyperos_get_runtime,
};

static const struct ZygiskNextAPI *api_for_version(int version) {
  if (version <= 1) return &g_zn_api_v1;
  if (version == 2) return &g_zn_api_v2;
  if (version == 3) return &g_zn_api_v3;
  return &g_zn_api_v4;
}

static bool library_already_loaded(const char *lib_path) {
  if (!lib_path || lib_path[0] == '\0') return false;

  for (size_t i = 0; i < g_loaded_count; i++) {
    if (g_loaded_modules[i].lib_path && strcmp(g_loaded_modules[i].lib_path, lib_path) == 0) {
      return true;
    }
  }
  return false;
}

static bool register_loaded_module(void *handle, size_t index, int broker_fd,
                                   const char *lib_path, bool has_companion) {
  if (g_loaded_count == g_loaded_cap) {
    size_t ncap = g_loaded_cap ? g_loaded_cap * 2 : 8;
    struct loaded_zn_module *grown = realloc(g_loaded_modules, ncap * sizeof(*grown));
    if (!grown) return false;
    g_loaded_modules = grown;
    g_loaded_cap = ncap;
  }

  char *path_dup = strdup(lib_path ? lib_path : "");
  if (!path_dup) return false;

  g_loaded_modules[g_loaded_count].dl_handle = handle;
  g_loaded_modules[g_loaded_count].daemon_index = index;
  g_loaded_modules[g_loaded_count].broker_fd = broker_fd;
  g_loaded_modules[g_loaded_count].lib_path = path_dup;
  g_loaded_modules[g_loaded_count].has_companion = has_companion;
  g_loaded_count++;
  return true;
}

static void report_result(size_t index, enum zn_inject_state state) {
  if (!rezygiskd_report_zn_inject(index, state)) {
    LOGW("zn: failed to report inject result for index %zu", index);
  }
}

static void zn_load_name(size_t daemon_index, const char *lib_path, char *out, size_t out_size) {
  const char *slash = lib_path ? strrchr(lib_path, '/') : NULL;
  const char *base = slash ? slash + 1 : (lib_path ? lib_path : "");
  char clean[96];
  size_t n = 0;

  for (size_t i = 0; base[i] != '\0' && n + 1 < sizeof(clean); i++) {
    char c = base[i];
    bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-';
    clean[n++] = plain ? c : '_';
  }
  clean[n] = '\0';

  snprintf(out, out_size, "zn%zu_%s", daemon_index, n ? clean : "lib.so");
}

static bool zn_copy_fd_rw(int dst_fd, int src_fd) {
  char buf[16384];
  off_t src_off = 0;

  for (;;) {
    ssize_t n = pread64(src_fd, buf, sizeof(buf), src_off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return true;
    src_off += n;

    size_t off = 0;
    while (off < (size_t)n) {
      ssize_t w = write(dst_fd, buf + off, (size_t)n - off);
      if (w < 0) {
        if (errno == EINTR) continue;
        return false;
      }
      off += (size_t)w;
    }
  }
}

static bool zn_copy_fd(int dst_fd, int src_fd) {
  struct stat st;
  if (fstat(src_fd, &st) != 0) return false;

  off_t off = 0;
  while (off < st.st_size) {
    size_t chunk = (size_t)(st.st_size - off);
    if (chunk > (size_t)1 << 20) chunk = (size_t)1 << 20;

    ssize_t n = sendfile(dst_fd, src_fd, &off, chunk);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (off == 0 && (errno == EINVAL || errno == ENOSYS)) return zn_copy_fd_rw(dst_fd, src_fd);
      return false;
    }
    if (n == 0) break;
  }

  return off == st.st_size;
}

static int zn_memfd_from_fd(int src_fd, const char *name) {
  if (src_fd < 0) return -1;

  int memfd = (int)syscall(__NR_memfd_create, name && name[0] ? name : "lib.so", MFD_CLOEXEC);
  if (memfd < 0) {
    PLOGE("zn: memfd_create");
    return -1;
  }

  if (!zn_copy_fd(memfd, src_fd)) {
    PLOGE("zn: copy library to memfd");
    close(memfd);
    return -1;
  }

  if (lseek(memfd, 0, SEEK_SET) < 0) {
    PLOGE("zn: lseek memfd");
    close(memfd);
    return -1;
  }
  return memfd;
}

static void *zn_dlopen_library(int lib_fd, const char *lib_path, size_t daemon_index) {
  char load_name[NAME_MAX];
  zn_load_name(daemon_index, lib_path, load_name, sizeof(load_name));

  if (lib_fd >= 0) {
    int memfd = zn_memfd_from_fd(lib_fd, load_name);
    if (memfd >= 0) {
      android_dlextinfo info = {
        .flags = ANDROID_DLEXT_USE_LIBRARY_FD,
        .library_fd = memfd,
      };
      void *handle = android_dlopen_ext(load_name, RTLD_NOW | RTLD_LOCAL, &info);

      close(memfd);

      if (handle) return handle;
      LOGW("zn: android_dlopen_ext(memfd) failed: %s", dlerror());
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
    LOGE("zn: dlopen(%s) failed: %s", load_name, dlerror());
  }
  return NULL;
}

void zn_entry(void) {
  char program[PATH_MAX];
  char normalized[PATH_MAX];

  ssize_t n = readlink("/proc/self/exe", program, sizeof(program) - 1);
  if (n <= 0) {
    LOGE("zn: readlink /proc/self/exe failed");
    return;
  }
  program[n] = '\0';
  zn_normalize_program(program, normalized, sizeof(normalized));

  zn_register_atfork();

  bool hyperos = (strcmp(normalized, FOLKZYGISK_ZN_HYPEROS_SPAWNER) == 0);
  if (hyperos) {
    zn_hyperos_prepare();
  }

  struct zn_modules_list list = { 0 };
  if (!rezygiskd_read_zn_modules(normalized, &list)) {
    LOGE("zn: failed to query modules for %s", normalized);
    if (hyperos) zn_hyperos_finish();
    return;
  }

  LOGD("zn: %s matched %zu module(s)", normalized, list.count);

  for (size_t i = 0; i < list.count; i++) {
    const char *lib_path = list.entries[i].lib_path;
    size_t daemon_index = list.entries[i].index;
    bool has_companion = list.entries[i].has_companion;
    int lib_fd = list.entries[i].lib_fd;

    pthread_mutex_lock(&g_loaded_lock);
    bool already = library_already_loaded(lib_path);
    pthread_mutex_unlock(&g_loaded_lock);
    if (already) {
      LOGD("zn: library %s already loaded, skipping", lib_path);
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
    if (!mod || mod->target_api_version < 1 ||
        mod->target_api_version > ZYGISK_NEXT_API_VERSION) {
      LOGE("zn: invalid zn_module in %s (api=%d)", lib_path, mod ? mod->target_api_version : -1);
      dlclose(handle);
      report_result(daemon_index, ZN_INJECT_FAILED);
      continue;
    }

    int broker_fd = -1;
    if (has_companion && hyperos) {
      int sv[2] = { -1, -1 };
      if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) == 0) {
        if (rezygiskd_register_zn_broker(daemon_index, sv[1])) {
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
    }

    bool registered = false;
    pthread_mutex_lock(&g_loaded_lock);
    if (!library_already_loaded(lib_path)) {
      registered = register_loaded_module(handle, daemon_index, broker_fd, lib_path, has_companion);
    }
    pthread_mutex_unlock(&g_loaded_lock);

    if (!registered) {
      LOGE("zn: failed to register loaded module %s", lib_path);
      if (broker_fd >= 0) close(broker_fd);
      dlclose(handle);
      report_result(daemon_index, ZN_INJECT_FAILED);
      continue;
    }

    if (mod->onModuleLoaded) {
      LOGD("zn: calling onModuleLoaded for %s", lib_path);
      mod->onModuleLoaded(handle, api_for_version(mod->target_api_version));
    }

    report_result(daemon_index, ZN_INJECT_OK);
  }

  free_zn_modules(&list);

  if (hyperos) zn_hyperos_finish();
}
