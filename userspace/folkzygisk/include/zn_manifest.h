#ifndef FOLKZYGISK_ZN_MANIFEST_H
#define FOLKZYGISK_ZN_MANIFEST_H

#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <linux/limits.h>

#define ZN_MANIFEST_FILE "zn_modules.txt"
#define ZN_MANIFEST_MAX_TOKENS 16
#define ZN_MANIFEST_MAX_TARGETS 8
#define ZN_MANIFEST_MAX_ENTRIES 4096

struct zn_manifest_target {
  const char *value;
  bool by_path;
};

struct zn_manifest_line {
  struct zn_manifest_target targets[ZN_MANIFEST_MAX_TARGETS];
  size_t target_count;
  bool companion;
  const char *library;
};

struct zn_entry {
  char *mod_name;
  char *target;
  char *lib_path;
  bool by_path;
  bool companion;
  int elf_class;
};

struct zn_entry_list {
  struct zn_entry *items;
  size_t count;
};

static inline bool zn_is_space(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static inline bool zn_is_target_token(const char *token) {
  return strncmp(token, "name=", 5) == 0 || strncmp(token, "path=", 5) == 0;
}

static inline bool zn_parse_target_token(const char *token, struct zn_manifest_target *out) {
  const char *value = token + 5;
  bool by_path = strncmp(token, "path=", 5) == 0;

  if (value[0] == '\0') return false;
  if (by_path) {
    if (value[0] != '/') return false;
  } else if (strchr(value, '/') != NULL) {
    return false;
  }

  out->value = value;
  out->by_path = by_path;

  return true;
}

static inline bool zn_manifest_parse_line(char *line, struct zn_manifest_line *out) {
  char *tokens[ZN_MANIFEST_MAX_TOKENS];
  size_t count = 0;
  size_t library_index = 0;
  char *p = line;
  const char *library = NULL;

  memset(out, 0, sizeof(*out));

  for (;;) {
    while (*p != '\0' && zn_is_space(*p)) p++;
    if (*p == '\0' || *p == '#') break;
    if (count == ZN_MANIFEST_MAX_TOKENS) return false;

    tokens[count++] = p;
    while (*p != '\0' && !zn_is_space(*p)) p++;
    if (*p == '\0') break;
    *p++ = '\0';
  }

  if (count < 2) return false;
  if (!zn_is_target_token(tokens[0])) return false;

  for (size_t i = count; i > 1; i--) {
    if (strcmp(tokens[i - 1], "companion") == 0) continue;

    library_index = i - 1;
    break;
  }
  if (library_index == 0) return false;

  library = tokens[library_index];
  if (zn_is_target_token(library)) return false;

  for (size_t i = 0; i < count; i++) {
    struct zn_manifest_target parsed;

    if (i == library_index) continue;

    if (strcmp(tokens[i], "companion") == 0) {
      out->companion = true;

      continue;
    }
    if (!zn_is_target_token(tokens[i])) continue;

    if (!zn_parse_target_token(tokens[i], &parsed)) {
      if (i == 0) return false;

      continue;
    }
    if (out->target_count < ZN_MANIFEST_MAX_TARGETS) {
      out->targets[out->target_count] = parsed;
      out->target_count++;
    }
  }

  if (out->target_count == 0) return false;
  out->library = library;

  return true;
}

static inline bool zn_expand_module_id(const char *src, const char *mod_name, char *dst, size_t dst_size) {
  const size_t mod_len = strlen(mod_name);
  size_t out = 0;
  size_t i = 0;

  if (dst_size == 0) return false;

  while (src[i] != '\0') {
    size_t skip = 0;

    if (strncmp(src + i, "${moduleId}", 11) == 0) {
      skip = 11;
    } else if (strncmp(src + i, "$moduleId", 9) == 0 && (src[i + 9] == '\0' || src[i + 9] == '/')) {
      skip = 9;
    }

    if (skip != 0) {
      if (mod_len >= dst_size - out) return false;

      memcpy(dst + out, mod_name, mod_len);
      out += mod_len;
      i += skip;

      continue;
    }

    if (out + 1 >= dst_size) return false;
    dst[out] = src[i];
    out++;
    i++;
  }

  dst[out] = '\0';

  return true;
}

static inline int zn_elf_class(const char *path) {
  unsigned char ident[EI_NIDENT];
  ssize_t n;
  int fd = open(path, O_RDONLY | O_CLOEXEC);

  if (fd < 0) return 0;

  n = read(fd, ident, sizeof(ident));
  close(fd);

  if (n != (ssize_t)sizeof(ident)) return 0;
  if (memcmp(ident, ELFMAG, SELFMAG) != 0) return 0;
  if (ident[EI_CLASS] == ELFCLASS64) return ELFCLASS64;
  if (ident[EI_CLASS] == ELFCLASS32) return ELFCLASS32;

  return 0;
}

static inline bool zn_resolve_library(const char *mod_dir_real, const char *mod_name,
                                      const char *library, char *out, size_t out_size) {
  char expanded[PATH_MAX];
  char candidate[PATH_MAX];
  char resolved[PATH_MAX];
  struct stat st;
  const size_t dir_len = strlen(mod_dir_real);
  size_t resolved_len = 0;
  bool absolute = false;
  int written = 0;

  if (!zn_expand_module_id(library, mod_name, expanded, sizeof(expanded))) return false;

  absolute = expanded[0] == '/';
  if (absolute) {
    written = snprintf(candidate, sizeof(candidate), "%s", expanded);
  } else {
    written = snprintf(candidate, sizeof(candidate), "%s/%s", mod_dir_real, expanded);
  }
  if (written < 0 || (size_t)written >= sizeof(candidate)) return false;

  if (realpath(candidate, resolved) == NULL) return false;

  if (!absolute && !(strncmp(resolved, mod_dir_real, dir_len) == 0 && resolved[dir_len] == '/')) {
    return false;
  }

  if (stat(resolved, &st) != 0 || !S_ISREG(st.st_mode)) return false;

  resolved_len = strlen(resolved);
  if (resolved_len >= out_size) return false;
  memcpy(out, resolved, resolved_len + 1);

  return true;
}

static inline void zn_entry_list_free(struct zn_entry_list *list) {
  for (size_t i = 0; i < list->count; i++) {
    free(list->items[i].mod_name);
    free(list->items[i].target);
    free(list->items[i].lib_path);
  }

  free(list->items);
  list->items = NULL;
  list->count = 0;
}

static inline bool zn_entry_list_push(struct zn_entry_list *list, const char *mod_name,
                                      const struct zn_manifest_target *target, bool companion,
                                      const char *lib_path, int elf_class) {
  struct zn_entry *grown;
  struct zn_entry *entry;

  if (list->count >= ZN_MANIFEST_MAX_ENTRIES) return false;

  grown = (struct zn_entry *)realloc(list->items, (list->count + 1) * sizeof(*grown));
  if (grown == NULL) return false;
  list->items = grown;

  entry = &grown[list->count];
  entry->mod_name = strdup(mod_name);
  entry->target = strdup(target->value);
  entry->lib_path = strdup(lib_path);
  entry->by_path = target->by_path;
  entry->companion = companion;
  entry->elf_class = elf_class;

  if (entry->mod_name == NULL || entry->target == NULL || entry->lib_path == NULL) {
    free(entry->mod_name);
    free(entry->target);
    free(entry->lib_path);

    return false;
  }

  list->count++;

  return true;
}

static inline void zn_manifest_load_module(const char *modules_dir, const char *mod_name,
                                           struct zn_entry_list *out) {
  char mod_dir[PATH_MAX];
  char marker[PATH_MAX];
  char mod_dir_real[PATH_MAX];
  char line[PATH_MAX * 2];
  FILE *fp;
  int written;

  written = snprintf(mod_dir, sizeof(mod_dir), "%s/%s", modules_dir, mod_name);
  if (written < 0 || (size_t)written >= sizeof(mod_dir)) return;

  written = snprintf(marker, sizeof(marker), "%s/disable", mod_dir);
  if (written < 0 || (size_t)written >= sizeof(marker) || access(marker, F_OK) == 0) return;

  written = snprintf(marker, sizeof(marker), "%s/remove", mod_dir);
  if (written < 0 || (size_t)written >= sizeof(marker) || access(marker, F_OK) == 0) return;

  written = snprintf(marker, sizeof(marker), "%s/" ZN_MANIFEST_FILE, mod_dir);
  if (written < 0 || (size_t)written >= sizeof(marker)) return;

  fp = fopen(marker, "r");
  if (fp == NULL) return;

  if (realpath(mod_dir, mod_dir_real) == NULL) {
    fclose(fp);

    return;
  }

  while (fgets(line, sizeof(line), fp) != NULL) {
    struct zn_manifest_line parsed;
    char lib_path[PATH_MAX];
    size_t len = strlen(line);
    int elf_class;

    if (len > 0 && line[len - 1] != '\n' && !feof(fp)) {
      int ch;

      do {
        ch = fgetc(fp);
      } while (ch != '\n' && ch != EOF);

      continue;
    }

    if (!zn_manifest_parse_line(line, &parsed)) continue;
    if (!zn_resolve_library(mod_dir_real, mod_name, parsed.library, lib_path, sizeof(lib_path))) continue;

    elf_class = zn_elf_class(lib_path);
    if (elf_class == 0) continue;

    for (size_t i = 0; i < parsed.target_count; i++) {
      char resolved_target[PATH_MAX];
      struct zn_manifest_target target = parsed.targets[i];

      if (target.by_path && realpath(target.value, resolved_target) != NULL) {
        target.value = resolved_target;
      }

      if (!zn_entry_list_push(out, mod_name, &target, parsed.companion, lib_path, elf_class)) {
        fclose(fp);

        return;
      }
    }
  }

  fclose(fp);
}

static inline bool zn_manifest_load(const char *modules_dir, struct zn_entry_list *out) {
  DIR *dir;
  struct dirent *de;

  out->items = NULL;
  out->count = 0;

  dir = opendir(modules_dir);
  if (dir == NULL) return false;

  while ((de = readdir(dir)) != NULL) {
    if (de->d_type != DT_DIR) continue;
    if (de->d_name[0] == '.') continue;

    zn_manifest_load_module(modules_dir, de->d_name, out);
  }

  closedir(dir);

  return true;
}

static inline bool zn_target_matches(bool by_path, const char *target, const char *program) {
  const char *base;

  if (by_path) return strcmp(program, target) == 0;

  base = strrchr(program, '/');
  base = base != NULL ? base + 1 : program;

  return strcmp(base, target) == 0;
}

static inline void zn_normalize_program(const char *raw, char *out, size_t out_size) {
  static const char deleted[] = " (deleted)";
  const size_t deleted_len = sizeof(deleted) - 1;
  char tmp[PATH_MAX];
  char resolved[PATH_MAX];
  size_t len = strlen(raw);

  if (out_size == 0) return;

  if (len > deleted_len && strcmp(raw + len - deleted_len, deleted) == 0) len -= deleted_len;
  if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;

  memcpy(tmp, raw, len);
  tmp[len] = '\0';

  snprintf(out, out_size, "%s", realpath(tmp, resolved) != NULL ? resolved : tmp);
}

#endif
