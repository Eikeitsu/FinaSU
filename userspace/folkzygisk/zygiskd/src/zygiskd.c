#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "root_impl/common.h"
#include "root_impl/kernelsu.h"
#include "utils.h"
#include "folkzygisk_paths.h"
#include "zn_manifest.h"

struct Module {
  char *name;
  int lib_fd;
  int companion;
};

struct ZnModule {
  char *mod_name;
  char *target;
  bool match_by_path;
  bool has_companion;
  char *lib_path;
  int lib_fd;
  int companion;
  int companion_owner;
};

enum ZnInjectState {
  ZN_INJECT_STATE_UNKNOWN = 0,
  ZN_INJECT_STATE_FAILED = 1,
  ZN_INJECT_STATE_INJECTED = 2
};

struct ZnInjectResult {
  size_t zn_index;
  enum ZnInjectState state;
  pid_t pid;
};

struct Context {
  struct Module *modules;
  size_t len;
  struct ZnModule *zn_modules;
  size_t zn_len;
  struct ZnInjectResult *zn_results;
  size_t zn_result_len;
};

#define MAX_ZN_BROKERS 256
#define MAX_ZN_RESULTS_PER_MODULE 8

struct ZnBroker {
  int fd;
  size_t zn_index;
  pid_t pid;
};

static const char *zn_state_name(enum ZnInjectState state) {
  switch (state) {
    case ZN_INJECT_STATE_INJECTED: return "injected";
    case ZN_INJECT_STATE_FAILED: return "failed";
    default: return "unknown";
  }
}

static void fputs_json_string(FILE *fp, const char *s) {
  fputc('"', fp);
  if (s) {
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
      if (*p == '"' || *p == '\\') {
        fputc('\\', fp);
        fputc((int)*p, fp);
      } else if (*p < 0x20) {
        fprintf(fp, "\\u%04x", (unsigned int)*p);
      } else {
        fputc((int)*p, fp);
      }
    }
  }
  fputc('"', fp);
}

static void persist_zn_inject_results(struct Context *context) {
  char tmp_path[PATH_MAX];
  snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", FOLKZYGISK_ZN_INJECT_FILE);

  FILE *fp = fopen(tmp_path, "w");
  if (!fp) {
    LOGE("fopen zn_inject tmp: %s", strerror(errno));
    return;
  }

  fputc('[', fp);
  bool first = true;
  for (size_t i = 0; i < context->zn_result_len; i++) {
    struct ZnInjectResult *r = &context->zn_results[i];
    if (r->zn_index >= context->zn_len) continue;
    struct ZnModule *zm = &context->zn_modules[r->zn_index];
    if (!first) fputc(',', fp);
    first = false;
    fputc('{', fp);
    fputs("\"module_id\":", fp);
    fputs_json_string(fp, zm->mod_name);
    fputs(",\"target\":", fp);
    fputs_json_string(fp, zm->target);
    fprintf(fp, ",\"state\":\"%s\",\"pid\":%d}", zn_state_name(r->state), (int)r->pid);
  }
  fputc(']', fp);
  fputc('\n', fp);
  fflush(fp);
  if (fsync(fileno(fp)) != 0) {
    LOGE("fsync zn_inject tmp: %s", strerror(errno));
  }
  fclose(fp);

  if (rename(tmp_path, FOLKZYGISK_ZN_INJECT_FILE) != 0) {
    LOGE("rename zn_inject: %s", strerror(errno));
    unlink(tmp_path);
  }
}

static bool zn_peer_identity(int fd, pid_t *pid_out, char *program, size_t program_size) {
  struct ucred cred;
  socklen_t len = sizeof(cred);
  char link_path[64];
  char exe[PATH_MAX];
  ssize_t n;

  memset(&cred, 0, sizeof(cred));
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || len != sizeof(cred) || cred.pid <= 0) {
    return false;
  }

  snprintf(link_path, sizeof(link_path), "/proc/%d/exe", (int)cred.pid);
  n = readlink(link_path, exe, sizeof(exe) - 1);
  if (n <= 0) return false;
  exe[n] = '\0';

  zn_normalize_program(exe, program, program_size);
  if (pid_out != NULL) *pid_out = cred.pid;

  return true;
}

static bool peer_matches_zn_target(int client_fd, const struct ZnModule *zm) {
  char program[PATH_MAX];

  if (zm == NULL || zm->target == NULL) return false;
  if (!zn_peer_identity(client_fd, NULL, program, sizeof(program))) return false;

  return zn_target_matches(zm->match_by_path, zm->target, program);
}

static bool zn_pid_is_gone(pid_t pid) {
  return pid <= 0 || (kill(pid, 0) != 0 && errno == ESRCH);
}

static int read_broker_fd(int fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char buf[1];
  struct iovec iov = {
    .iov_base = buf,
    .iov_len = sizeof(buf)
  };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  ssize_t ret = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  if (ret <= 0) return -1;

  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int recv_fd = -1;
      memcpy(&recv_fd, CMSG_DATA(cmsg), sizeof(int));
      return recv_fd;
    }
  }
  return -1;
}

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

#define PATH_MODULES_DIR "/data/adb/modules"
#define TMP_PATH FOLKZYGISK_RUNTIME_DIR
#define CONTROLLER_SOCKET TMP_PATH "/init_monitor"
#define PATH_CP_NAME TMP_PATH "/" LP_SELECT("cp32.sock", "cp64.sock")
#define ZYGISKD_FILE FOLKZYGISK_DAEMON_BASE LP_SELECT("32", "64")
#define ZYGISKD_PATH FOLKZYGISK_DAEMON_BASE LP_SELECT("32", "64")

#ifdef __aarch64__
  #define ARCH_STR "arm64-v8a"
#elif __arm__
  #define ARCH_STR "armeabi-v7a"
#elif __x86_64__
  #define ARCH_STR "x86_64"
#elif __i386__
  #define ARCH_STR "x86"
#else
  #error "Unsupported architecture"
  #define ARCH_STR "unknown"
#endif

/* WARNING: Dynamic memory based */
static void load_modules(struct Context *restrict context) {
  context->len = 0;
  context->modules = NULL;

  DIR *dir = opendir(PATH_MODULES_DIR);
  if (dir == NULL) {
    LOGE("Failed opening modules directory: %s.", PATH_MODULES_DIR);

    return;
  }

  LOGI("Loading modules for architecture: " ARCH_STR);

  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_type != DT_DIR) continue; /* INFO: Only directories */
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 || strcmp(entry->d_name, "rezygisk") == 0) continue;

    char *name = entry->d_name;
    char so_path[PATH_MAX];
    snprintf(so_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", name);

    if (access(so_path, R_OK) == -1) continue;

    char disabled[PATH_MAX];
    snprintf(disabled, PATH_MAX, "/data/adb/modules/%s/disable", name);

    if (access(disabled, F_OK) == 0) continue;

    int lib_fd = open(so_path, O_RDONLY | O_CLOEXEC);
    if (lib_fd == -1) {
      LOGE("Failed loading module \"%s\"", name);

      continue;
    }

    struct Module *tmp_modules = realloc(context->modules, (context->len + 1) * sizeof(struct Module));
    if (tmp_modules == NULL) {
      LOGE("Failed reallocating memory for modules.");

      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free(context->modules[i].name);
        if (context->modules[i].companion >= 0) close(context->modules[i].companion);
        if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }
    context->modules = tmp_modules;

    context->modules[context->len].name = strdup(name);
    if (context->modules[context->len].name == NULL) {
      LOGE("Failed to strdup for the module \"%s\": %s", name, strerror(errno));

      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free(context->modules[i].name);
        if (context->modules[i].companion >= 0) close(context->modules[i].companion);
        if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }

    context->modules[context->len].lib_fd = lib_fd;
    context->modules[context->len].companion = -1;
    context->len++;
  }

  closedir(dir);
}

static bool zn_entry_is_duplicate(const struct Context *context, const struct zn_entry *src) {
  for (size_t i = 0; i < context->zn_len; i++) {
    const struct ZnModule *zm = &context->zn_modules[i];

    if (zm->match_by_path == src->by_path &&
        strcmp(zm->mod_name, src->mod_name) == 0 &&
        strcmp(zm->target, src->target) == 0 &&
        strcmp(zm->lib_path, src->lib_path) == 0) {
      return true;
    }
  }

  return false;
}

static void load_zn_modules(struct Context *restrict context) {
  struct zn_entry_list list = { NULL, 0 };

  context->zn_modules = NULL;
  context->zn_len = 0;
  context->zn_results = NULL;
  context->zn_result_len = 0;

  if (!zn_manifest_load(PATH_MODULES_DIR, &list)) return;

  for (size_t i = 0; i < list.count; i++) {
    struct zn_entry *src = &list.items[i];
    struct ZnModule *grown;
    struct ZnModule *dst;
    int companion_owner = -1;
    int lib_fd;

    if (src->elf_class != LP_SELECT(ELFCLASS32, ELFCLASS64)) continue;
    if (zn_entry_is_duplicate(context, src)) continue;

    for (size_t j = 0; j < context->zn_len; j++) {
      if (strcmp(context->zn_modules[j].lib_path, src->lib_path) != 0) continue;

      companion_owner = (context->zn_modules[j].companion_owner >= 0)
          ? context->zn_modules[j].companion_owner
          : (int)j;
      if (src->companion) context->zn_modules[companion_owner].has_companion = true;

      break;
    }

    lib_fd = open(src->lib_path, O_RDONLY | O_CLOEXEC);
    if (lib_fd < 0) {
      LOGW("Skipping zn library that cannot be opened: %s", src->lib_path);

      continue;
    }

    grown = realloc(context->zn_modules, (context->zn_len + 1) * sizeof(*grown));
    if (grown == NULL) {
      close(lib_fd);

      break;
    }
    context->zn_modules = grown;

    dst = &grown[context->zn_len];
    dst->mod_name = src->mod_name;
    dst->target = src->target;
    dst->lib_path = src->lib_path;
    dst->match_by_path = src->by_path;
    dst->has_companion = src->companion;
    dst->lib_fd = lib_fd;
    dst->companion = -1;
    dst->companion_owner = companion_owner;

    src->mod_name = NULL;
    src->target = NULL;
    src->lib_path = NULL;

    context->zn_len++;
    LOGI("Registered zn module \"%s\" (%s=%s%s -> %s)", dst->mod_name,
         dst->match_by_path ? "path" : "name", dst->target,
         dst->has_companion ? " companion" : "", dst->lib_path);
  }

  zn_entry_list_free(&list);
}

static void free_modules(struct Context *restrict context) {
  for (size_t i = 0; i < context->len; i++) {
    free(context->modules[i].name);
    if (context->modules[i].companion >= 0) close(context->modules[i].companion);
    if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
  }

  free(context->modules);
  context->modules = NULL;
  context->len = 0;

  for (size_t i = 0; i < context->zn_len; i++) {
    free(context->zn_modules[i].mod_name);
    free(context->zn_modules[i].target);
    free(context->zn_modules[i].lib_path);
    if (context->zn_modules[i].companion_owner < 0 && context->zn_modules[i].companion >= 0) {
      close(context->zn_modules[i].companion);
    }
    if (context->zn_modules[i].lib_fd >= 0) close(context->zn_modules[i].lib_fd);
  }

  free(context->zn_modules);
  context->zn_modules = NULL;
  context->zn_len = 0;

  free(context->zn_results);
  context->zn_results = NULL;
  context->zn_result_len = 0;
}

static int create_daemon_socket(void) {
  set_socket_create_context("u:r:zygote:s0");

  return unix_listener_from_path(PATH_CP_NAME);
}

static int spawn_companion(char *restrict argv[], char *restrict name, int lib_fd, bool is_zn) {
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == -1) {
    LOGE("Failed creating socket pair.");

    return -1;
  }

  int daemon_fd = sockets[0];
  int companion_fd = sockets[1];

  pid_t pid = fork();
  if (pid < 0) {
    LOGE("Failed forking companion: %s", strerror(errno));

    close(companion_fd);
    close(daemon_fd);

    return -1;
  }

  if (pid > 0) {
    close(companion_fd);

    int status = 0;
    waitpid(pid, &status, 0);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      LOGE("Exited with status %d", status);

      close(daemon_fd);

      return -1;
    }

    if (write_string(daemon_fd, name) == -1) {
      LOGE("Failed writing module name.");

      close(daemon_fd);

      return -1;
    }

    if (write_fd(daemon_fd, lib_fd) == -1) {
      LOGE("Failed sending library fd.");

      close(daemon_fd);

      return -1;
    }

    if (write_uint8_t(daemon_fd, is_zn ? 1 : 0) != sizeof(uint8_t)) {
      LOGE("Failed sending companion kind.");

      close(daemon_fd);

      return -1;
    }

    uint8_t response = 0;
    ssize_t ret = read_uint8_t(daemon_fd, &response);
    if (ret <= 0) {
      LOGE("Failed reading companion response.");

      close(daemon_fd);

      return -1;
    }

    switch (response) {
      /* INFO: Even without any entry, we should still just deal with it */
      case 0: {
        close(daemon_fd);

        return -2;
      }
      case 1: { return daemon_fd; }
      /* TODO: Should we be closing daemon socket here? (in non-0-and-1 case) */
      default: {
        close(daemon_fd);

        return -1;
      }
    }
  /* INFO: if pid == 0: */
  }

  close(daemon_fd);

  /* INFO: There is no case where this will fail with a valid fd. */
  /* INFO: Remove FD_CLOEXEC flag to avoid closing upon exec */
  if (fcntl(companion_fd, F_SETFD, 0) == -1) {
    LOGE("Failed removing FD_CLOEXEC flag: %s", strerror(errno));

    close(companion_fd);

    exit(1);
  }

  char *process = argv[0];
  char nice_name[256];
  char *last = strrchr(process, '/');
  if (last == NULL) {
    snprintf(nice_name, sizeof(nice_name), "%s", process);
  } else {
    snprintf(nice_name, sizeof(nice_name), "%s", last + 1);
  }

  char process_name[256];
  snprintf(process_name, sizeof(process_name), "%s-%s", nice_name, name);

  char companion_fd_str[32];
  snprintf(companion_fd_str, sizeof(companion_fd_str), "%d", companion_fd);

  char companion[] = "companion";
  char *eargv[] = { process_name, companion, companion_fd_str, NULL };
  if (non_blocking_execv(ZYGISKD_PATH, eargv) == -1) {
    LOGE("Failed executing companion: %s", strerror(errno));

    close(companion_fd);

    exit(1);
  }

  exit(0);
}

/* WARNING: Dynamic memory based */
void zygiskd_start(char *restrict argv[]) {
  /* INFO: When implementation is None or Multiple, it won't set the values
            for the context, causing it to have garbage values. In response
            to that, "= { 0 }" is used to ensure that the values are clean. */
  struct Context context = { 0 };

  struct root_impl impl;
  get_impl(&impl);
  if (impl.impl == None || impl.impl == Multiple) {
    const char *msg = NULL;
    if (impl.impl == None) msg = "Unsupported environment: Unknown root implementation";
    else msg = "Unsupported environment: Multiple root implementations found";

    LOGE("%s", msg);

    size_t err_len = strlen(msg) + 1;

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + err_len);
    if (message == NULL) {
      LOGE("Failed allocating error info message: %s", strerror(errno));

      exit(EXIT_FAILURE);
    }

    message->cmd = DAEMON_SET_ERROR_INFO;
    message->len = (uint32_t)err_len;
    memcpy(message->data, msg, err_len);

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + err_len);
    free(message);

    exit(EXIT_FAILURE);
  } else {
    load_modules(&context);
    load_zn_modules(&context);

    size_t info_len = sizeof(struct rzd_info_payload);
    for (size_t i = 0; i < context.len; i++) {
      info_len += strlen(context.modules[i].name) + 1;
    }

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + info_len);
    if (message == NULL) {
      LOGE("Failed allocating info message: %s", strerror(errno));

      free_modules(&context);
      root_impl_cleanup();

      return;
    }

    message->cmd = DAEMON_SET_INFO;
    message->len = (uint32_t)info_len;

    struct rzd_info_payload *info = (void *)message->data;
    stringify_root_impl_name(impl, info->impl);
    info->modules_count = (uint32_t)context.len;

    char *raw_payload = info->data;
    for (size_t i = 0; i < context.len; i++) {
      size_t module_name_len = strlen(context.modules[i].name);
      memcpy(raw_payload, context.modules[i].name, module_name_len + 1);
      raw_payload += module_name_len + 1;
    }

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + info_len);
    free(message);

    LOGI("Sent root implementation and modules information to controller socket");
  }

  int socket_fd = create_daemon_socket();
  if (socket_fd == -1) {
    LOGE("Failed creating daemon socket");

    free_modules(&context);

    root_impl_cleanup();

    return;
  }

  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  struct ZnBroker brokers[MAX_ZN_BROKERS];
  size_t broker_count = 0;

  bool first_process = true;
  while (1) {
    struct pollfd pfds[1 + MAX_ZN_BROKERS];
    pfds[0].fd = socket_fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    for (size_t b = 0; b < broker_count; b++) {
      pfds[1 + b].fd = brokers[b].fd;
      pfds[1 + b].events = POLLIN;
      pfds[1 + b].revents = 0;
    }

    int ready = poll(pfds, (nfds_t)(1 + broker_count), -1);
    if (ready < 0) {
      if (errno == EINTR) continue;
      LOGE("poll: %s", strerror(errno));
      break;
    }

    for (size_t b = 0; b < broker_count; ) {
      short ev = pfds[1 + b].revents;
      if (ev & POLLIN) {
        int child_fd = read_broker_fd(brokers[b].fd);
        if (child_fd >= 0) {
          size_t idx = brokers[b].zn_index;
          if (idx < context.zn_len) {
            struct ZnModule *zm = &context.zn_modules[idx];
            struct ZnModule *owner = (zm->companion_owner >= 0)
                ? &context.zn_modules[zm->companion_owner]
                : zm;
            if (!owner->has_companion) {
              write_uint8_t(child_fd, 0);
            } else if (!peer_matches_zn_target(child_fd, zm)) {
              LOGE(" - ZN companion peer mismatch for \"%s\"", owner->mod_name);
              write_uint8_t(child_fd, 0);
            } else {
              if (owner->companion >= 0 && !check_unix_socket(owner->companion, false)) {
                LOGE(" - ZN companion for \"%s\" crashed", owner->mod_name);
                close(owner->companion);
                owner->companion = -1;
              }
              if (owner->companion < 0) {
                owner->companion = spawn_companion(argv, owner->mod_name, owner->lib_fd, true);
                if (owner->companion >= 0) {
                  LOGI(" - Spawned zn companion for \"%s\": %d", owner->mod_name, owner->companion);
                } else {
                  LOGE(" - Failed to spawn zn companion for \"%s\"", owner->mod_name);
                }
              }
              if (owner->companion >= 0) {
                if (write_fd(owner->companion, child_fd) == -1) {
                  LOGE(" - Failed forwarding brokered zn companion fd for \"%s\"", owner->mod_name);
                  write_uint8_t(child_fd, 0);
                  close(owner->companion);
                  owner->companion = -1;
                }
              } else {
                write_uint8_t(child_fd, 0);
              }
            }
          } else {
            write_uint8_t(child_fd, 0);
          }
          close(child_fd);
        }
      }
      if (ev & (POLLHUP | POLLERR | POLLNVAL)) {
        close(brokers[b].fd);
        brokers[b] = brokers[broker_count - 1];
        pfds[1 + b] = pfds[broker_count];
        broker_count--;
        continue;
      }
      b++;
    }

    if (!(pfds[0].revents & POLLIN)) {
      if (pfds[0].revents & (POLLERR | POLLNVAL)) break;
      continue;
    }

    int client_fd = accept(socket_fd, NULL, NULL);
    if (client_fd == -1) {
      if (errno == EINTR || errno == EAGAIN) continue;
      LOGE("accept: %s", strerror(errno));

      break;
    }

    uint8_t action8 = 0;
    ssize_t len = read_uint8_t(client_fd, &action8);
    if (len == -1) {
      LOGE("read: %s", strerror(errno));

      close(client_fd);

      continue;
    } else if (len == 0) {
      LOGI("Client disconnected");

      close(client_fd);

      continue;
    }

    enum DaemonSocketAction action = (enum DaemonSocketAction)action8;

    switch (action) {
      case ZygoteInjected: {
        /* FinaSU: associate acknowledgements with the actual socket peer. */
        struct ucred peer;
        socklen_t peer_size = sizeof(peer);
        if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0
            || peer_size != sizeof(peer) || peer.pid <= 0) {
          LOGE("Cannot identify injected zygote peer");
          break;
        }
        struct {
          struct rzd_msg_header header;
          int32_t pid;
        } __attribute__((packed)) message = {
          .header = { .cmd = ZYGOTE_INJECTED, .len = sizeof(int32_t) },
          .pid = peer.pid
        };
        unix_datagram_sendto(CONTROLLER_SOCKET, &message, sizeof(message));

        break;
      }
      case ZygoteRestart: {
        for (size_t i = 0; i < context.len; i++) {
          if (context.modules[i].companion <= -1) continue;

          close(context.modules[i].companion);
          context.modules[i].companion = -1;
        }

        break;
      }
      case GetProcessFlags: {
        uint32_t uid = 0;
        ssize_t ret = read_uint32_t(client_fd, &uid);
        ASSURE_SIZE_READ("GetProcessFlags", "uid", ret, sizeof(uid), break);

        /* INFO: Only used for Magisk, as it saves process names and not UIDs. */
        char process[PROCESS_NAME_MAX_LEN];
        ret = read_string(client_fd, process, sizeof(process));
        if (ret == -1) {
          LOGE("Failed reading process name.");

          break;
        }

        uint32_t flags = 0;
        if (first_process) {
          flags |= PROCESS_IS_FIRST_STARTED;

          first_process = false;
        }

        if (uid_is_manager(uid)) {
          flags |= PROCESS_IS_MANAGER;
        } else {
          if (uid_granted_root(uid)) {
            flags |= PROCESS_GRANTED_ROOT;
          }
          if (uid_should_umount(uid, (const char *const)process)) {
            flags |= PROCESS_ON_DENYLIST;
          }
        }

        switch (impl.impl) {
          case None: { break; }
          case Multiple: { break; }
          case KernelSU: {
            flags |= PROCESS_ROOT_IS_KSU;
            if (ksu_kernel_owns_umount()) flags |= PROCESS_KERNEL_OWNS_UMOUNT;

            break;
          }
          case APatch: {
            flags |= PROCESS_ROOT_IS_APATCH;

            break;
          }
          case Magisk: {
            flags |= PROCESS_ROOT_IS_MAGISK;

            break;
          }
        }

        ret = write_uint32_t(client_fd, flags);
        ASSURE_SIZE_WRITE("GetProcessFlags", "flags", ret, sizeof(flags), break);

        break;
      }
      case GetInfo: {
        uint32_t flags = 0;

        switch (impl.impl) {
          case None: { break; }
          case Multiple: { break; }
          case KernelSU: {
            flags |= PROCESS_ROOT_IS_KSU;

            break;
          }
          case APatch: {
            flags |= PROCESS_ROOT_IS_APATCH;

            break;
          }
          case Magisk: {
            flags |= PROCESS_ROOT_IS_MAGISK;

            break;
          }
        }

        ssize_t ret = write_uint32_t(client_fd, flags);
        ASSURE_SIZE_WRITE("GetInfo", "flags", ret, sizeof(flags), break);

        /* TODO: Use pid_t */
        uint32_t pid = (uint32_t)getpid();
        ret = write_uint32_t(client_fd, pid);
        ASSURE_SIZE_WRITE("GetInfo", "pid", ret, sizeof(pid), break);

        size_t modules_len = context.len;
        ret = write_size_t(client_fd, modules_len);
        ASSURE_SIZE_WRITE("GetInfo", "modules_len", ret, sizeof(modules_len), break);

        for (size_t i = 0; i < modules_len; i++) {
          ret = write_string(client_fd, context.modules[i].name);
          if (ret == -1) {
            LOGE("Failed writing module name.");

            break;
          }
        }

        break;
      }
      case ReadModules: {
        size_t clen = context.len;
        ssize_t ret = write_size_t(client_fd, clen);
        ASSURE_SIZE_WRITE("ReadModules", "len", ret, sizeof(clen), break);

        for (size_t i = 0; i < clen; i++) {
          char lib_path[PATH_MAX];
          snprintf(lib_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", context.modules[i].name);

          if (write_string(client_fd, lib_path) == -1) {
            LOGE("Failed writing module path.");

            break;
          }
        }

        break;
      }
      case RequestCompanionSocket: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RequestCompanionSocket", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);

          break;
        }

        struct Module *module = &context.modules[index];
        if (module->companion >= 0) {
          if (!check_unix_socket(module->companion, false)) {
            LOGE(" - Companion for module \"%s\" crashed", module->name);

            close(module->companion);
            module->companion = -1;
          }
        }

        if (module->companion <= -1) {
          module->companion = spawn_companion(argv, module->name, module->lib_fd, false);

          if (module->companion >= 0) {
            LOGI(" - Spawned companion for \"%s\": %d", module->name, module->companion);
          } else if (module->companion == -2) {
            LOGE(" - No companion spawned for \"%s\" because it has no entry.", module->name);
          } else {
            LOGE(" - Failed to spawn companion for \"%s\": %s", module->name, strerror(errno));
          }
        }

        /*
          INFO: Companion already exists or was created. In any way,
                 it should be in the while loop to receive fds now,
                 so just sending the file descriptor of the client is
                 safe.
        */
        if (module->companion >= 0) {
          LOGI(" - Sending companion fd socket of module \"%s\"", module->name);

          if (write_fd(module->companion, client_fd) == -1) {
            LOGE(" - Failed to send companion fd socket of module \"%s\"", module->name);

            ret = write_uint8_t(client_fd, 0);
            ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);

            close(module->companion);
            module->companion = -1;
          }
        } else {
          LOGE(" - Failed to spawn companion for module \"%s\"", module->name);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);
        }

        break;
      }
      case GetModuleDir: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("GetModuleDir", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), break);

          break;
        }

        char module_dir[PATH_MAX];
        snprintf(module_dir, PATH_MAX, "%s/%s", PATH_MODULES_DIR, context.modules[index].name);

        int fd = open(module_dir, O_RDONLY);
        if (fd == -1) {
          LOGE("Failed opening module directory \"%s\": %s", module_dir, strerror(errno));

          break;
        }

        if (write_fd(client_fd, fd) == -1) {
          LOGE("Failed sending module directory \"%s\" fd: %s", module_dir, strerror(errno));

          close(fd);

          break;
        }

        close(fd);

        break;
      }
      case UpdateMountNamespace: {
        pid_t pid = 0;
        ssize_t ret = read_uint32_t(client_fd, (uint32_t *)&pid);
        ASSURE_SIZE_READ("UpdateMountNamespace", "pid", ret, sizeof(pid), break);

        uint8_t mns_state = 0;
        ret = read_uint8_t(client_fd, &mns_state);
        ASSURE_SIZE_READ("UpdateMountNamespace", "mns_state", ret, sizeof(mns_state), break);

        uint32_t our_pid = (uint32_t)getpid();
        ret = write_uint32_t(client_fd, our_pid);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "our_pid", ret, sizeof(our_pid), break);

        if ((enum MountNamespaceState)mns_state == Clean)
          save_mns_fd(pid, Mounted, impl);

        int ns_fd = save_mns_fd(pid, (enum MountNamespaceState)mns_state, impl);
        if (ns_fd == -1) {
          LOGE("Failed to save mount namespace fd for pid %d: %s", pid, strerror(errno));

          ret = write_uint32_t(client_fd, (uint32_t)0);
          ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);

          break;
        }

        ret = write_uint32_t(client_fd, (uint32_t)ns_fd);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);

        break;
      }
      case RemoveModule: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RemoveModule", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);

          break;
        }

        struct Module *module = &context.modules[index];
        if (module->companion >= 0) {
          close(module->companion);
          module->companion = -1;
        }

        free(module->name);
        module->name = NULL;

        if (module->lib_fd >= 0) {
          close(module->lib_fd);
          module->lib_fd = -1;
        }

        memmove(&context.modules[index], &context.modules[index + 1], (context.len - index - 1) * sizeof(struct Module));
        context.len--;

        ret = write_uint8_t(client_fd, 1);
        ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);

        break;
      }
      case ReadZnModules: {
        char claimed_program[PATH_MAX];
        ssize_t ret = read_string(client_fd, claimed_program, sizeof(claimed_program));
        if (ret == -1) {
          LOGE("Failed reading program path for ReadZnModules.");
          break;
        }

        char prog[PATH_MAX];
        bool peer_known = zn_peer_identity(client_fd, NULL, prog, sizeof(prog));
        if (!peer_known) {
          LOGE("Cannot identify ReadZnModules peer (claimed \"%s\"); sending no modules.", claimed_program);
        }

        size_t match_count = 0;
        for (size_t i = 0; peer_known && i < context.zn_len; i++) {
          struct ZnModule *zm = &context.zn_modules[i];
          if (zn_target_matches(zm->match_by_path, zm->target, prog)) match_count++;
        }

        ret = write_size_t(client_fd, match_count);
        ASSURE_SIZE_WRITE("ReadZnModules", "count", ret, sizeof(match_count), break);

        for (size_t i = 0; peer_known && i < context.zn_len; i++) {
          struct ZnModule *zm = &context.zn_modules[i];
          if (!zn_target_matches(zm->match_by_path, zm->target, prog)) continue;

          ret = write_size_t(client_fd, i);
          ASSURE_SIZE_WRITE("ReadZnModules", "index", ret, sizeof(i), break);

          if (write_string(client_fd, zm->lib_path) == -1) {
            LOGE("Failed writing zn module path.");
            break;
          }

          struct ZnModule *owner = (zm->companion_owner >= 0)
              ? &context.zn_modules[zm->companion_owner]
              : zm;
          uint8_t has_companion = owner->has_companion ? 1 : 0;
          ret = write_uint8_t(client_fd, has_companion);
          ASSURE_SIZE_WRITE("ReadZnModules", "has_companion", ret, sizeof(has_companion), break);

          if (write_string(client_fd, zm->mod_name ? zm->mod_name : "") == -1) {
            LOGE("Failed writing zn module name.");
            break;
          }

          if (zm->lib_fd < 0 || write_fd(client_fd, zm->lib_fd) == -1) {
            LOGE("Failed sending zn module fd for \"%s\".",
                 zm->mod_name ? zm->mod_name : "?");
            break;
          }
        }

        break;
      }
      case RequestZnCompanionSocket: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RequestZnCompanionSocket", "index", ret, sizeof(index), break);

        if (index >= context.zn_len) {
          LOGE("Invalid zn module index: %zu", index);
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestZnCompanionSocket", "response", ret, sizeof(uint8_t), break);
          break;
        }

        struct ZnModule *zm = &context.zn_modules[index];
        struct ZnModule *owner = (zm->companion_owner >= 0)
            ? &context.zn_modules[zm->companion_owner]
            : zm;
        if (!owner->has_companion || !peer_matches_zn_target(client_fd, zm)) {
          LOGE(" - ZN companion denied for \"%s\" (declared=%d)",
               owner->mod_name, owner->has_companion);
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestZnCompanionSocket", "response", ret, sizeof(uint8_t), break);
          break;
        }

        if (owner->companion >= 0 && !check_unix_socket(owner->companion, false)) {
          LOGE(" - ZN companion for \"%s\" crashed", owner->mod_name);
          close(owner->companion);
          owner->companion = -1;
        }

        if (owner->companion < 0) {
          (void)fcntl(client_fd, F_SETFD, FD_CLOEXEC);

          owner->companion = spawn_companion(argv, owner->mod_name, owner->lib_fd, true);
          if (owner->companion >= 0) {
            LOGI(" - Spawned zn companion for \"%s\": %d", owner->mod_name, owner->companion);
          } else {
            LOGE(" - Failed to spawn zn companion for \"%s\"", owner->mod_name);
          }
        }

        if (owner->companion >= 0) {
          if (write_fd(owner->companion, client_fd) == -1) {
            LOGE(" - Failed sending zn companion fd for \"%s\"", owner->mod_name);
            ret = write_uint8_t(client_fd, 0);
            ASSURE_SIZE_WRITE("RequestZnCompanionSocket", "response", ret, sizeof(uint8_t), break);
            close(owner->companion);
            owner->companion = -1;
          }
        } else {
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestZnCompanionSocket", "response", ret, sizeof(uint8_t), break);
        }

        break;
      }
      case RegisterZnCompanionBroker: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RegisterZnCompanionBroker", "index", ret, sizeof(index), break);

        int broker_fd = read_fd(client_fd);
        if (broker_fd >= 0) (void)fcntl(broker_fd, F_SETFD, FD_CLOEXEC);
        struct ZnModule *broker_zm = (index < context.zn_len)
            ? &context.zn_modules[index]
            : NULL;
        struct ZnModule *broker_owner = NULL;
        if (broker_zm) {
          broker_owner = (broker_zm->companion_owner >= 0)
              ? &context.zn_modules[broker_zm->companion_owner]
              : broker_zm;
        }
        pid_t broker_pid = 0;
        char broker_program[PATH_MAX];
        bool allowed = broker_fd >= 0 && broker_owner != NULL && broker_owner->has_companion &&
                       zn_peer_identity(client_fd, &broker_pid, broker_program, sizeof(broker_program)) &&
                       zn_target_matches(broker_zm->match_by_path, broker_zm->target, broker_program);
        if (allowed) {
          size_t kept = 0;
          for (size_t b = 0; b < broker_count; b++) {
            bool replaced = brokers[b].zn_index == index && brokers[b].pid == broker_pid;
            if (replaced || zn_pid_is_gone(brokers[b].pid)) {
              close(brokers[b].fd);

              continue;
            }
            brokers[kept++] = brokers[b];
          }
          broker_count = kept;

          if (broker_count >= MAX_ZN_BROKERS) allowed = false;
        }
        if (!allowed) {
          LOGE("Rejected zn companion broker for module index %zu", index);
          if (broker_fd >= 0) close(broker_fd);
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RegisterZnCompanionBroker", "response", ret, sizeof(uint8_t), break);
          break;
        }

        brokers[broker_count].fd = broker_fd;
        brokers[broker_count].zn_index = index;
        brokers[broker_count].pid = broker_pid;
        broker_count++;

        ret = write_uint8_t(client_fd, 1);
        ASSURE_SIZE_WRITE("RegisterZnCompanionBroker", "response", ret, sizeof(uint8_t), break);
        break;
      }
      case ReportZnInjectResult: {
        size_t index = 0;
        uint8_t state = 0;
        uint32_t pid = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("ReportZnInjectResult", "index", ret, sizeof(index), break);
        ret = read_uint8_t(client_fd, &state);
        ASSURE_SIZE_READ("ReportZnInjectResult", "state", ret, sizeof(state), break);
        ret = read_uint32_t(client_fd, &pid);
        ASSURE_SIZE_READ("ReportZnInjectResult", "pid", ret, sizeof(pid), break);

        if (index >= context.zn_len) {
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("ReportZnInjectResult", "response", ret, sizeof(uint8_t), break);
          break;
        }

        pid_t reporter_pid = 0;
        char reporter_program[PATH_MAX];
        if (!zn_peer_identity(client_fd, &reporter_pid, reporter_program, sizeof(reporter_program)) ||
            !zn_target_matches(context.zn_modules[index].match_by_path,
                               context.zn_modules[index].target, reporter_program)) {
          LOGE("Rejected zn inject report for module index %zu", index);
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("ReportZnInjectResult", "response", ret, sizeof(uint8_t), break);
          break;
        }

        enum ZnInjectState mapped = (state == 1)
            ? ZN_INJECT_STATE_INJECTED
            : ZN_INJECT_STATE_FAILED;

        struct ZnInjectResult *slot = NULL;
        struct ZnInjectResult *oldest = NULL;
        size_t same_module = 0;
        for (size_t i = 0; i < context.zn_result_len; i++) {
          struct ZnInjectResult *candidate = &context.zn_results[i];
          if (candidate->zn_index != index) continue;

          if (candidate->pid == reporter_pid) {
            slot = candidate;

            break;
          }
          if (oldest == NULL) oldest = candidate;
          same_module++;
        }

        if (slot == NULL && same_module >= MAX_ZN_RESULTS_PER_MODULE) {
          slot = oldest;
        }
        if (slot == NULL) {
          struct ZnInjectResult *grown = realloc(
              context.zn_results,
              (context.zn_result_len + 1) * sizeof(*grown));
          if (grown == NULL) {
            ret = write_uint8_t(client_fd, 0);
            ASSURE_SIZE_WRITE("ReportZnInjectResult", "response", ret, sizeof(uint8_t), break);
            break;
          }
          context.zn_results = grown;
          slot = &context.zn_results[context.zn_result_len];
          context.zn_result_len++;
        }

        slot->zn_index = index;
        slot->state = mapped;
        slot->pid = reporter_pid;

        persist_zn_inject_results(&context);
        ret = write_uint8_t(client_fd, 1);
        ASSURE_SIZE_WRITE("ReportZnInjectResult", "response", ret, sizeof(uint8_t), break);
        break;
      }
    }

    close(client_fd);
  }

  for (size_t b = 0; b < broker_count; b++) {
    close(brokers[b].fd);
  }
  close(socket_fd);
  free_modules(&context);
  root_impl_cleanup();
}
