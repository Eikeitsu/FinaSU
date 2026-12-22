#ifndef ZN_API_H
#define ZN_API_H

#include <stdbool.h>
#include <stdint.h>

void zn_entry(void);

bool zn_plt_host_hook(uintptr_t ehdr_addr, const char *symbol, void *hook_handler, void **original);
bool zn_plt_host_unhook(uintptr_t ehdr_addr, const char *symbol, void *hook_handler);

#endif
