#ifndef ZN_HYPEROS_H
#define ZN_HYPEROS_H

#include <stdbool.h>
#include "zygisk_next_api.h"

bool zn_hyperos_prepare(void);
void zn_hyperos_finish(void);
bool zn_hyperos_is_active(void);
bool zn_hyperos_in_child(void);
const struct ZygiskNextRuntime *zn_hyperos_get_runtime(void);

#endif
