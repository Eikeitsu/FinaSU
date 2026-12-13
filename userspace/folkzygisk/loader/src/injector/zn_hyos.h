#ifndef ZN_HYOS_H
#define ZN_HYOS_H

#include <stdbool.h>
#include "zygisk_next_api.h"

bool zn_hyos_prepare(void);
void zn_hyos_finish(void);
bool zn_hyos_is_active(void);
bool zn_hyos_in_child(void);
const struct ZygiskNextRuntime *zn_hyos_get_runtime(void);

#endif /* ZN_HYOS_H */
