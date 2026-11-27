/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Manual read-only firmware calibration. Never autoload this program. */
#include "firmware.h"

#include <ps5/kernel.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NATIVE_ID_SCAN_MAX 16u

typedef int (*net_init_fn)(void);
typedef int (*net_term_fn)(void);
typedef int (*get_v4_fn)(uint32_t *);
typedef int (*get_v6_fn)(uint8_t *);
typedef int (*name_to_index_fn)(uint32_t);

static int bytes_changed(const uint8_t *p, size_t n, uint8_t sentinel) {
    for (size_t i = 0; i < n; ++i)
        if (p[i] != sentinel) return 1;
    return 0;
}

int main(void) {
    puts("nanoFirewall-Encore manual calibration: READ ONLY; DO NOT AUTOLOAD");
    uint32_t raw_firmware = kernel_get_fw_version();
    nf_firmware_version firmware;
    if (nf_firmware_decode(raw_firmware, &firmware) != 0) {
        puts("firmware=unreadable");
        return 2;
    }
    printf("firmware=%u.%02u raw=0x%08x\n",
           (unsigned)firmware.major, (unsigned)firmware.minor, raw_firmware);
    if (firmware.major != 13 || firmware.minor != 60) {
        puts("calibration=REFUSED reason=wrong-firmware");
        return 4;
    }

    void *h = dlopen("libSceNet.sprx", RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        puts("module=libSceNet.sprx load=unresolved");
        return 5;
    }

    net_init_fn net_init = (net_init_fn)dlsym(h, "sceNetInit");
    net_term_fn net_term = (net_term_fn)dlsym(h, "sceNetTerm");
    get_v4_fn get4 = (get_v4_fn)dlsym(h, "sceNetConfigGetDefaultRoute");
    get_v6_fn get6 = (get_v6_fn)dlsym(h, "sceNetConfigGetDefaultRoute6");
    name_to_index_fn name_to_index =
        (name_to_index_fn)dlsym(h, "sceNetGetNameToIndex");
    printf("symbols init=%u term=%u get4=%u get6=%u name_to_index=%u mutators_resolved=0\n",
           net_init != NULL, net_term != NULL, get4 != NULL, get6 != NULL,
           name_to_index != NULL);

    if (!net_init || !net_term || !get4 || !get6) {
        dlclose(h);
        return 3;
    }

    int init_rc = net_init();
    printf("sceNetInit raw_rc_signed=%d raw_rc_hex=0x%08x\n",
           init_rc, (unsigned)init_rc);

    uint32_t v4 = 0xa5a5a5a5u;
    int rc4 = get4(&v4);
    printf("get_default_v4 raw_rc_signed=%d raw_rc_hex=0x%08x output_changed=%u bytes_logged=0\n",
           rc4, (unsigned)rc4, v4 != 0xa5a5a5a5u);

    uint8_t v6[16];
    memset(v6, 0xa5, sizeof(v6));
    int rc6 = get6(v6);
    printf("get_default_v6 raw_rc_signed=%d raw_rc_hex=0x%08x output_changed=%u bytes_logged=0\n",
           rc6, (unsigned)rc6, bytes_changed(v6, sizeof(v6), 0xa5));

    if (name_to_index) {
        for (uint32_t native_id = 0; native_id < NATIVE_ID_SCAN_MAX; ++native_id) {
            int raw = name_to_index(native_id);
            printf("name_to_index native_id=%u raw_rc_signed=%d raw_rc_hex=0x%08x\n",
                   native_id, raw, (unsigned)raw);
        }
    } else {
        puts("name_to_index scan=skipped reason=symbol-unresolved");
    }

    if (init_rc == 0) {
        int term_rc = net_term();
        printf("sceNetTerm raw_rc_signed=%d raw_rc_hex=0x%08x\n",
               term_rc, (unsigned)term_rc);
    } else {
        puts("sceNetTerm skipped=init-result-not-zero");
    }

    memset(&v4, 0, sizeof(v4));
    memset(v6, 0, sizeof(v6));
    dlclose(h);
    puts("Calibration finished; route mutations attempted=0.");
    return 0;
}
