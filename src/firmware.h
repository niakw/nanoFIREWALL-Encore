#ifndef NANOFIREWALL_FIRMWARE_H
#define NANOFIREWALL_FIRMWARE_H

#include <stdint.h>

typedef struct {
    uint16_t major;
    uint16_t minor;
} nf_firmware_version;

/* PS5 software versions use packed BCD bytes (e.g. 0x13600000 = 13.60). */
int nf_firmware_decode(uint32_t raw, nf_firmware_version *version);

#endif
