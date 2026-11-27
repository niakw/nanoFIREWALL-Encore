#include "firmware.h"

static int bcd_byte(uint8_t value, uint16_t *out) {
    uint8_t high = (uint8_t)(value >> 4);
    uint8_t low = (uint8_t)(value & 0x0fu);
    if (high > 9 || low > 9 || !out)
        return -1;
    *out = (uint16_t)(high * 10u + low);
    return 0;
}

int nf_firmware_decode(uint32_t raw, nf_firmware_version *version) {
    if (!version || raw == 0)
        return -1;

    nf_firmware_version candidate;
    uint8_t major = (uint8_t)(raw >> 24);
    uint8_t minor = (uint8_t)(raw >> 16);

    if (bcd_byte(major, &candidate.major) != 0 ||
        bcd_byte(minor, &candidate.minor) != 0)
        return -1;

    *version = candidate;
    return 0;
}
