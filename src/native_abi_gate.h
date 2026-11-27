#ifndef NANOFIREWALL_NATIVE_ABI_GATE_H
#define NANOFIREWALL_NATIVE_ABI_GATE_H

#include <stdint.h>

#define NF_NATIVE_ABI_PROFILE_SCHEMA 1u

typedef enum {
    NF_NATIVE_OP_GET_DEFAULT4 = 0,
    NF_NATIVE_OP_DEL_DEFAULT4,
    NF_NATIVE_OP_SET_DEFAULT4,
    NF_NATIVE_OP_GET_DEFAULT6,
    NF_NATIVE_OP_DEL_DEFAULT6,
    NF_NATIVE_OP_SET_DEFAULT6,
    NF_NATIVE_OP_COUNT
} nf_native_operation;

typedef struct {
    uint32_t schema;
    uint8_t hardware_qualified;
    uint8_t firmware_major;
    uint8_t firmware_minor;
    uint8_t success_known[NF_NATIVE_OP_COUNT];
    int32_t success_raw[NF_NATIVE_OP_COUNT];
} nf_native_abi_profile;

typedef enum {
    NF_NATIVE_ABI_OK = 0,
    NF_NATIVE_ABI_BAD_INPUT,
    NF_NATIVE_ABI_BAD_SCHEMA,
    NF_NATIVE_ABI_NOT_HARDWARE_QUALIFIED,
    NF_NATIVE_ABI_WRONG_FIRMWARE,
    NF_NATIVE_ABI_INCOMPLETE
} nf_native_abi_result;

/* Strict v1 requires a complete firmware-13.60 hardware profile before any
 * route mutation backend is allowed to bind. Getter-only calibration may fill
 * some entries but can never satisfy this gate by itself. */
nf_native_abi_result nf_native_abi_validate_for_1360(
    const nf_native_abi_profile *profile);

int nf_native_abi_raw_success(
    const nf_native_abi_profile *profile,
    nf_native_operation operation,
    int32_t raw);

const char *nf_native_abi_result_name(nf_native_abi_result result);

#endif
