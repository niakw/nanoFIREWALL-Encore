#ifndef NANOFIREWALL_SONY_ADAPTER_H
#define NANOFIREWALL_SONY_ADAPTER_H

#include "default_route_backend.h"
#include "qualification_gate.h"
#include <stdint.h>

#define NF_SONY_INTERFACE_SCAN_MAX 16u

typedef int (*nf_sony_get_v4_fn)(uint32_t *gateway);
typedef int (*nf_sony_del_v4_fn)(void);
typedef int (*nf_sony_set_v4_fn)(const uint32_t *gateway);
typedef int (*nf_sony_get_v6_fn)(uint8_t gateway[16]);
typedef int (*nf_sony_del_v6_fn)(void);
typedef int (*nf_sony_set_v6_fn)(int interface_id,
                                 const uint8_t gateway[16]);
typedef int (*nf_sony_name_to_index_fn)(uint32_t interface_id);

typedef enum {
    NF_SONY_ADAPTER_OK = 0,
    NF_SONY_ADAPTER_UNQUALIFIED,
    NF_SONY_ADAPTER_MODULE_FAILED,
    NF_SONY_ADAPTER_SYMBOL_MISSING
} nf_sony_adapter_result;

typedef struct {
    void *module;
    nf_qualification_profile qualification;
    nf_sony_get_v4_fn get4;
    nf_sony_del_v4_fn del4;
    nf_sony_set_v4_fn set4;
    nf_sony_get_v6_fn get6;
    nf_sony_del_v6_fn del6;
    nf_sony_set_v6_fn set6;
    nf_sony_name_to_index_fn name_to_index;
} nf_sony_adapter;

/* Production constructor: refuses to resolve mutators unless the exact
 * firmware profile is qualified. */
nf_sony_adapter_result nf_sony_adapter_open(
    nf_sony_adapter *adapter,
    const nf_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor);

void nf_sony_adapter_close(nf_sony_adapter *adapter);

/* Build normalized callbacks for nf_default_route_backend. */
nf_default_route_ops nf_sony_adapter_ops(nf_sony_adapter *adapter);

const char *nf_sony_adapter_result_name(nf_sony_adapter_result result);

#endif
