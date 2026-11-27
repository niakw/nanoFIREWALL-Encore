#include "sony_adapter.h"

#include <dlfcn.h>
#include <limits.h>
#include <string.h>

static int raw_success(const nf_sony_adapter *adapter,
                       nf_native_operation operation,
                       int raw) {
    return adapter &&
           nf_native_abi_raw_success(
               &adapter->qualification.native_abi,
               operation,
               (int32_t)raw);
}

static int normalized_get4(void *opaque, uint32_t *gateway) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->get4 || !gateway)
        return -1;
    return raw_success(adapter, NF_NATIVE_OP_GET_DEFAULT4,
                       adapter->get4(gateway)) ? 0 : -1;
}

static int normalized_del4(void *opaque) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->del4)
        return -1;
    return raw_success(adapter, NF_NATIVE_OP_DEL_DEFAULT4,
                       adapter->del4()) ? 0 : -1;
}

static int normalized_set4(void *opaque, const uint32_t *gateway) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->set4 || !gateway)
        return -1;
    return raw_success(adapter, NF_NATIVE_OP_SET_DEFAULT4,
                       adapter->set4(gateway)) ? 0 : -1;
}

static int normalized_get6(void *opaque, uint8_t gateway[16]) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->get6 || !gateway)
        return -1;
    return raw_success(adapter, NF_NATIVE_OP_GET_DEFAULT6,
                       adapter->get6(gateway)) ? 0 : -1;
}

static int normalized_del6(void *opaque) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->del6)
        return -1;
    return raw_success(adapter, NF_NATIVE_OP_DEL_DEFAULT6,
                       adapter->del6()) ? 0 : -1;
}

static int normalized_set6(void *opaque,
                           uint32_t native_interface_id,
                           const uint8_t gateway[16]) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->set6 || !gateway ||
        native_interface_id > INT_MAX)
        return -1;
    return raw_success(
               adapter,
               NF_NATIVE_OP_SET_DEFAULT6,
               adapter->set6((int)native_interface_id, gateway)) ? 0 : -1;
}

static int map_route_ifindex(void *opaque,
                             uint32_t route_ifindex,
                             uint32_t *native_interface_id) {
    nf_sony_adapter *adapter = opaque;
    if (!adapter || !adapter->name_to_index || !native_interface_id ||
        route_ifindex == 0 || route_ifindex > INT_MAX)
        return -1;

    uint32_t found = 0;
    int matches = 0;
    for (uint32_t native_id = 0;
         native_id < NF_SONY_INTERFACE_SCAN_MAX;
         ++native_id) {
        int raw = adapter->name_to_index(native_id);
        if (raw > 0 && (uint32_t)raw == route_ifindex) {
            found = native_id;
            ++matches;
        }
    }
    if (matches != 1)
        return -1;
    *native_interface_id = found;
    return 0;
}

nf_sony_adapter_result nf_sony_adapter_open(
    nf_sony_adapter *adapter,
    const nf_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    if (!adapter ||
        !nf_qualification_allows_mutation(
            qualification, firmware_major, firmware_minor))
        return NF_SONY_ADAPTER_UNQUALIFIED;

    memset(adapter, 0, sizeof(*adapter));
    adapter->qualification = *qualification;
    adapter->module = dlopen("libSceNet.sprx", RTLD_LAZY | RTLD_LOCAL);
    if (!adapter->module)
        return NF_SONY_ADAPTER_MODULE_FAILED;

    adapter->get4 = (nf_sony_get_v4_fn)dlsym(
        adapter->module, "sceNetConfigGetDefaultRoute");
    adapter->del4 = (nf_sony_del_v4_fn)dlsym(
        adapter->module, "sceNetConfigDelDefaultRoute");
    adapter->set4 = (nf_sony_set_v4_fn)dlsym(
        adapter->module, "sceNetConfigSetDefaultRoute");
    adapter->get6 = (nf_sony_get_v6_fn)dlsym(
        adapter->module, "sceNetConfigGetDefaultRoute6");
    adapter->del6 = (nf_sony_del_v6_fn)dlsym(
        adapter->module, "sceNetConfigDelDefaultRoute6");
    adapter->set6 = (nf_sony_set_v6_fn)dlsym(
        adapter->module, "sceNetConfigSetDefaultRoute6");
    adapter->name_to_index = (nf_sony_name_to_index_fn)dlsym(
        adapter->module, "sceNetGetNameToIndex");

    if (!adapter->get4 || !adapter->del4 || !adapter->set4 ||
        !adapter->get6 || !adapter->del6 || !adapter->set6 ||
        !adapter->name_to_index) {
        nf_sony_adapter_close(adapter);
        return NF_SONY_ADAPTER_SYMBOL_MISSING;
    }
    return NF_SONY_ADAPTER_OK;
}

void nf_sony_adapter_close(nf_sony_adapter *adapter) {
    if (!adapter)
        return;
    if (adapter->module)
        dlclose(adapter->module);
    memset(adapter, 0, sizeof(*adapter));
}

nf_default_route_ops nf_sony_adapter_ops(nf_sony_adapter *adapter) {
    nf_default_route_ops ops = {
        .get_default_v4 = normalized_get4,
        .del_default_v4 = normalized_del4,
        .set_default_v4 = normalized_set4,
        .get_default_v6 = normalized_get6,
        .del_default_v6 = normalized_del6,
        .set_default_v6 = normalized_set6,
        .route_ifindex_to_native_id = map_route_ifindex,
        .ctx = adapter,
    };
    return ops;
}

const char *nf_sony_adapter_result_name(nf_sony_adapter_result result) {
    switch (result) {
    case NF_SONY_ADAPTER_OK: return "OK";
    case NF_SONY_ADAPTER_UNQUALIFIED: return "UNQUALIFIED";
    case NF_SONY_ADAPTER_MODULE_FAILED: return "MODULE_FAILED";
    case NF_SONY_ADAPTER_SYMBOL_MISSING: return "SYMBOL_MISSING";
    default: return "UNKNOWN";
    }
}
