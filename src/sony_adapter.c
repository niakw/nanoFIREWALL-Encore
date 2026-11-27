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
    nf_sony_adapter *a = opaque;
    if (!a || !a->get4 || !gateway || !a->net_initialized)
        return -1;
    return raw_success(a, NF_NATIVE_OP_GET_DEFAULT4,
                       a->get4(gateway)) ? 0 : -1;
}
static int normalized_del4(void *opaque) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->del4 || !a->net_initialized)
        return -1;
    return raw_success(a, NF_NATIVE_OP_DEL_DEFAULT4, a->del4()) ? 0 : -1;
}
static int normalized_set4(void *opaque, const uint32_t *gateway) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->set4 || !gateway || !a->net_initialized)
        return -1;
    return raw_success(a, NF_NATIVE_OP_SET_DEFAULT4,
                       a->set4(gateway)) ? 0 : -1;
}
static int normalized_get6(void *opaque, uint8_t gateway[16]) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->get6 || !gateway || !a->net_initialized)
        return -1;
    return raw_success(a, NF_NATIVE_OP_GET_DEFAULT6,
                       a->get6(gateway)) ? 0 : -1;
}
static int normalized_del6(void *opaque) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->del6 || !a->net_initialized)
        return -1;
    return raw_success(a, NF_NATIVE_OP_DEL_DEFAULT6, a->del6()) ? 0 : -1;
}
static int normalized_set6(void *opaque,
                           uint32_t native_interface_id,
                           const uint8_t gateway[16]) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->set6 || !gateway || !a->net_initialized ||
        native_interface_id > INT_MAX)
        return -1;
    return raw_success(
               a, NF_NATIVE_OP_SET_DEFAULT6,
               a->set6((int)native_interface_id, gateway)) ? 0 : -1;
}

static int map_route_ifindex(void *opaque,
                             uint32_t route_ifindex,
                             uint32_t *native_interface_id) {
    nf_sony_adapter *a = opaque;
    if (!a || !a->name_to_index || !native_interface_id ||
        !a->net_initialized || route_ifindex == 0 ||
        route_ifindex > INT_MAX)
        return -1;

    uint32_t found = 0;
    int matches = 0;
    for (uint32_t native_id = 0;
         native_id < NF_SONY_INTERFACE_SCAN_MAX;
         ++native_id) {
        int raw = a->name_to_index(native_id);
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
    nf_sony_adapter *a,
    const nf_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    if (!a ||
        !nf_qualification_allows_mutation(
            qualification, firmware_major, firmware_minor))
        return NF_SONY_ADAPTER_UNQUALIFIED;

    memset(a, 0, sizeof(*a));
    a->qualification = *qualification;
    a->module = dlopen("libSceNet.sprx", RTLD_LAZY | RTLD_LOCAL);
    if (!a->module)
        return NF_SONY_ADAPTER_MODULE_FAILED;

    a->net_init = (nf_sony_net_init_fn)dlsym(a->module, "sceNetInit");
    a->net_term = (nf_sony_net_term_fn)dlsym(a->module, "sceNetTerm");
    a->get4 = (nf_sony_get_v4_fn)dlsym(
        a->module, "sceNetConfigGetDefaultRoute");
    a->del4 = (nf_sony_del_v4_fn)dlsym(
        a->module, "sceNetConfigDelDefaultRoute");
    a->set4 = (nf_sony_set_v4_fn)dlsym(
        a->module, "sceNetConfigSetDefaultRoute");
    a->get6 = (nf_sony_get_v6_fn)dlsym(
        a->module, "sceNetConfigGetDefaultRoute6");
    a->del6 = (nf_sony_del_v6_fn)dlsym(
        a->module, "sceNetConfigDelDefaultRoute6");
    a->set6 = (nf_sony_set_v6_fn)dlsym(
        a->module, "sceNetConfigSetDefaultRoute6");
    a->name_to_index = (nf_sony_name_to_index_fn)dlsym(
        a->module, "sceNetGetNameToIndex");

    if (!a->net_init || !a->net_term ||
        !a->get4 || !a->del4 || !a->set4 ||
        !a->get6 || !a->del6 || !a->set6 ||
        !a->name_to_index) {
        (void)nf_sony_adapter_close(a);
        return NF_SONY_ADAPTER_SYMBOL_MISSING;
    }

    int raw = a->net_init();
    if (!raw_success(a, NF_NATIVE_OP_NET_INIT, raw)) {
        dlclose(a->module);
        memset(a, 0, sizeof(*a));
        return NF_SONY_ADAPTER_NET_INIT_FAILED;
    }
    a->net_initialized = 1;
    return NF_SONY_ADAPTER_OK;
}

int nf_sony_adapter_close(nf_sony_adapter *a) {
    if (!a)
        return -1;

    int result = 0;
    if (a->net_initialized) {
        if (!a->net_term ||
            !raw_success(a, NF_NATIVE_OP_NET_TERM, a->net_term()))
            result = -1;
        a->net_initialized = 0;
    }
    if (a->module)
        dlclose(a->module);
    memset(a, 0, sizeof(*a));
    return result;
}

nf_default_route_ops nf_sony_adapter_ops(nf_sony_adapter *a) {
    nf_default_route_ops ops = {
        .get_default_v4 = normalized_get4,
        .del_default_v4 = normalized_del4,
        .set_default_v4 = normalized_set4,
        .get_default_v6 = normalized_get6,
        .del_default_v6 = normalized_del6,
        .set_default_v6 = normalized_set6,
        .route_ifindex_to_native_id = map_route_ifindex,
        .ctx = a,
    };
    return ops;
}

const char *nf_sony_adapter_result_name(nf_sony_adapter_result result) {
    switch (result) {
    case NF_SONY_ADAPTER_OK: return "OK";
    case NF_SONY_ADAPTER_UNQUALIFIED: return "UNQUALIFIED";
    case NF_SONY_ADAPTER_MODULE_FAILED: return "MODULE_FAILED";
    case NF_SONY_ADAPTER_SYMBOL_MISSING: return "SYMBOL_MISSING";
    case NF_SONY_ADAPTER_NET_INIT_FAILED: return "NET_INIT_FAILED";
    default: return "UNKNOWN";
    }
}
