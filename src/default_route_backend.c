#include "default_route_backend.h"
#include <string.h>

enum {
    TOKEN_MAGIC_0 = 'N',
    TOKEN_MAGIC_1 = 'F',
    TOKEN_MAGIC_2 = 'R',
    TOKEN_VERSION = 1,
    TOKEN_HEADER = 10
};

static void store_u32(uint8_t *dst, uint32_t v) {
    memcpy(dst, &v, sizeof(v));
}
static uint32_t load_u32(const uint8_t *src) {
    uint32_t v;
    memcpy(&v, src, sizeof(v));
    return v;
}

static int token_build(nf_restore_token *token, nf_family family,
                       uint32_t interface_id, const uint8_t *gateway,
                       size_t gateway_len) {
    if (!token || !gateway ||
        (gateway_len != 4 && gateway_len != 16) ||
        TOKEN_HEADER + gateway_len > NF_RESTORE_TOKEN_BYTES)
        return -1;

    memset(token, 0, sizeof(*token));
    token->bytes[0] = TOKEN_MAGIC_0;
    token->bytes[1] = TOKEN_MAGIC_1;
    token->bytes[2] = TOKEN_MAGIC_2;
    token->bytes[3] = TOKEN_VERSION;
    token->bytes[4] = (uint8_t)family;
    token->bytes[5] = (uint8_t)gateway_len;
    store_u32(&token->bytes[6], interface_id);
    memcpy(&token->bytes[TOKEN_HEADER], gateway, gateway_len);
    token->length = TOKEN_HEADER + gateway_len;
    return 0;
}

static int token_parse(const nf_restore_token *token, nf_family *family,
                       uint32_t *interface_id, const uint8_t **gateway,
                       size_t *gateway_len) {
    if (!token || token->length < TOKEN_HEADER ||
        token->length > NF_RESTORE_TOKEN_BYTES ||
        token->bytes[0] != TOKEN_MAGIC_0 ||
        token->bytes[1] != TOKEN_MAGIC_1 ||
        token->bytes[2] != TOKEN_MAGIC_2 ||
        token->bytes[3] != TOKEN_VERSION)
        return -1;

    size_t len = token->bytes[5];
    if ((len != 4 && len != 16) || TOKEN_HEADER + len != token->length)
        return -1;

    nf_family f = (nf_family)token->bytes[4];
    if ((f == NF_AF_IPV4 && len != 4) ||
        (f == NF_AF_IPV6 && len != 16))
        return -1;

    *family = f;
    *interface_id = load_u32(&token->bytes[6]);
    *gateway = &token->bytes[TOKEN_HEADER];
    *gateway_len = len;
    return 0;
}

int nf_default_backend_remove(void *opaque, size_t route_index,
                              nf_restore_token *token) {
    nf_default_route_backend *backend = opaque;
    if (!backend || !token || !backend->routes ||
        route_index >= backend->route_count)
        return NF_REMOVE_FAILED_NO_CHANGE;

    const nf_route *route = &backend->routes[route_index];
    if (route->kind != NF_ROUTE_DEFAULT ||
        !route->mutable_by_native_backend)
        return NF_REMOVE_FAILED_NO_CHANGE;

    if (route->family == NF_AF_IPV4) {
        uint32_t gateway;
        if (!backend->ops.get_default_v4 || !backend->ops.del_default_v4 ||
            !backend->ops.set_default_v4)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (backend->ops.get_default_v4(backend->ops.ctx, &gateway) != 0)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (token_build(token, route->family, 0,
                        (const uint8_t *)&gateway, sizeof(gateway)) != 0)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (backend->ops.del_default_v4(backend->ops.ctx) != 0) {
            memset(token, 0, sizeof(*token));
            return NF_REMOVE_FAILED_UNKNOWN;
        }
        return 0;
    }

    if (route->family == NF_AF_IPV6) {
        uint8_t gateway[16];
        uint32_t native_interface_id;
        if (!backend->ops.get_default_v6 || !backend->ops.del_default_v6 ||
            !backend->ops.set_default_v6 ||
            !backend->ops.route_ifindex_to_native_id)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (backend->ops.route_ifindex_to_native_id(
                backend->ops.ctx, route->interface_id,
                &native_interface_id) != 0)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (backend->ops.get_default_v6(backend->ops.ctx, gateway) != 0)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (token_build(token, route->family, native_interface_id,
                        gateway, sizeof(gateway)) != 0)
            return NF_REMOVE_FAILED_NO_CHANGE;
        if (backend->ops.del_default_v6(backend->ops.ctx) != 0) {
            memset(token, 0, sizeof(*token));
            return NF_REMOVE_FAILED_UNKNOWN;
        }
        return 0;
    }

    return NF_REMOVE_FAILED_NO_CHANGE;
}

int nf_default_backend_restore(void *opaque, const nf_restore_token *token) {
    nf_default_route_backend *backend = opaque;
    nf_family family;
    uint32_t interface_id;
    const uint8_t *gateway;
    size_t gateway_len;

    if (!backend ||
        token_parse(token, &family, &interface_id, &gateway, &gateway_len) != 0)
        return -1;

    if (family == NF_AF_IPV4) {
        uint32_t value;
        if (!backend->ops.set_default_v4 || gateway_len != sizeof(value))
            return -1;
        memcpy(&value, gateway, sizeof(value));
        return backend->ops.set_default_v4(backend->ops.ctx, &value);
    }

    if (family == NF_AF_IPV6) {
        if (!backend->ops.set_default_v6 || gateway_len != 16)
            return -1;
        return backend->ops.set_default_v6(
            backend->ops.ctx, interface_id, gateway);
    }

    return -1;
}

int nf_default_backend_verify(void *opaque) {
    nf_default_route_backend *backend = opaque;
    if (!backend || !backend->verify_no_wan)
        return -1;
    return backend->verify_no_wan(backend->verify_ctx);
}

nf_backend nf_default_backend_bind(nf_default_route_backend *backend) {
    nf_backend b = {
        .remove_route = nf_default_backend_remove,
        .restore_route = nf_default_backend_restore,
        .verify_no_wan = nf_default_backend_verify,
        .ctx = backend,
    };
    return b;
}
