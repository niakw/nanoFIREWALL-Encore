#ifndef NANOFIREWALL_CONFIG_H
#define NANOFIREWALL_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#define NF_CONFIG_MAX_BYTES (256u * 1024u)
#define NF_CONFIG_MAX_TRUSTED_INTERFACES 4u
#define NF_CONFIG_INTERFACE_NAME_MAX 15u
#define NF_CONFIG_DEFAULT_RECONCILE_MS 250u
#define NF_CONFIG_MIN_RECONCILE_MS 50u
#define NF_CONFIG_MAX_RECONCILE_MS 5000u

typedef enum {
    NF_MODE_OBSERVE = 0,
    NF_MODE_NO_INTERNET = 1,
    NF_MODE_BLOCK_INTERNET_EXCEPT = 2,
    NF_MODE_ALLOW_INTERNET_EXCEPT = 3,
    NF_MODE_RULES = 4
} nf_mode;

#define NF_MODE_STRICT NF_MODE_NO_INTERNET

typedef struct {
    nf_mode mode;
    char trusted_interfaces[NF_CONFIG_MAX_TRUSTED_INTERFACES]
                           [NF_CONFIG_INTERFACE_NAME_MAX + 1u];
    size_t trusted_interface_count;
    uint32_t reconcile_ms;
    uint8_t debug;
    uint8_t block_wan;
    uint8_t update_use_nanodns;
} nf_config;

typedef enum {
    NF_CONFIG_OK = 0,
    NF_CONFIG_TOO_LARGE,
    NF_CONFIG_SYNTAX,
    NF_CONFIG_UNKNOWN_SECTION,
    NF_CONFIG_UNKNOWN_KEY,
    NF_CONFIG_DUPLICATE_SECTION,
    NF_CONFIG_DUPLICATE_KEY,
    NF_CONFIG_BAD_MODE,
    NF_CONFIG_BAD_INTERFACE,
    NF_CONFIG_DUPLICATE_INTERFACE,
    NF_CONFIG_TOO_MANY_INTERFACES,
    NF_CONFIG_BAD_RECONCILE,
    NF_CONFIG_STRICT_WITHOUT_LAN,
    NF_CONFIG_BAD_DEBUG,
    NF_CONFIG_BAD_BLOCK_WAN,
    NF_CONFIG_BAD_UPDATE_DNS
} nf_config_result;

void nf_config_defaults(nf_config *config);
/* Whether this mode requests the existing route-rewrite path. */
int nf_config_wan_rewrite_enabled(const nf_config *config);
nf_config_result nf_config_parse(const char *text, size_t length,
                                 nf_config *config);
const char *nf_config_result_name(nf_config_result result);

#endif
