#ifndef NF_INSTALL_RESOURCES_H
#define NF_INSTALL_RESOURCES_H
#include <stddef.h>

typedef struct {
    const char *name;
    const unsigned char *data;
    size_t size;
} nf_bootstrap_asset;

/* Returns a verified directory descriptor or -1. */
int nf_bootstrap_open_dir(const char *parent, const char *name);
/* Caller owns the resident lock. 0 unchanged, 1 installed, -1 refused.
 * Only missing files are published. Existing files are never replaced. */
int nf_bootstrap_install_at(int dirfd, const nf_bootstrap_asset *assets, size_t count);
int nf_standalone_install_resources(int dirfd);

/* Self-contained fallback using the already-packaged default deny snapshot.
 * This only stages a portable policy; it never touches kernel/routes/network.
 * Returns zero only for hash-verified packaged sources and a valid table. */
#include "policy_file.h"
int nf_standalone_load_safeguard(nf_firewall_policy *out);

#endif
