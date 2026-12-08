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
/* Publish one previously validated missing file without replacing anything. */
int nf_bootstrap_publish_missing_at(int dirfd,const char *name,
                                   const unsigned char *data,size_t size);
int nf_standalone_install_resources(int dirfd);

/* Self-contained fallback using the already-packaged default deny snapshot.
 * This only stages a portable policy; it never touches kernel/routes/network.
 * Returns zero only for hash-verified packaged sources and a valid table. */
#include "policy_file.h"
int nf_standalone_load_safeguard(nf_firewall_policy *out);
/* Read-only pointer into immutable, packaged baseline. No disk IO. */
int nf_standalone_embedded_deny_base(const unsigned char **bytes,size_t *size);
/* Latest validated local DB, using immutable embedded list policy.
 * Receipt=1 only if an app-generated source checksum was verified. The
 * intact packaged baseline may be used without a receipt on first install. */
int nf_standalone_load_safeguard_latest(nf_firewall_policy *out,
    const char *db,size_t size,int verified_receipt);

/* PS5 *at compatibility path: simple checked /data child, then exclusive
 * source-bound publication via absolute paths. Never edits Payload Manager. */
int nf_bootstrap_prepare_dir_compat(const char *parent, const char *name);
/* 1 if any known user-owned resource exists; 0 for an empty first install. */
int nf_bootstrap_any_existing_path(const char *dir,
                                  const char *const *names, size_t count);
/* 1 if a previous first install is interrupted; -1 if unsafe/corrupt. */
int nf_bootstrap_path_marker_present(const char *dir);
/* Install only in empty/marked directories; marker enables safe resume. */
int nf_bootstrap_install_path(const char *dir,
                              const nf_bootstrap_asset *assets, size_t count);
/* Standalone gate with known installed-resource detection. */
int nf_standalone_install_resources_path(const char *dir);

#endif
