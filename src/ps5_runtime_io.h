#ifndef NANOFIREWALL_PS5_RUNTIME_IO_H
#define NANOFIREWALL_PS5_RUNTIME_IO_H

#include "config.h"
#include "policy_file.h"
#include "runtime_core.h"
#include "status_wire.h"
#include "dynamic_ipset.h"
#include <stdint.h>

#define NF_PS5_RUNTIME_DIR "/data/nanofirewall"
#define NF_PS5_CONFIG_PATH NF_PS5_RUNTIME_DIR "/nanofirewall.ini"
#define NF_PS5_LOCK_PATH NF_PS5_RUNTIME_DIR "/nanofirewall.lock"
#define NF_PS5_STATUS_PATH NF_PS5_RUNTIME_DIR "/status.bin"

typedef struct {
    uint64_t boot_sec;
    uint64_t boot_usec;
    uint32_t heartbeat_ms;
    char path[256];
} nf_ps5_status_context;

int nf_ps5_load_config(const char *path, nf_config *config);
int nf_ps5_load_policy(const char *path, nf_firewall_policy *policy);
/* Durable admission receipts: source integrity, not a cryptographic signature. */
int nf_ps5_safeguard_load_last_mode(nf_mode *out);
int nf_ps5_safeguard_save_last_mode(nf_mode mode);
int nf_ps5_safeguard_is_base_verified(nf_mode mode,const char *base,size_t size);
int nf_ps5_safeguard_mark_base_verified(nf_mode mode,const char *base,size_t size);
int nf_ps5_safeguard_read_verified_backup(nf_mode mode,char **out,size_t *size);
int nf_ps5_safeguard_embedded_baseline_allowed(nf_mode mode,
                                               const char *base,size_t size);
int nf_ps5_read_base(nf_mode,char **,size_t *);
/* 0 unchanged, 1 prepared, -1 failed; no native mutation. */
int nf_ps5_prepare_official_if_changed(nf_mode);
int nf_ps5_save_base(void *,const char *,size_t);
int nf_ps5_load_custom(const nf_firewall_policy *,uint64_t,uint64_t,nf_dynamic_ipset *);
int nf_ps5_save_custom(const nf_firewall_policy *,uint64_t,uint64_t,const nf_dynamic_ipset *);
int nf_ps5_load_or_prepare_active_table(
    const nf_firewall_policy *,uint64_t,uint64_t,
    nf_cidr **,size_t *,nf_action *);
int nf_ps5_load_notfound(nf_mode,nf_domain_list *);
int nf_ps5_save_notfound(nf_mode,const nf_domain_list *);
int nf_ps5_lock_acquire(const char *path, int *fd_out);
void nf_ps5_lock_release(int *fd);

int nf_ps5_status_init(nf_ps5_status_context *ctx,
                       const char *path,
                       uint32_t heartbeat_ms);

int nf_ps5_publish_status(void *ctx,
                          nf_controller_state state,
                          nf_runtime_result reason,
                          uint64_t sequence);

int nf_ps5_publish_status_kind(void *ctx,
                               nf_controller_state state,
                               nf_status_policy_kind policy_kind,
                               uint64_t sequence);

void nf_ps5_status_remove(const nf_ps5_status_context *ctx);

#endif
