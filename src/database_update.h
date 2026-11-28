#ifndef NF_DATABASE_UPDATE_H
#define NF_DATABASE_UPDATE_H
#include "packet_runtime.h"
#define NF_DB_MANIFEST_HEADER "# nanoFirewall domain-ip manifest v1\n"
typedef struct { size_t size; unsigned char sha256[32]; } nf_db_entry;
typedef int (*nf_db_fetch_fn)(void *,const char *,char *,size_t,size_t *);
typedef int (*nf_db_save_fn)(void *,const char *,size_t);
int nf_db_mode_supported(nf_mode mode);
int nf_db_manifest_entry(const char *,size_t,nf_mode,nf_db_entry *);
int nf_db_verify(const nf_db_entry *,const char *,size_t);
/* 0 unchanged; 1 verified replacement bytes; -1 failure. */
int nf_db_fetch_update(nf_mode,const char *,size_t,nf_db_fetch_fn,void *,char **,size_t *);
/* Validate and adopt a desired policy; caller persists only after convergence. */
nf_packet_runtime_result nf_db_stage_active(nf_packet_runtime *,nf_firewall_policy *,const char *,size_t,uint64_t);
#endif
