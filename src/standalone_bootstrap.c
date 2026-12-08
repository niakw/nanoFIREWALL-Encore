/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "install_resources.h"
#include "active_base.h"
#include "active_table.h"
#include "policy_split.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include "bootstrap_assets.inc"

int nf_standalone_install_resources(int dirfd) {
    return nf_bootstrap_install_at(dirfd, nf_embedded_assets,
            sizeof(nf_embedded_assets)/sizeof(nf_embedded_assets[0]));
}

/* Immutable build resources: these do not depend on writable INI/DB files.
 * The packaged NFA1 and NFT1 hashes must agree with the exact source bytes.
 * No DNS, HTTPS, filesystem writes, packet mutation or heuristic recovery. */
static const nf_bootstrap_asset *asset_named(const char *name) {
    for (size_t i = 0; i < sizeof(nf_embedded_assets)/sizeof(nf_embedded_assets[0]); ++i)
        if (!strcmp(nf_embedded_assets[i].name, name)) return &nf_embedded_assets[i];
    return NULL;
}
int nf_standalone_load_safeguard(nf_firewall_policy *out) {
    static const char defaults[] =
        "[firewall]\nmode=allow_internet_except\nblock_wan=true\nreconcile_ms=250\n";
    const nf_bootstrap_asset *list=asset_named("denylist.ini");
    const nf_bootstrap_asset *db=asset_named("deny-ip.db");
    const nf_bootstrap_asset *official=asset_named("deny-official-active.db");
    const nf_bootstrap_asset *active=asset_named("deny-active.db");
    if (!out || !list || !db || !official || !active) return -1;
    nf_firewall_policy candidate;
    nf_firewall_policy_init(&candidate);
    nf_cidr *table=NULL;
    size_t count=0;
    nf_action action=NF_ACTION_ALLOW;
    int valid=nf_policy_parse_split(defaults,sizeof(defaults)-1u,
                (const char *)list->data,list->size,&candidate)==NF_POLICY_FILE_OK &&
         candidate.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT &&
         nf_config_wan_rewrite_enabled(&candidate.runtime) &&
         !candidate.filters.rule_count &&
         nf_active_base_decode(&candidate,(const char *)list->data,list->size,
                (const char *)db->data,db->size,official->data,official->size)==0 &&
         candidate.domain_database_loaded && candidate.base_cidr_count>0 &&
         nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
                official->data,official->size,NULL,0,0,(uint64_t)time(NULL),
                active->data,active->size,&table,&count,&action)==0 &&
         action==NF_ACTION_DENY && count>0;
    /* The compact runtime can materialize from the verified NFA1 CIDRs;
     * NFT1 is checked here solely to reject inconsistent packaged assets. */
    free(table);
    if(!valid){nf_firewall_policy_free(&candidate);return -1;}
    *out=candidate;
    return 0;
}
