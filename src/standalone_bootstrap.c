/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "install_resources.h"
#include "active_base.h"
#include "active_table.h"
#include "policy_split.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "domain_ip_database.h"
#include "bootstrap_assets.inc"

int nf_standalone_install_resources(int dirfd) {
    /* Once a full policy has been loaded successfully, do not resurrect a
     * missing database from the older embedded snapshot. Missing data must
     * be detected as a fault and considered for no_internet safeguard. */
    /* A user-owned partial installation is not an empty first install.
     * Do not silently restore a removed DB when its mode receipt was also
     * removed/corrupted: doing so could revive an obsolete default-ALLOW
     * deny table. A genuinely empty runtime directory is bootstrappable. */
    static const char *const existing[]={
        "safeguard-mode.bin", "nanofirewall.ini", "deny-ip.db",
        "allow-ip.db", "denylist.ini", "allowlist.ini", "nanofirewall.log"
    };
    struct stat prior;
    for(size_t i=0;i<sizeof(existing)/sizeof(existing[0]);++i) {
        if(fstatat(dirfd,existing[i],&prior,AT_SYMLINK_NOFOLLOW)==0)
            return 0;
        if(errno!=ENOENT)return -1;
    }
    return nf_bootstrap_install_at(dirfd, nf_embedded_assets,
            sizeof(nf_embedded_assets)/sizeof(nf_embedded_assets[0]));
}


/* Absolute-path compatibility install. The interrupted-install marker is
 * checked first so a partial first run can be resumed byte-for-byte; an
 * ordinary user-installed profile is NEVER silently replenished. */
int nf_standalone_install_resources_path(const char *dir) {
    static const char *const existing[] = {
        "safeguard-mode.bin", "nanofirewall.ini", "deny-ip.db",
        "allow-ip.db", "denylist.ini", "allowlist.ini", "nanofirewall.log"
    };
    int interrupted = nf_bootstrap_path_marker_present(dir);
    if (interrupted < 0) return -1;
    if (!interrupted) {
        int prior = nf_bootstrap_any_existing_path(dir, existing,
                sizeof(existing)/sizeof(existing[0]));
        if (prior != 0) return prior > 0 ? 0 : -1;
    }
    return nf_bootstrap_install_path(dir, nf_embedded_assets,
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
int nf_standalone_embedded_deny_base(const unsigned char **bytes,size_t *size){
    const nf_bootstrap_asset *asset=asset_named("deny-ip.db");
    if(!bytes||!size||!asset||!asset->data||!asset->size)return -1;
    *bytes=asset->data;*size=asset->size;return 0;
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

int nf_standalone_load_safeguard_latest(nf_firewall_policy *out,
        const char *db,size_t size,int verified_receipt) {
    static const char defaults[] =
        "[firewall]\nmode=allow_internet_except\nblock_wan=true\nreconcile_ms=250\n";
    const nf_bootstrap_asset *list=asset_named("denylist.ini");
    const nf_bootstrap_asset *baseline=asset_named("deny-ip.db");
    if(!out||!db||!size||!list||!baseline)return -1;
    /* We do not trust a silently substituted source. A valid local receipt
     * represents a DB the runtime previously validated. The baseline must
     * still match the exact build bytes. */
    if(!verified_receipt&&
       (size!=baseline->size||memcmp(db,baseline->data,size)))return -1;
    nf_firewall_policy packaged;
    nf_firewall_policy_init(&packaged);
    int packaged_ok=nf_standalone_load_safeguard(&packaged)==0;
    nf_firewall_policy_free(&packaged);
    if(!packaged_ok)return -1;
    nf_firewall_policy candidate;
    nf_firewall_policy_init(&candidate);
    int ok=nf_policy_parse_split(defaults,sizeof(defaults)-1u,
             (const char *)list->data,list->size,&candidate)==NF_POLICY_FILE_OK &&
           candidate.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT &&
           nf_config_wan_rewrite_enabled(&candidate.runtime) &&
           nf_domain_ip_apply(&candidate,db,size)==0 &&
           candidate.base_cidr_count>0 &&
           candidate.base_cidr_count<=NF_CIDR_TABLE_MAX_ENTRIES;
    if(!ok){nf_firewall_policy_free(&candidate);return -1;}
    candidate.domain_database_loaded=1;
    *out=candidate;
    return 0;
}
