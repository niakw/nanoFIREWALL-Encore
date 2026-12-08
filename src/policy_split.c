#include "policy_split.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

const char *nf_policy_list_filename(nf_mode mode) {
    if (mode == NF_MODE_ALLOW_INTERNET_EXCEPT) return "denylist.ini";
    if (mode == NF_MODE_BLOCK_INTERNET_EXCEPT) return "allowlist.ini";
    return NULL;
}
static int list_shape(const char *data, size_t size, const char *section,
                      int recover) {
    if (!data || !section || !size ||
        (!recover && memchr(data, 0, size))) return 0;
    int seen = 0;
    size_t pos = 0;
    while (pos < size) {
        size_t a = pos;
        while (pos < size && data[pos] != '\n') ++pos;
        size_t b = pos;
        if (pos < size) ++pos;
        if (a > b || b > size) return 0;
        for (size_t i=a;i<b;++i)
            if (data[i]=='#' || data[i]==';') { b=i; break; }
        while (a<b) {
            if (a>=size) return 0;
            if (!isspace((unsigned char)data[a])) break;
            ++a;
        }
        while (b>a) {
            if (b>size) return 0;
            if (!isspace((unsigned char)data[b-1])) break;
            --b;
        }
        if (a==b) continue;
        if (a>=size) return 0;
        if (data[a]=='[') {
            if (seen || b-a!=strlen(section) || memcmp(data+a,section,b-a))
                return 0;
            seen=1;
        } else {
            if (!seen) return 0;
            size_t eq=a;
            while (eq<b && data[eq]!='=') ++eq;
            if (eq==b) {if(recover)continue;return 0;}
            size_t end=eq;
            while (end>a && isspace((unsigned char)data[end-1])) --end;
            int domain=end-a==6&&!memcmp(data+a,"domain",6);
            int cidr=end-a==4&&!memcmp(data+a,"cidr",4);
            if(!domain&&!cidr){if(recover)continue;return 0;}
        }
    }
    return seen;
}
static nf_policy_file_result nf_policy_parse_split_internal(
    const char *global,size_t global_size,
    const char *list,size_t list_size,nf_firewall_policy *out,int recover) {
    if (!out) return NF_POLICY_FILE_SYNTAX;
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    nf_policy_file_result r=recover ?
        nf_firewall_policy_parse_recovery(global,global_size,&p) :
        nf_firewall_policy_parse(global,global_size,&p);
    if (r!=NF_POLICY_FILE_OK) { nf_firewall_policy_free(&p); return r; }
    const char *filename=nf_policy_list_filename(p.runtime.mode);
    if (!filename) {
        if (list || list_size) { nf_firewall_policy_free(&p); return NF_POLICY_FILE_MODE_LIST_MISMATCH; }
        *out=p; return NF_POLICY_FILE_OK;
    }
    const char *section=p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT ? "[denylist]" : "[allowlist]";
    if (p.allowlist_count || p.denylist_count || p.filters.rule_count || !list || !list_size) {
        nf_firewall_policy_free(&p); return NF_POLICY_FILE_MODE_LIST_MISMATCH;
    }
    nf_firewall_policy_free(&p);
    if (global_size >= NF_CONFIG_MAX_BYTES || list_size > NF_CONFIG_MAX_BYTES-global_size-1u)
        return NF_POLICY_FILE_TOO_LARGE;
    /* The two physical files can each have an encoding marker. Strip only
     * the sidecar's initial BOM in the temporary parse buffer; callers
     * continue to use original source bytes for snapshot identity. */
    if (list_size >= 3u && (unsigned char)list[0] == 0xefu &&
        (unsigned char)list[1] == 0xbbu && (unsigned char)list[2] == 0xbfu) {
        list += 3u;
        list_size -= 3u;
    }
    if (!list_shape(list,list_size,section,recover)) return NF_POLICY_FILE_MODE_LIST_MISMATCH;
    size_t total=global_size+1u+list_size;
    char *combined=malloc(total);
    if (!combined) return NF_POLICY_FILE_OOM;
    memcpy(combined,global,global_size);
    combined[global_size]='\n';
    memcpy(combined+global_size+1u,list,list_size);
    nf_firewall_policy_init(&p);
    r=recover?nf_firewall_policy_parse_recovery(combined,total,&p):
              nf_firewall_policy_parse(combined,total,&p);
    free(combined);
    if (r==NF_POLICY_FILE_OK && !p.allowlist_count && !p.denylist_count)
        r=NF_POLICY_FILE_MODE_LIST_MISMATCH;
    if (r!=NF_POLICY_FILE_OK) { nf_firewall_policy_free(&p); return r; }
    *out=p;
    return NF_POLICY_FILE_OK;
}

nf_policy_file_result nf_policy_parse_split(const char *global,size_t global_size,
    const char *list,size_t list_size,nf_firewall_policy *out){
    return nf_policy_parse_split_internal(global,global_size,list,list_size,out,0);
}
nf_policy_file_result nf_policy_parse_split_recovery(const char *global,size_t global_size,
    const char *list,size_t list_size,nf_firewall_policy *out){
    return nf_policy_parse_split_internal(global,global_size,list,list_size,out,1);
}
