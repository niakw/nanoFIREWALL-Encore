#include "policy_file.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "official_domain_names.inc"

static int official_contains(const char *const *names,size_t count,const char *name) {
    size_t lo=0,hi=count;
    while(lo<hi){size_t mid=lo+(hi-lo)/2;int cmp=strcmp(names[mid],name);if(cmp<0)lo=mid+1;else hi=mid;}
    return lo<count&&!strcmp(names[lo],name);
}
/* Immutable shipped inventory includes exact names AND wildcard ownership.
 * A missing IP row is never permission to resolve an official name locally. */
/* A removed exact shipped selector remains excluded even if a broader
 * shipped wildcard is still selected. Other DB names follow wildcard
 * matching normally. The INI is the persistent source of local exceptions. */
int nf_policy_base_domain_selected(const nf_firewall_policy *p,const char *name) {
    if(!p||!name)return 0;
    const nf_domain_list *list;
    const char *const *official;size_t count;
    if(p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT){list=&p->deny_domains;official=official_deny_names;count=sizeof(official_deny_names)/sizeof(*official_deny_names);}
    else if(p->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT){list=&p->allow_domains;official=official_allow_names;count=sizeof(official_allow_names)/sizeof(*official_allow_names);}
    else return 0;
    if(official_contains(official,count,name)) {
        for(size_t i=0;i<list->count;++i)if(!strcmp(list->items[i],name))return 1;
        return 0;
    }
    return nf_domain_list_match(list,name,NULL);
}
int nf_policy_custom_eligible(const nf_firewall_policy *p,size_t index) {
    if(!p)return 0;
    const nf_domain_list *list;
    const char *const *official;size_t count;
    if(p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT){
        list=&p->deny_domains;official=official_deny_names;
        count=sizeof(official_deny_names)/sizeof(*official_deny_names);
    }else if(p->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT){
        list=&p->allow_domains;official=official_allow_names;
        count=sizeof(official_allow_names)/sizeof(*official_allow_names);
    }else return 0;
    if(index>=list->count)return 0;
    const char *name=list->items[index];
    /* A genuinely new exact selector is locally fillable even if it matches
     * an official wildcard.  Shipped exact names stay owned by the weekly
     * intelligence pipeline and do not create a boot-time DNS sweep. */
    return !strchr(name,'*')&&!official_contains(official,count,name)&&
           !nf_domain_list_match(&p->base_dns_names,name,NULL);
}
size_t nf_policy_custom_count(const nf_firewall_policy *p) {
    if(!p)return 0;
    size_t n=p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?p->deny_domains.count:p->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT?p->allow_domains.count:0;
    size_t count=0;for(size_t i=0;i<n;++i)if(nf_policy_custom_eligible(p,i))++count;return count;
}

enum {
    SECTION_NONE=0,
    SECTION_FIREWALL,
    SECTION_RULES,
    SECTION_ALLOWLIST,
    SECTION_DENYLIST
};

static char *left(char *s) {
    while (*s && isspace((unsigned char)*s)) ++s;
    return s;
}

static void right(char *s) {
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
}

static int interface_valid(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > NF_CONFIG_INTERFACE_NAME_MAX)
        return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.'))
            return 0;
    }
    return 1;
}

static nf_policy_file_result add_interface(nf_firewall_policy *p,
                                           const char *name) {
    if (!interface_valid(name))
        return NF_POLICY_FILE_BAD_INTERFACE;
    for (size_t i = 0; i < p->runtime.trusted_interface_count; ++i)
        if (strcmp(p->runtime.trusted_interfaces[i], name) == 0)
            return NF_POLICY_FILE_DUPLICATE_INTERFACE;
    if (p->runtime.trusted_interface_count >= NF_CONFIG_MAX_TRUSTED_INTERFACES)
        return NF_POLICY_FILE_TOO_MANY_INTERFACES;
    {
        size_t n = strlen(name);
        char *destination =
            p->runtime.trusted_interfaces[p->runtime.trusted_interface_count];

        if (n > NF_CONFIG_INTERFACE_NAME_MAX)
            return NF_POLICY_FILE_BAD_INTERFACE;
        memcpy(destination, name, n);
        destination[n] = '\0';
        ++p->runtime.trusted_interface_count;
    }
    return NF_POLICY_FILE_OK;
}

static nf_policy_file_result parse_default(const char *value,
                                           nf_action *out) {
    if (strcmp(value, "allow") == 0) {
        *out = NF_ACTION_ALLOW;
        return NF_POLICY_FILE_OK;
    }
    if (strcmp(value, "deny") == 0) {
        *out = NF_ACTION_DENY;
        return NF_POLICY_FILE_OK;
    }
    return NF_POLICY_FILE_BAD_DEFAULT;
}

static nf_policy_file_result parse_reconcile(const char *value,
                                             uint32_t *out) {
    if (!*value || *value == '+' || *value == '-')
        return NF_POLICY_FILE_BAD_RECONCILE;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(value, &end, 10);
    if (errno || !end || *end != '\0' ||
        v < NF_CONFIG_MIN_RECONCILE_MS ||
        v > NF_CONFIG_MAX_RECONCILE_MS)
        return NF_POLICY_FILE_BAD_RECONCILE;
    *out = (uint32_t)v;
    return NF_POLICY_FILE_OK;
}

static nf_policy_file_result parse_dns_profile(nf_firewall_policy *p,
                                               const char *value) {
    if (p->dns_profile_explicit)
        return NF_POLICY_FILE_DUPLICATE_KEY;
    if (strcmp(value, "none") != 0 &&
        strcmp(value, "nanodns") != 0 &&
        strcmp(value, "nanodns4096") != 0)
        return NF_POLICY_FILE_BAD_DNS_PROFILE;
    {
        size_t n = strlen(value);
        if (n > NF_POLICY_DNS_PROFILE_MAX)
            return NF_POLICY_FILE_BAD_DNS_PROFILE;
        memcpy(p->companion_dns_profile, value, n);
        p->companion_dns_profile[n] = '\0';
    }
    p->dns_profile_explicit = 1;
    return NF_POLICY_FILE_OK;
}

static nf_policy_file_result add_list_cidr(nf_firewall_policy *p,
                                           nf_action action,
                                           const char *value) {
    nf_filter_rule rule;
    memset(&rule, 0, sizeof(rule));
    rule.action = action;
    rule.direction = NF_DIR_OUT;
    rule.protocol = NF_PROTO_ANY;
    rule.source.any = 1;
    rule.source.family = NF_RULE_AF_ANY;
    rule.source_ports.any = 1;
    rule.destination_ports.any = 1;
    rule.any_interface = 1;

    size_t initial_rules=p->filters.rule_count;
    nf_rule_result parsed = nf_parse_cidr(value, &rule.destination);
    if (parsed != NF_RULE_OK)
        return NF_POLICY_FILE_BAD_RULE;

    rule.family = rule.destination.family;
    parsed = nf_rule_set_add(&p->filters, &rule);
    if (parsed == NF_RULE_TOO_MANY)
        return NF_POLICY_FILE_BAD_RULE;
    if (parsed != NF_RULE_OK)
        return NF_POLICY_FILE_OOM;
    rule.direction=NF_DIR_IN;
    rule.source=rule.destination;
    rule.destination=(nf_cidr){.any=1,.family=NF_RULE_AF_ANY};
    parsed=nf_rule_set_add(&p->filters,&rule);
    if(parsed!=NF_RULE_OK){
        /* An isolated malformed/over-limit CIDR must not leave only an
         * outbound half of its bidirectional rule in a recovered policy. */
        p->filters.rule_count=initial_rules;
        return parsed==NF_RULE_TOO_MANY?NF_POLICY_FILE_BAD_RULE:
              NF_POLICY_FILE_OOM;
    }

    if (action == NF_ACTION_ALLOW)
        ++p->allowlist_count;
    else
        ++p->denylist_count;
    return NF_POLICY_FILE_OK;
}


static nf_policy_file_result add_list_domain(nf_firewall_policy *p,
                                             nf_action action,
                                             const char *value) {
    nf_domain_list *list =
        action == NF_ACTION_ALLOW ? &p->allow_domains : &p->deny_domains;
    nf_domain_result added = nf_domain_list_add(list, value);
    if (added == NF_DOMAIN_OOM)
        return NF_POLICY_FILE_OOM;
    if (added != NF_DOMAIN_OK)
        return NF_POLICY_FILE_BAD_DOMAIN;

    if (action == NF_ACTION_ALLOW)
        ++p->allowlist_count;
    else
        ++p->denylist_count;
    return NF_POLICY_FILE_OK;
}
void nf_firewall_policy_init(nf_firewall_policy *p) {
    if (!p)
        return;
    memset(p, 0, sizeof(*p));
    nf_config_defaults(&p->runtime);
    nf_rule_set_init(&p->filters, NF_ACTION_DENY, NF_ACTION_DENY);
    nf_domain_list_init(&p->allow_domains);
    nf_domain_list_init(&p->deny_domains);
    nf_domain_list_init(&p->base_dns_names);
    strcpy(p->companion_dns_profile, "none");
}

void nf_firewall_policy_free(nf_firewall_policy *p) {
    if (!p)
        return;
    nf_rule_set_free(&p->filters);
    nf_domain_list_free(&p->allow_domains);
    nf_domain_list_free(&p->deny_domains);
    nf_domain_list_free(&p->base_dns_names);
    free(p->base_cidrs);
    memset(p, 0, sizeof(*p));
}

static nf_policy_file_result nf_firewall_policy_parse_internal(
    const char *text,size_t length,nf_firewall_policy *out,int recover) {
    if (!text || !out)
        return NF_POLICY_FILE_SYNTAX;
    if (length > NF_CONFIG_MAX_BYTES)
        return NF_POLICY_FILE_TOO_LARGE;
    if (!recover && memchr(text, '\0', length))
        return NF_POLICY_FILE_SYNTAX;

    /* UTF-8 BOM is encoding metadata, not an INI token. */
    if (length >= 3u && (unsigned char)text[0] == 0xefu &&
        (unsigned char)text[1] == 0xbbu && (unsigned char)text[2] == 0xbfu) {
        text += 3u;
        length -= 3u;
    }

    char *buf = malloc(length + 1u);
    if (!buf)
        return NF_POLICY_FILE_OOM;
    memcpy(buf, text, length);
    buf[length] = '\0';

    /* The recovery reader consumes complete physical rows, not C-strings
     * derived from an untrusted file. Embedded NUL/controls invalidate only
     * their own row; all bytes are consumed, and the row is quarantined
     * before str* parsing. Conservatively mark it security-sensitive:
     * default-ALLOW must use verified safeguard if an intended deny was
     * corrupted. Strict validation remains byte-exact and rejecting. */
    size_t corrupt_rows=0;
    if(recover){
        for(size_t begin=0;begin<length;){
            size_t end=begin;
            while(end<length && buf[end]!='\n')++end;
            int invalid=0;
            for(size_t k=begin;k<end;++k){
                unsigned char c=(unsigned char)buf[k];
                if(c==0 || (c<32 && c!='\t' && c!='\r') || c==127){
                    invalid=1;
                    break;
                }
            }
            if(invalid){
                for(size_t k=begin;k<end;++k)buf[k]=' ';
                if(begin<end)buf[begin]='#';
                ++corrupt_rows;
            }
            begin=end<length?end+1u:end;
        }
    }

    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    p.skipped_lines=corrupt_rows;
    p.skipped_sensitive_lines=corrupt_rows;
    int section = SECTION_NONE;
    int seen_fw = 0, seen_rules = 0, seen_allow = 0, seen_deny = 0;
    int seen_mode = 0, seen_reconcile = 0, seen_qualification = 0, seen_debug = 0, seen_block_wan = 0, seen_update_dns = 0;

    char *cur = buf;
    while (*cur) {
        char *line = cur;
        char *nl = strchr(cur, '\n');
        if (nl) {
            *nl = '\0';
            cur = nl + 1;
        } else {
            cur += strlen(cur);
        }

        char *cr = strchr(line, '\r');
        if (cr) {
            if (cr[1] != '\0') {
                if(recover){
                    ++p.skipped_lines;
                    if(section==SECTION_DENYLIST||section==SECTION_ALLOWLIST||
                       section==SECTION_RULES)++p.skipped_sensitive_lines;
                    continue;
                }
                nf_firewall_policy_free(&p);
                free(buf);
                return NF_POLICY_FILE_SYNTAX;
            }
            *cr = '\0';
        }

        char *comment = strpbrk(line, "#;");
        if (comment)
            *comment = '\0';
        line = left(line);
        right(line);
        if (!*line)
            continue;

        if (*line == '[') {
            size_t n = strlen(line);
            if (n < 3 || line[n - 1] != ']') {
                nf_firewall_policy_free(&p);
                free(buf);
                return NF_POLICY_FILE_SYNTAX;
            }
            line[n - 1] = '\0';
            char *name = left(line + 1);
            right(name);

            if (strcmp(name, "firewall") == 0) {
                if (seen_fw) {
                    nf_firewall_policy_free(&p);
                    free(buf);
                    return NF_POLICY_FILE_DUPLICATE_SECTION;
                }
                seen_fw = 1;
                section = SECTION_FIREWALL;
            } else if (strcmp(name, "rules") == 0) {
                if (seen_rules) {
                    nf_firewall_policy_free(&p);
                    free(buf);
                    return NF_POLICY_FILE_DUPLICATE_SECTION;
                }
                seen_rules = 1;
                section = SECTION_RULES;
            } else if (strcmp(name, "allowlist") == 0) {
                if (seen_allow) {
                    nf_firewall_policy_free(&p);
                    free(buf);
                    return NF_POLICY_FILE_DUPLICATE_SECTION;
                }
                seen_allow = 1;
                section = SECTION_ALLOWLIST;
            } else if (strcmp(name, "denylist") == 0) {
                if (seen_deny) {
                    nf_firewall_policy_free(&p);
                    free(buf);
                    return NF_POLICY_FILE_DUPLICATE_SECTION;
                }
                seen_deny = 1;
                section = SECTION_DENYLIST;
            } else {
                nf_firewall_policy_free(&p);
                free(buf);
                return NF_POLICY_FILE_UNKNOWN_SECTION;
            }
            continue;
        }

        if (section == SECTION_NONE) {
            /* No valid section/mode to attach a rule to: cannot safely guess
             * a policy. Main startup will select its verified safeguard. */
            nf_firewall_policy_free(&p);
            free(buf);
            return NF_POLICY_FILE_SYNTAX;
        }

        char *eq = strchr(line, '=');
        if (!eq) {
            if(recover){
                ++p.skipped_lines;
                if(section==SECTION_DENYLIST||section==SECTION_ALLOWLIST||
                   section==SECTION_RULES)++p.skipped_sensitive_lines;
                continue;
            }
            nf_firewall_policy_free(&p);
            free(buf);
            return NF_POLICY_FILE_SYNTAX;
        }
        *eq = '\0';
        char *key = left(line);
        right(key);
        char *value = left(eq + 1);
        right(value);

        nf_policy_file_result result = NF_POLICY_FILE_OK;

        if (section == SECTION_RULES) {
            if (strcmp(key, "rule") != 0) {
                result = NF_POLICY_FILE_UNKNOWN_KEY;
            } else {
                nf_filter_rule rule;
                nf_rule_result rr = nf_parse_rule_line(value, &rule);
                if (rr != NF_RULE_OK)
                    result = NF_POLICY_FILE_BAD_RULE;
                else {
                    rr = nf_rule_set_add(&p.filters, &rule);
                    if (rr == NF_RULE_TOO_MANY)
                        result = NF_POLICY_FILE_BAD_RULE;
                    else if (rr != NF_RULE_OK)
                        result = NF_POLICY_FILE_OOM;
                }
            }
        } else if (section == SECTION_ALLOWLIST ||
                   section == SECTION_DENYLIST) {
            nf_action action =
                section == SECTION_ALLOWLIST ? NF_ACTION_ALLOW : NF_ACTION_DENY;
            if (strcmp(key, "cidr") == 0) {
                result = add_list_cidr(&p, action, value);
            } else if (strcmp(key, "domain") == 0) {
                result = add_list_domain(&p, action, value);
            } else {
                result = NF_POLICY_FILE_UNKNOWN_KEY;
            }
        } else if (strcmp(key, "mode") == 0) {
            if (seen_mode) {
                result = NF_POLICY_FILE_DUPLICATE_KEY;
            } else if (strcmp(value, "observe") == 0) {
                p.runtime.mode = NF_MODE_OBSERVE;
            } else if (strcmp(value, "strict") == 0 ||
                       strcmp(value, "no_internet") == 0) {
                p.runtime.mode = NF_MODE_NO_INTERNET;
            } else if (strcmp(value, "block_internet_except") == 0) {
                p.runtime.mode = NF_MODE_BLOCK_INTERNET_EXCEPT;
            } else if (strcmp(value, "allow_internet_except") == 0) {
                p.runtime.mode = NF_MODE_ALLOW_INTERNET_EXCEPT;
            } else if (strcmp(value, "rules") == 0) {
                p.runtime.mode = NF_MODE_RULES;
            } else {
                result = NF_POLICY_FILE_BAD_MODE;
            }
            if (result == NF_POLICY_FILE_OK)
                seen_mode = 1;
        } else if (strcmp(key, "qualification_observe") == 0) {
            if (seen_qualification)
                result = NF_POLICY_FILE_DUPLICATE_KEY;
            else if (strcmp(value, "0") == 0 || strcmp(value, "1") == 0) {
                p.qualification_observe = value[0] == '1';
                seen_qualification = 1;
            } else
                result = NF_POLICY_FILE_SYNTAX;
        } else if (strcmp(key, "trusted_interface") == 0) {
            result = add_interface(&p, value);
        } else if (strcmp(key, "debug") == 0) {
            if(seen_debug)result=NF_POLICY_FILE_DUPLICATE_KEY;
            else if(!strcmp(value,"0")||!strcmp(value,"1")){
                p.runtime.debug=(uint8_t)(value[0]=='1');seen_debug=1;
            }else result=NF_POLICY_FILE_BAD_DEBUG;
        } else if (strcmp(key, "update_dns") == 0) {
            if (seen_update_dns) result = NF_POLICY_FILE_DUPLICATE_KEY;
            else if (!strcmp(value, "system") || !strcmp(value, "nanodns")) {
                p.runtime.update_use_nanodns = !strcmp(value, "nanodns");
                seen_update_dns = 1;
            } else result = NF_POLICY_FILE_BAD_UPDATE_DNS;
        } else if (strcmp(key, "block_wan") == 0) {
            if (seen_block_wan) result = NF_POLICY_FILE_DUPLICATE_KEY;
            else if (!strcmp(value, "true") || !strcmp(value, "1")) {
                p.runtime.block_wan = 1u; seen_block_wan = 1;
            } else if (!strcmp(value, "false") || !strcmp(value, "0")) {
                p.runtime.block_wan = 0u; seen_block_wan = 1;
            } else result = NF_POLICY_FILE_BAD_BLOCK_WAN;
        } else if (strcmp(key, "reconcile_ms") == 0) {
            if (seen_reconcile) {
                result = NF_POLICY_FILE_DUPLICATE_KEY;
            } else {
                result = parse_reconcile(value, &p.runtime.reconcile_ms);
            }
            if (result == NF_POLICY_FILE_OK)
                seen_reconcile = 1;
        } else if (strcmp(key, "default_in") == 0) {
            if (p.default_in_explicit) {
                result = NF_POLICY_FILE_DUPLICATE_KEY;
            } else {
                nf_action action;
                result = parse_default(value, &action);
                if (result == NF_POLICY_FILE_OK) {
                    p.filters.default_in = action;
                    p.default_in_explicit = 1;
                }
            }
        } else if (strcmp(key, "default_out") == 0) {
            if (p.default_out_explicit) {
                result = NF_POLICY_FILE_DUPLICATE_KEY;
            } else {
                nf_action action;
                result = parse_default(value, &action);
                if (result == NF_POLICY_FILE_OK) {
                    p.filters.default_out = action;
                    p.default_out_explicit = 1;
                }
            }
        } else if (strcmp(key, "companion_dns_profile") == 0) {
            result = parse_dns_profile(&p, value);
        } else {
            result = NF_POLICY_FILE_UNKNOWN_KEY;
        }

        if (result != NF_POLICY_FILE_OK) {
            /* Never silently invent a mode or a default firewall action:
             * malformed/duplicate control-flow fields require safeguard.
             * Invalid isolated list/rule entries are skipped; a sensitive
             * skip is recorded and will not admit a default-ALLOW policy. */
            int critical_control=(section==SECTION_FIREWALL &&
                (!strcmp(key,"mode") || !strcmp(key,"default_in") ||
                 !strcmp(key,"default_out")));
            if(recover && !critical_control && result!=NF_POLICY_FILE_OOM){
                ++p.skipped_lines;
                if(section==SECTION_DENYLIST||section==SECTION_ALLOWLIST||
                   section==SECTION_RULES)++p.skipped_sensitive_lines;
                continue;
            }
            nf_firewall_policy_free(&p);
            free(buf);
            return result;
        }
    }

    free(buf);
    /* Observe is a legal explicit mode, but silently defaulting to OBSERVE
     * after a typo in mode= would falsely claim the firewall is protecting
     * the console. Missing mode therefore uses startup SAFEGUARD. */
    if (recover && !seen_mode) {
        nf_firewall_policy_free(&p);
        return NF_POLICY_FILE_BAD_MODE;
    }
    if (!seen_fw) {
        nf_firewall_policy_free(&p);
        return NF_POLICY_FILE_SYNTAX;
    }

    switch (p.runtime.mode) {
    case NF_MODE_NO_INTERNET:
        if (p.allowlist_count || p.denylist_count ||
            p.filters.rule_count ||
            p.default_in_explicit || p.default_out_explicit) {
            nf_firewall_policy_free(&p);
            return NF_POLICY_FILE_MODE_LIST_MISMATCH;
        }
        p.filters.default_in = NF_ACTION_DENY;
        p.filters.default_out = NF_ACTION_DENY;
        break;

    case NF_MODE_BLOCK_INTERNET_EXCEPT:
        if (p.denylist_count ||
            p.default_in_explicit || p.default_out_explicit) {
            nf_firewall_policy_free(&p);
            return NF_POLICY_FILE_MODE_LIST_MISMATCH;
        }
        p.filters.default_in = NF_ACTION_DENY;
        p.filters.default_out = NF_ACTION_DENY;
        break;

    case NF_MODE_ALLOW_INTERNET_EXCEPT:
        if (p.allowlist_count ||
            p.default_in_explicit || p.default_out_explicit) {
            nf_firewall_policy_free(&p);
            return NF_POLICY_FILE_MODE_LIST_MISMATCH;
        }
        p.filters.default_in = NF_ACTION_ALLOW;
        p.filters.default_out = NF_ACTION_ALLOW;
        break;

    case NF_MODE_RULES:
        if (p.allowlist_count || p.denylist_count ||
            !p.default_in_explicit || !p.default_out_explicit) {
            nf_firewall_policy_free(&p);
            return NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS;
        }
        break;

    case NF_MODE_OBSERVE:
        break;

    default:
        nf_firewall_policy_free(&p);
        return NF_POLICY_FILE_BAD_MODE;
    }

    *out = p;
    return NF_POLICY_FILE_OK;
}

nf_policy_file_result nf_firewall_policy_parse(
    const char *text,size_t length,nf_firewall_policy *out){
    return nf_firewall_policy_parse_internal(text,length,out,0);
}
nf_policy_file_result nf_firewall_policy_parse_recovery(
    const char *text,size_t length,nf_firewall_policy *out){
    return nf_firewall_policy_parse_internal(text,length,out,1);
}

const char *nf_policy_file_result_name(nf_policy_file_result r) {
    switch (r) {
    case NF_POLICY_FILE_OK: return "OK";
    case NF_POLICY_FILE_TOO_LARGE: return "TOO_LARGE";
    case NF_POLICY_FILE_SYNTAX: return "SYNTAX";
    case NF_POLICY_FILE_UNKNOWN_SECTION: return "UNKNOWN_SECTION";
    case NF_POLICY_FILE_UNKNOWN_KEY: return "UNKNOWN_KEY";
    case NF_POLICY_FILE_DUPLICATE_SECTION: return "DUPLICATE_SECTION";
    case NF_POLICY_FILE_DUPLICATE_KEY: return "DUPLICATE_KEY";
    case NF_POLICY_FILE_BAD_MODE: return "BAD_MODE";
    case NF_POLICY_FILE_BAD_DEFAULT: return "BAD_DEFAULT";
    case NF_POLICY_FILE_BAD_INTERFACE: return "BAD_INTERFACE";
    case NF_POLICY_FILE_DUPLICATE_INTERFACE: return "DUPLICATE_INTERFACE";
    case NF_POLICY_FILE_TOO_MANY_INTERFACES: return "TOO_MANY_INTERFACES";
    case NF_POLICY_FILE_BAD_RECONCILE: return "BAD_RECONCILE";
    case NF_POLICY_FILE_BAD_RULE: return "BAD_RULE";
    case NF_POLICY_FILE_BAD_DOMAIN: return "BAD_DOMAIN";
    case NF_POLICY_FILE_BAD_DNS_PROFILE: return "BAD_DNS_PROFILE";
    case NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS: return "RULES_REQUIRE_DEFAULTS";
    case NF_POLICY_FILE_MODE_LIST_MISMATCH: return "MODE_LIST_MISMATCH";
    case NF_POLICY_FILE_STRICT_WITHOUT_LAN: return "STRICT_WITHOUT_LAN";
    case NF_POLICY_FILE_OOM: return "OOM";
    case NF_POLICY_FILE_BAD_DEBUG: return "BAD_DEBUG";
    case NF_POLICY_FILE_BAD_BLOCK_WAN: return "BAD_BLOCK_WAN";
    case NF_POLICY_FILE_BAD_UPDATE_DNS: return "BAD_UPDATE_DNS";
    default: return "UNKNOWN";
    }
}
