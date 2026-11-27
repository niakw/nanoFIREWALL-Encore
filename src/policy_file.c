#include "policy_file.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

enum { SECTION_NONE=0, SECTION_FIREWALL=1, SECTION_RULES=2 };

static char *left(char *s){while(*s&&isspace((unsigned char)*s))++s;return s;}
static void right(char *s){size_t n=strlen(s);while(n&&isspace((unsigned char)s[n-1]))s[--n]='\0';}
static int interface_valid(const char *name){
    size_t n=strlen(name);
    if(n==0||n>NF_CONFIG_INTERFACE_NAME_MAX)return 0;
    for(size_t i=0;i<n;++i){unsigned char ch=(unsigned char)name[i];
        if(!(isalnum(ch)||ch=='_'||ch=='-'||ch=='.'))return 0;}
    return 1;
}
static nf_policy_file_result add_interface(nf_firewall_policy *p,const char *name){
    if(!interface_valid(name))return NF_POLICY_FILE_BAD_INTERFACE;
    for(size_t i=0;i<p->runtime.trusted_interface_count;++i)
        if(strcmp(p->runtime.trusted_interfaces[i],name)==0)
            return NF_POLICY_FILE_DUPLICATE_INTERFACE;
    if(p->runtime.trusted_interface_count>=NF_CONFIG_MAX_TRUSTED_INTERFACES)
        return NF_POLICY_FILE_TOO_MANY_INTERFACES;
    strcpy(p->runtime.trusted_interfaces[p->runtime.trusted_interface_count++],name);
    return NF_POLICY_FILE_OK;
}
static nf_policy_file_result parse_default(const char *value,nf_action *out){
    if(strcmp(value,"allow")==0){*out=NF_ACTION_ALLOW;return NF_POLICY_FILE_OK;}
    if(strcmp(value,"deny")==0){*out=NF_ACTION_DENY;return NF_POLICY_FILE_OK;}
    return NF_POLICY_FILE_BAD_DEFAULT;
}
static nf_policy_file_result parse_reconcile(const char *value,uint32_t *out){
    if(!*value||*value=='+'||*value=='-')return NF_POLICY_FILE_BAD_RECONCILE;
    errno=0;char *end=NULL;unsigned long v=strtoul(value,&end,10);
    if(errno||!end||*end!='\0'||v<NF_CONFIG_MIN_RECONCILE_MS||
       v>NF_CONFIG_MAX_RECONCILE_MS)return NF_POLICY_FILE_BAD_RECONCILE;
    *out=(uint32_t)v;return NF_POLICY_FILE_OK;
}

void nf_firewall_policy_init(nf_firewall_policy *p){
    if(!p)return;
    memset(p,0,sizeof(*p));
    nf_config_defaults(&p->runtime);
    nf_rule_set_init(&p->filters,NF_ACTION_DENY,NF_ACTION_DENY);
}
void nf_firewall_policy_free(nf_firewall_policy *p){
    if(!p)return;
    nf_rule_set_free(&p->filters);
    memset(p,0,sizeof(*p));
}
nf_policy_file_result nf_firewall_policy_parse(const char *text,size_t length,nf_firewall_policy *out){
    if(!text||!out)return NF_POLICY_FILE_SYNTAX;
    if(length>NF_CONFIG_MAX_BYTES)return NF_POLICY_FILE_TOO_LARGE;
    if(memchr(text,'\0',length))return NF_POLICY_FILE_SYNTAX;
    char *buf=malloc(length+1u);if(!buf)return NF_POLICY_FILE_OOM;
    memcpy(buf,text,length);buf[length]='\0';

    nf_firewall_policy p;nf_firewall_policy_init(&p);
    int section=SECTION_NONE,seen_fw=0,seen_rules=0,seen_mode=0,seen_reconcile=0;
    char *cur=buf;
    while(*cur){
        char *line=cur,*nl=strchr(cur,'\n');
        if(nl){*nl='\0';cur=nl+1;}else cur+=strlen(cur);
        char *cr=strchr(line,'\r');
        if(cr){if(cr[1]!='\0'){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_SYNTAX;}*cr='\0';}
        char *comment=strpbrk(line,"#;");if(comment)*comment='\0';
        line=left(line);right(line);if(!*line)continue;
        if(*line=='['){
            size_t n=strlen(line);if(n<3||line[n-1]!=']'){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_SYNTAX;}
            line[n-1]='\0';char *name=left(line+1);right(name);
            if(strcmp(name,"firewall")==0){if(seen_fw){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_DUPLICATE_SECTION;}seen_fw=1;section=SECTION_FIREWALL;}
            else if(strcmp(name,"rules")==0){if(seen_rules){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_DUPLICATE_SECTION;}seen_rules=1;section=SECTION_RULES;}
            else {nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_UNKNOWN_SECTION;}
            continue;
        }
        if(section==SECTION_NONE){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_SYNTAX;}
        char *eq=strchr(line,'=');if(!eq){nf_firewall_policy_free(&p);free(buf);return NF_POLICY_FILE_SYNTAX;}
        *eq='\0';char *key=left(line);right(key);char *value=left(eq+1);right(value);
        nf_policy_file_result result=NF_POLICY_FILE_OK;
        if(section==SECTION_RULES){
            if(strcmp(key,"rule")!=0)result=NF_POLICY_FILE_UNKNOWN_KEY;
            else {nf_filter_rule rule;nf_rule_result rr=nf_parse_rule_line(value,&rule);
                if(rr!=NF_RULE_OK)result=NF_POLICY_FILE_BAD_RULE;
                else if(nf_rule_set_add(&p.filters,&rule)!=NF_RULE_OK)result=NF_POLICY_FILE_OOM;}
        } else if(strcmp(key,"mode")==0){
            if(seen_mode)result=NF_POLICY_FILE_DUPLICATE_KEY;
            else if(strcmp(value,"observe")==0)p.runtime.mode=NF_MODE_OBSERVE;
            else if(strcmp(value,"strict")==0)p.runtime.mode=NF_MODE_STRICT;
            else if(strcmp(value,"rules")==0)p.runtime.mode=NF_MODE_RULES;
            else result=NF_POLICY_FILE_BAD_MODE;
            if(result==NF_POLICY_FILE_OK)seen_mode=1;
        } else if(strcmp(key,"trusted_interface")==0) result=add_interface(&p,value);
        else if(strcmp(key,"reconcile_ms")==0){
            if(seen_reconcile)result=NF_POLICY_FILE_DUPLICATE_KEY;
            else result=parse_reconcile(value,&p.runtime.reconcile_ms);
            if(result==NF_POLICY_FILE_OK)seen_reconcile=1;
        } else if(strcmp(key,"default_in")==0){
            if(p.default_in_explicit)result=NF_POLICY_FILE_DUPLICATE_KEY;
            else {nf_action a;result=parse_default(value,&a);if(result==NF_POLICY_FILE_OK){p.filters.default_in=a;p.default_in_explicit=1;}}
        } else if(strcmp(key,"default_out")==0){
            if(p.default_out_explicit)result=NF_POLICY_FILE_DUPLICATE_KEY;
            else {nf_action a;result=parse_default(value,&a);if(result==NF_POLICY_FILE_OK){p.filters.default_out=a;p.default_out_explicit=1;}}
        } else result=NF_POLICY_FILE_UNKNOWN_KEY;
        if(result!=NF_POLICY_FILE_OK){nf_firewall_policy_free(&p);free(buf);return result;}
    }
    free(buf);
    if(!seen_fw){nf_firewall_policy_free(&p);return NF_POLICY_FILE_SYNTAX;}
    if(p.runtime.mode==NF_MODE_RULES&&(!p.default_in_explicit||!p.default_out_explicit)){
        nf_firewall_policy_free(&p);return NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS;}
    if(p.runtime.mode==NF_MODE_STRICT&&p.runtime.trusted_interface_count==0){
        nf_firewall_policy_free(&p);return NF_POLICY_FILE_STRICT_WITHOUT_LAN;}
    nf_firewall_policy_free(out);
    *out=p;
    return NF_POLICY_FILE_OK;
}
const char *nf_policy_file_result_name(nf_policy_file_result r){
    switch(r){
    case NF_POLICY_FILE_OK:return"OK";case NF_POLICY_FILE_TOO_LARGE:return"TOO_LARGE";
    case NF_POLICY_FILE_SYNTAX:return"SYNTAX";case NF_POLICY_FILE_UNKNOWN_SECTION:return"UNKNOWN_SECTION";
    case NF_POLICY_FILE_UNKNOWN_KEY:return"UNKNOWN_KEY";case NF_POLICY_FILE_DUPLICATE_SECTION:return"DUPLICATE_SECTION";
    case NF_POLICY_FILE_DUPLICATE_KEY:return"DUPLICATE_KEY";case NF_POLICY_FILE_BAD_MODE:return"BAD_MODE";
    case NF_POLICY_FILE_BAD_DEFAULT:return"BAD_DEFAULT";case NF_POLICY_FILE_BAD_INTERFACE:return"BAD_INTERFACE";
    case NF_POLICY_FILE_DUPLICATE_INTERFACE:return"DUPLICATE_INTERFACE";case NF_POLICY_FILE_TOO_MANY_INTERFACES:return"TOO_MANY_INTERFACES";
    case NF_POLICY_FILE_BAD_RECONCILE:return"BAD_RECONCILE";case NF_POLICY_FILE_BAD_RULE:return"BAD_RULE";
    case NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS:return"RULES_REQUIRE_DEFAULTS";case NF_POLICY_FILE_STRICT_WITHOUT_LAN:return"STRICT_WITHOUT_LAN";
    case NF_POLICY_FILE_OOM:return"OOM";default:return"UNKNOWN";}
}
