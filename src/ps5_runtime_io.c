#include "ps5_runtime_io.h"

#include "status_wire.h"
#include "policy_split.h"
#include "domain_ip_database.h"
#include "active_base.h"
#include "active_table.h"
#include "policy_materialize.h"
#include "custom_ip_cache.h"
#include "runtime_log.h"
#include "safeguard_state.h"
#ifdef NF_STANDALONE_BOOTSTRAP
#include "install_resources.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int write_all(int fd, const uint8_t *data, size_t length) {
    while (length) {
        ssize_t n = write(fd, data, length);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        data += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static int runtime_dir_is_safe(void) {
    int fd=open(NF_PS5_RUNTIME_DIR,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return -1;
    struct stat st;
    int ok=fstat(fd,&st)==0&&S_ISDIR(st.st_mode);
    close(fd);
    return ok?0:-1;
}

int nf_ps5_load_config(const char *path, nf_config *config) {
    if (!path || !config || runtime_dir_is_safe() != 0)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 ||
        (uint64_t)st.st_size > NF_CONFIG_MAX_BYTES) {
        close(fd);
        return -1;
    }

    size_t length = (size_t)st.st_size;
    char *buffer = malloc(length);
    if (!buffer) {
        close(fd);
        return -1;
    }

    size_t offset = 0;
    while (offset < length) {
        ssize_t n = read(fd, buffer + offset, length - offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            free(buffer);
            close(fd);
            return -1;
        }
        offset += (size_t)n;
    }
    close(fd);

    nf_config_result result = nf_config_parse(buffer, length, config);
    memset(buffer, 0, length);
    free(buffer);
    return result == NF_CONFIG_OK ? 0 : -1;
}


enum {
    NF_READ_BYTES_OK=0,
    NF_READ_BYTES_MISSING=1,
    NF_READ_BYTES_ERROR=-1
};

static int read_bytes_status_limit(const char *path,char **out,size_t *length,size_t maximum) {
    if(!path||!out||!length||!maximum){errno=EINVAL;return NF_READ_BYTES_ERROR;}
    *out=NULL;*length=0;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return errno==ENOENT?NF_READ_BYTES_MISSING:NF_READ_BYTES_ERROR;
    struct stat st;
    if(fstat(fd,&st)!=0){
        int saved=errno;close(fd);errno=saved;return NF_READ_BYTES_ERROR;
    }
    if(!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size<=0){
        close(fd);errno=EINVAL;return NF_READ_BYTES_ERROR;
    }
    if((uint64_t)st.st_size>maximum){
        close(fd);errno=EFBIG;return NF_READ_BYTES_ERROR;
    }
    size_t size=(size_t)st.st_size,offset=0;
    char *buffer=malloc(size);
    if(!buffer){int saved=errno;close(fd);errno=saved;return NF_READ_BYTES_ERROR;}
    while(offset<size){
        ssize_t n=read(fd,buffer+offset,size-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){int saved=n<0?errno:EIO;free(buffer);close(fd);errno=saved;return NF_READ_BYTES_ERROR;}
        offset+=(size_t)n;
    }
    char extra;ssize_t tail;
    do{tail=read(fd,&extra,1);}while(tail<0&&errno==EINTR);
    int saved=tail<0?errno:0;
    if(close(fd)!=0&&tail==0){tail=-1;saved=errno;}
    if(tail!=0){free(buffer);errno=saved?saved:EFBIG;return NF_READ_BYTES_ERROR;}
    *out=buffer;*length=size;return NF_READ_BYTES_OK;
}
static int read_policy_bytes_status(const char *path,char **out,size_t *length) {
    return read_bytes_status_limit(path,out,length,NF_CONFIG_MAX_BYTES);
}
static int read_active_base_bytes_status(const char *path,char **out,size_t *length) {
    return read_bytes_status_limit(path,out,length,NF_ACTIVE_BASE_MAX);
}
static int read_active_base_bytes(const char *path,char **out,size_t *length) {
    return read_active_base_bytes_status(path,out,length)==NF_READ_BYTES_OK?0:-1;
}
static int read_database_bytes_status(const char *path,char **out,size_t *length) {
    return read_bytes_status_limit(path,out,length,NF_DOMAIN_IP_DB_MAX_BYTES);
}
static int read_policy_bytes(const char *path,char **out,size_t *length) {
    return read_policy_bytes_status(path,out,length)==NF_READ_BYTES_OK?0:-1;
}
static int read_database_bytes(const char *path,char **out,size_t *length) {
    return read_database_bytes_status(path,out,length)==NF_READ_BYTES_OK?0:-1;
}
static int existing_regular_file_status(const char *path) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat st;
    int ok=fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1;
    close(fd);
    return ok?1:-1;
}

/* Checked mode receipt preserves no_internet when the selected INI later
 * becomes unreadable; corrupted receipt never authorizes a permissive mode. */
#define NF_MODE_RECEIPT_PATH NF_PS5_RUNTIME_DIR "/safeguard-mode.bin"
static const char *base_backup_path(nf_mode mode){
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?
           NF_PS5_RUNTIME_DIR "/deny-ip-recovery.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?
           NF_PS5_RUNTIME_DIR "/allow-ip-recovery.db":NULL;
}
static const char *base_receipt_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?
           NF_PS5_RUNTIME_DIR "/deny-ip-verified.bin":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?
           NF_PS5_RUNTIME_DIR "/allow-ip-verified.bin":NULL;
}
static int save_receipt(const char *path,const unsigned char *data,size_t size) {
    if(!path||!data||!size||size>NF_SAFEGUARD_BASE_RECORD_SIZE||
       runtime_dir_is_safe()!=0||existing_regular_file_status(path)<0)return -1;
    char *prior=NULL;size_t prior_size=0;
    int status=read_bytes_status_limit(path,&prior,&prior_size,size);
    if(status==NF_READ_BYTES_OK&&prior_size==size&&!memcmp(prior,data,size)){
        free(prior);return 0;
    }
    free(prior);
    char tmp[256];
    int n=snprintf(tmp,sizeof(tmp),"%s.prepare.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,data,size);
    if(!rc)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(!rc)rc=rename(tmp,path);
    if(rc)unlink(tmp);
    return rc;
}
int nf_ps5_safeguard_load_last_mode(nf_mode *out) {
    if(!out||runtime_dir_is_safe()!=0)return -1;
    char *bytes=NULL;size_t count=0;
    int status=read_bytes_status_limit(NF_MODE_RECEIPT_PATH,&bytes,
                                       &count,NF_SAFEGUARD_MODE_RECORD_SIZE);
    int rc=status==NF_READ_BYTES_OK?
           nf_safeguard_mode_decode(bytes,count,out):-1;
    free(bytes);return rc;
}
int nf_ps5_safeguard_save_last_mode(nf_mode mode) {
    unsigned char record[NF_SAFEGUARD_MODE_RECORD_SIZE];
    if(nf_safeguard_mode_encode(mode,record)!=0)return -1;
    return save_receipt(NF_MODE_RECEIPT_PATH,record,sizeof(record));
}
int nf_ps5_safeguard_is_base_verified(nf_mode mode,const char *base,size_t size){
    const char *path=base_receipt_path(mode);
    if(!path||!base||!size||runtime_dir_is_safe()!=0)return 0;
    char *record=NULL;size_t n=0;
    int status=read_bytes_status_limit(path,&record,&n,NF_SAFEGUARD_BASE_RECORD_SIZE);
    int ok=status==NF_READ_BYTES_OK&&
           nf_safeguard_base_matches(mode,base,size,record,n);
    free(record);return ok;
}
/* Persist the full, previously validated source before changing its
 * receipt. A stale copy must not be used after a newer base was verified. */
static int save_base_recovery_copy(const char *path,const char *data,size_t size){
    if(!path||!data||!size||size>NF_DOMAIN_IP_DB_MAX_BYTES||
       runtime_dir_is_safe()!=0||existing_regular_file_status(path)<0)return -1;
    char *prior=NULL;size_t length=0;
    int present=read_database_bytes_status(path,&prior,&length);
    if(present==NF_READ_BYTES_OK){
        int same=length==size&&!memcmp(prior,data,size);
        free(prior);
        if(same)return 0;
    }else if(present==NF_READ_BYTES_ERROR)return -1;
    char tmp[256];
    int n=snprintf(tmp,sizeof(tmp),"%s.prepare.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,(const uint8_t *)data,size);
    if(!rc)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(!rc)rc=rename(tmp,path);
    if(rc)unlink(tmp);
    return rc;
}
int nf_ps5_safeguard_mark_base_verified(nf_mode mode,const char *base,size_t size){
    const char *receipt=base_receipt_path(mode),*backup=base_backup_path(mode);
    unsigned char record[NF_SAFEGUARD_BASE_RECORD_SIZE];
    if(!receipt||!backup||nf_safeguard_base_encode(mode,base,size,record)!=0)return -1;
    if(save_base_recovery_copy(backup,base,size)!=0)return -1;
    return save_receipt(receipt,record,sizeof(record));
}
int nf_ps5_safeguard_read_verified_backup(nf_mode mode,char **out,size_t *size){
    const char *path=base_backup_path(mode);
    if(!out||!size||!path||runtime_dir_is_safe()!=0)return -1;
    *out=NULL;*size=0;
    if(read_database_bytes_status(path,out,size)!=NF_READ_BYTES_OK)return -1;
    if(!nf_ps5_safeguard_is_base_verified(mode,*out,*size)){
        free(*out);*out=NULL;*size=0;return -1;
    }
    return 0;
}
/* Do not roll back a previous remote update to old packaged bytes. */
int nf_ps5_safeguard_embedded_baseline_allowed(nf_mode mode,
                                               const char *base,size_t size){
    const char *path=base_receipt_path(mode);
    if(!path||!base||!size||runtime_dir_is_safe()!=0)return 0;
    char *receipt=NULL;size_t length=0;
    int status=read_bytes_status_limit(path,&receipt,&length,
                                       NF_SAFEGUARD_BASE_RECORD_SIZE);
    if(status==NF_READ_BYTES_MISSING){
        /* An existing recovery copy without its receipt may be newer than
         * the packaged baseline: refuse an unproven downgrade. */
        const char *backup=base_backup_path(mode);
        return backup&&existing_regular_file_status(backup)==0;
    }
    int allowed=status==NF_READ_BYTES_OK&&
                nf_safeguard_base_matches(mode,base,size,receipt,length);
    free(receipt);
    return allowed;
}

static const char *official_active_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/deny-official-active.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/allow-official-active.db":NULL;
}
/* Publication is separate from kernel access. Compare bytes, then fsync and
 * rename the complete candidate; never write an existing snapshot in place. */
static int save_official_active(const char *path,const char *data,size_t size){
    if(!path||!data||!size||size>NF_ACTIVE_BASE_MAX||runtime_dir_is_safe()!=0)return -1;
    char *old=NULL;size_t old_size=0;
    int existing=read_active_base_bytes_status(path,&old,&old_size);
    if(existing==NF_READ_BYTES_ERROR)return -1;
    if(existing==NF_READ_BYTES_OK){
        int same=old_size==size&&!memcmp(old,data,size);free(old);
        if(same)return 0;
    }
    char tmp[256];int n=snprintf(tmp,sizeof(tmp),"%s.prepare.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,(const uint8_t *)data,size);
    if(!rc)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(!rc)rc=rename(tmp,path);
    if(rc)unlink(tmp);
    return rc;
}
static int load_or_prepare_official(nf_firewall_policy *p,const char *list,size_t ln,const char *db,size_t dn){
    const char *path=official_active_path(p->runtime.mode);
    if(!path)return -1;
    char *prepared=NULL;size_t n=0;
    if(read_active_base_bytes(path,&prepared,&n)==0&&nf_active_base_decode(p,list,ln,db,dn,prepared,n)==0){
        free(prepared);
        nf_log_printf("[nanofirewall] official-active=HIT entries=%zu; no matching or compaction\n",p->base_cidr_count);
        return 0;
    }
    free(prepared);prepared=NULL;
    /* Explicit preparation on a changed/missing/corrupt source snapshot only.
     * No native control calls occur here. No stale snapshot is installed. */
    if(nf_domain_ip_apply(p,db,dn)!=0||
       nf_active_base_encode(p,list,ln,db,dn,&prepared,&n)!=0)return -1;
    int rc=save_official_active(path,prepared,n);free(prepared);
    if(rc)return -1;
    p->domain_database_loaded=1;
    nf_log_printf("[nanofirewall] official-active=PREPARED entries=%zu\n",p->base_cidr_count);
    return 0;
}
#ifdef NF_STANDALONE_BOOTSTRAP
/* No network requests; only a genuinely missing selected DB is restorable.
 * A verified local mirror wins. The bundled snapshot is a last known
 * baseline, never a license to discard a recorded newer update. */
static int restore_missing_deny_database(void){
    const unsigned char *baseline=NULL;
    size_t baseline_size=0;
    if(nf_standalone_embedded_deny_base(&baseline,&baseline_size)!=0)return -1;
    char *recent=NULL;size_t recent_size=0;
    const unsigned char *candidate=NULL;size_t candidate_size=0;
    const char *origin=NULL;
    nf_firewall_policy check;
    nf_firewall_policy_init(&check);
    if(nf_ps5_safeguard_read_verified_backup(NF_MODE_ALLOW_INTERNET_EXCEPT,
                                              &recent,&recent_size)==0 &&
       nf_standalone_load_safeguard_latest(&check,recent,recent_size,1)==0){
        candidate=(const unsigned char *)recent;
        candidate_size=recent_size;origin="latest-validated-copy";
    }else{
        nf_firewall_policy_free(&check);
        nf_firewall_policy_init(&check);
        if(nf_ps5_safeguard_embedded_baseline_allowed(
              NF_MODE_ALLOW_INTERNET_EXCEPT,(const char *)baseline,baseline_size) &&
           nf_standalone_load_safeguard_latest(&check,
              (const char *)baseline,baseline_size,0)==0){
            candidate=baseline;
            candidate_size=baseline_size;origin="packaged-verified-baseline";
        }
    }
    nf_firewall_policy_free(&check);
    int rc=-1;
    if(candidate){
        int fd=open(NF_PS5_RUNTIME_DIR,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if(fd>=0){
            rc=nf_bootstrap_publish_missing_at(fd,"deny-ip.db",
                                               candidate,candidate_size);
            close(fd);
        }
    }
    if(rc==0)
        nf_log_printf("[nanofirewall] database-auto-repair=RESTORED source=%s mode=allow_internet_except; subsequent policy load required\n",origin);
    else
        nf_log_puts("[nanofirewall] database-auto-repair=REFUSED_OR_FAILED; continuing to safeguard");
    free(recent);
    return rc;
}
#endif

int nf_ps5_load_policy(const char *path, nf_firewall_policy *policy) {
    if (!path || !policy || runtime_dir_is_safe()!=0) {
        nf_log_puts("[nanofirewall] ERROR stage=config reason=invalid-runtime-directory-or-arguments; no policy loaded");
        return -1;
    }
    char *global=NULL,*list=NULL;
    size_t global_size=0,list_size=0;
    if (read_policy_bytes(path,&global,&global_size)!=0) {
        int saved=errno;
        nf_log_printf("[nanofirewall] ERROR stage=config file=%s reason=read-failed errno=%d (%s)\n",
                      path,saved,strerror(saved));
        return -1;
    }
    nf_log_printf("[nanofirewall] INFO stage=config file=%s bytes=%zu\n",path,global_size);
    nf_firewall_policy initial;
    nf_firewall_policy_init(&initial);
    nf_policy_file_result result=nf_firewall_policy_parse_recovery(global,global_size,&initial);
    if (result!=NF_POLICY_FILE_OK) {
        nf_log_printf("[nanofirewall] ERROR stage=config file=%s parser=%s; no rules applied\n",
                      path,nf_policy_file_result_name(result));
        nf_firewall_policy_free(&initial); free(global); return -1;
    }
    const char *filename=nf_policy_list_filename(initial.runtime.mode);
    nf_log_printf("[nanofirewall] INFO stage=config parsed=OK mode=%d trusted-interfaces=%zu reconcile-ms=%u\n",
                  (int)initial.runtime.mode,initial.runtime.trusted_interface_count,
                  (unsigned)initial.runtime.reconcile_ms);
    for(size_t i=0;i<initial.runtime.trusted_interface_count;++i)
        nf_log_printf("[nanofirewall] INFO stage=config trusted-interface[%zu]=%s (not yet verified)\n",
                      i,initial.runtime.trusted_interfaces[i]);
    if(!initial.runtime.trusted_interface_count)
        nf_log_puts("[nanofirewall] INFO stage=config LAN=automatic-private-connected-prefixes; no interface name assumed");
    nf_firewall_policy_free(&initial);
    if (filename) {
        char full[256];
        int n=snprintf(full,sizeof(full),"%s/%s",NF_PS5_RUNTIME_DIR,filename);
        if (n<0 || (size_t)n>=sizeof(full) || read_policy_bytes(full,&list,&list_size)!=0) {
            int saved=errno;
            nf_log_printf("[nanofirewall] ERROR stage=list file=%s reason=unavailable errno=%d (%s); no rules applied\n",
                          filename,saved,strerror(saved));
            free(global); return -1;
        }
    }
    result=nf_policy_parse_split_recovery(global,global_size,list,list_size,policy);
    free(global);
    nf_log_printf("[nanofirewall] selected-list=%s parse=%s\n",
        filename?filename:"none",nf_policy_file_result_name(result));
    if (result!=NF_POLICY_FILE_OK) {free(list);return -1;}
    if(policy->skipped_lines){
        nf_log_printf("[nanofirewall] WARNING stage=config-recovery ignored-invalid-lines=%zu sensitive=%zu; partial rules retained\n",
                      policy->skipped_lines,policy->skipped_sensitive_lines);
    }
    /* The default-ALLOW firewall cannot ignore an intended denial without
     * risking traffic escape. Keep valid entries in the parsed candidate,
     * but request the last-mode verified SAFEGUARD instead of admitting an
     * incomplete selective default-ALLOW policy. */
    if(policy->skipped_sensitive_lines &&
       (policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT ||
        (policy->runtime.mode==NF_MODE_RULES &&
         (policy->filters.default_in==NF_ACTION_ALLOW ||
          policy->filters.default_out==NF_ACTION_ALLOW)))){
        nf_log_puts("[nanofirewall] WARNING selective-deny=INCOMPLETE; switching to verified safeguard instead of silently opening traffic");
        nf_firewall_policy_free(policy);
        free(list);
        return -1;
    }
    if (filename) {
        int deny=policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT;
        const char *db=deny?NF_PS5_RUNTIME_DIR "/deny-ip.db":NF_PS5_RUNTIME_DIR "/allow-ip.db";
        char *bytes=NULL;size_t size=0;
        int database_state=read_database_bytes_status(db,&bytes,&size);
        int auto_repaired=0;
#ifdef NF_STANDALONE_BOOTSTRAP
        if(deny && database_state==NF_READ_BYTES_MISSING){
            nf_log_puts("[nanofirewall] database=ABSENT; attempting missing-only automatic local reinstallation");
            if(restore_missing_deny_database()==0){
                auto_repaired=1;
                database_state=read_database_bytes_status(db,&bytes,&size);
            }
        }
#endif
        if(database_state!=NF_READ_BYTES_OK){
            int saved=errno;
            nf_log_printf("[nanofirewall] ERROR stage=database file=%s reason=%s errno=%d (%s); no rules applied\n",
                          db,database_state==NF_READ_BYTES_MISSING?"missing":"unavailable",
                          saved,strerror(saved));
            nf_firewall_policy_free(policy);free(list);return -1;
        }
        int applied=load_or_prepare_official(policy,list,list_size,bytes,size);
        if(auto_repaired && applied==0 && !policy->base_cidr_count)
            applied=-1; /* A repaired default-ALLOW must retain actual denies. */
        if (applied!=0) {
            free(bytes);
            nf_log_printf("[nanofirewall] invalid base database: %s\n",db);
            nf_firewall_policy_free(policy);free(list);return -1;
        }
        policy->domain_database_loaded=1;
        if(nf_ps5_safeguard_mark_base_verified(policy->runtime.mode,bytes,size)!=0)
            nf_log_puts("[nanofirewall] WARNING safeguard-base-receipt=UNAVAILABLE; a later fallback may require no_internet");
        free(bytes);
        nf_log_printf("[nanofirewall] local official snapshot entries=%zu static-rules=%zu; no network lookup performed\n",policy->base_cidr_count,policy->filters.rule_count);
    }
    free(list);return 0;
}

static const char *custom_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/deny-custom-ip.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/allow-custom-ip.db":NULL;
}
static const char *final_active_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/deny-active.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/allow-active.db":NULL;
}
static int read_custom_source(const nf_firewall_policy *p,char **out,size_t *size,int *present) {
    if(!p||!out||!size||!present)return -1;
    *out=NULL;*size=0;*present=0;
    if(!nf_policy_custom_count(p))return 0;
    const char *path=custom_path(p->runtime.mode);
    if(!path)return -1;
    int status=read_policy_bytes_status(path,out,size);
    if(status==NF_READ_BYTES_MISSING)return 0;
    if(status!=NF_READ_BYTES_OK)return -1;
    *present=1;return 0;
}
static int save_final_active(const char *path,const char *data,size_t size) {
    if(!path||!data||!size||size>NF_ACTIVE_TABLE_MAX||runtime_dir_is_safe()!=0)return -1;
    char *old=NULL;size_t old_size=0;
    int existing=read_policy_bytes_status(path,&old,&old_size);
    if(existing==NF_READ_BYTES_ERROR)return -1;
    if(existing==NF_READ_BYTES_OK){
        int same=old_size==size&&!memcmp(old,data,size);free(old);
        if(same)return 0;
    }
    char tmp[256];int n=snprintf(tmp,sizeof(tmp),"%s.prepare.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,(const uint8_t *)data,size);
    if(!rc)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(!rc)rc=rename(tmp,path);
    if(rc)unlink(tmp);
    return rc;
}
static int custom_valid_until(const nf_firewall_policy *p,const nf_dynamic_ipset *set,
                              uint64_t wall,uint64_t mono,uint64_t *until) {
    if(!p||!set||!until)return -1;
    uint64_t earliest=0;
    for(size_t i=0;i<set->count;++i){
        const nf_dynamic_ip *item=&set->items[i];
        if(item->expires_at_ms<=mono||!nf_policy_custom_eligible(p,item->domain_index))continue;
        uint64_t seconds=(item->expires_at_ms-mono)/1000u;
        if(!seconds||UINT64_MAX-wall<seconds)return -1;
        uint64_t expiry=wall+seconds;
        if(!earliest||expiry<earliest)earliest=expiry;
    }
    *until=earliest;return 0;
}
int nf_ps5_load_or_prepare_active_table(
    const nf_firewall_policy *p,uint64_t wall,uint64_t mono,
    nf_cidr **entries,size_t *count,nf_action *action) {
    if(!p||!entries||!count||!action||runtime_dir_is_safe()!=0||
       !p->domain_database_loaded||
       (p->runtime.mode!=NF_MODE_ALLOW_INTERNET_EXCEPT&&
        p->runtime.mode!=NF_MODE_BLOCK_INTERNET_EXCEPT))
        return -1;
    *entries=NULL;*count=0;
    const char *official_path=official_active_path(p->runtime.mode);
    const char *active_path=final_active_path(p->runtime.mode);
    char *official=NULL,*custom_bytes=NULL,*ready=NULL;
    size_t official_size=0,custom_size=0,ready_size=0;
    int custom_present=0,rc=-1;
    if(!official_path||!active_path||
       read_active_base_bytes_status(official_path,&official,&official_size)!=NF_READ_BYTES_OK)
        goto done;
    if(read_custom_source(p,&custom_bytes,&custom_size,&custom_present)!=0)goto done;

    if(read_policy_bytes_status(active_path,&ready,&ready_size)==NF_READ_BYTES_OK&&
       nf_active_table_decode(p->runtime.mode,official,official_size,
            custom_bytes,custom_size,custom_present,wall,
            ready,ready_size,entries,count,action)==0){
        nf_log_printf("[nanofirewall] active-table=HIT entries=%zu; no merge or sort\n",*count);
        rc=0;goto done;
    }
    free(ready);ready=NULL;

    nf_dynamic_ipset source_set;nf_dynamic_ipset_init(&source_set);
    if(custom_present&&nf_custom_ip_load(
           p,custom_bytes,custom_size,wall,mono,&source_set)!=0){
        nf_dynamic_ipset_free(&source_set);goto done;
    }
    nf_rule_set fixed={0};nf_cidr *built=NULL;size_t built_count=0;
    nf_action built_action=NF_ACTION_DENY;
    nf_materialize_result materialized=nf_materialize_policy_table(
        p,NULL,NULL,0,&source_set,mono,&fixed,&built,&built_count,&built_action);
    nf_rule_set_free(&fixed);
    if(materialized!=NF_MATERIALIZE_OK){
        nf_dynamic_ipset_free(&source_set);goto done;
    }
    uint64_t valid_until=0;
    if(custom_valid_until(p,&source_set,wall,mono,&valid_until)!=0){
        nf_dynamic_ipset_free(&source_set);free(built);goto done;
    }
    nf_dynamic_ipset_free(&source_set);
    char *encoded=NULL;size_t encoded_size=0;
    if(nf_active_table_encode(p->runtime.mode,official,official_size,
          custom_bytes,custom_size,custom_present,wall,valid_until,
          built,built_count,&encoded,&encoded_size)!=0){
        free(built);goto done;
    }
    if(save_final_active(active_path,encoded,encoded_size)!=0){
        free(encoded);free(built);goto done;
    }
    free(encoded);*entries=built;*count=built_count;*action=built_action;
    nf_log_printf("[nanofirewall] active-table=PREPARED entries=%zu valid-until=%llu\n",
                  built_count,(unsigned long long)valid_until);
    rc=0;
done:
    free(official);free(custom_bytes);free(ready);return rc;
}
static const char *base_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/deny-ip.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/allow-ip.db":NULL;
}
/* Resident-side source comparison; do not parse the policy or rebuild the
 * prepared snapshot unless its exact source bytes have changed. */
int nf_ps5_prepare_official_if_changed(nf_mode mode){
    const char *name=nf_policy_list_filename(mode),*base=base_path(mode),*active=official_active_path(mode);
    if(!name||!base||!active||runtime_dir_is_safe()!=0)return -1;
    char path[256];int k=snprintf(path,sizeof(path),"%s/%s",NF_PS5_RUNTIME_DIR,name);
    if(k<0||(size_t)k>=sizeof(path))return -1;
    char *list=NULL,*db=NULL,*ready=NULL;size_t ln=0,dn=0,rn=0;int rc=-1;
    if(read_policy_bytes(path,&list,&ln)||read_database_bytes(base,&db,&dn))goto done;
    if(!read_active_base_bytes(active,&ready,&rn)&&nf_active_base_matches(mode,list,ln,db,dn,ready,rn)){rc=0;goto done;}
    /* List-only preparation is independent of actual LAN/interface identity.
     * The full runtime policy is parsed at launch; this is only its DB suffix. */
    const char *g=mode==NF_MODE_ALLOW_INTERNET_EXCEPT?"[firewall]\nmode=allow_internet_except\n":
                  "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n";
    nf_firewall_policy candidate;nf_firewall_policy_init(&candidate);
    if(nf_policy_parse_split(g,strlen(g),list,ln,&candidate)==NF_POLICY_FILE_OK)
        rc=load_or_prepare_official(&candidate,list,ln,db,dn)==0?1:-1;
    nf_firewall_policy_free(&candidate);
done:
    free(list);free(db);free(ready);return rc;
}
int nf_ps5_read_base(nf_mode mode,char **out,size_t *size) {
    const char *path=base_path(mode);
    return path&&runtime_dir_is_safe()==0?read_database_bytes(path,out,size):-1;
}
int nf_ps5_save_base(void *opaque,const char *data,size_t size) {
    if(!opaque||!data||!size||size>NF_DOMAIN_IP_DB_MAX_BYTES)return -1;
    const char *path=base_path(*(const nf_mode *)opaque);
    if(!path||runtime_dir_is_safe()!=0||existing_regular_file_status(path)!=1)return -1;
    char tmp[256];int n=snprintf(tmp,sizeof(tmp),"%s.update.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=write_all(fd,(const uint8_t *)data,size);
    if(rc==0)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(rc==0)rc=rename(tmp,path);
    if(rc!=0)unlink(tmp);
    if(rc==0&&nf_ps5_safeguard_mark_base_verified(*(const nf_mode *)opaque,data,size)!=0)
        nf_log_puts("[nanofirewall] WARNING github-base-saved-but-safeguard-receipt-failed; fail-closed fallback next start");
    return rc;
}
int nf_ps5_load_custom(const nf_firewall_policy *p,uint64_t wall,uint64_t mono,nf_dynamic_ipset *set) {
    if(!nf_policy_custom_count(p))return 0;
    const char *path=custom_path(p->runtime.mode);
    char *data=NULL;size_t size=0;
    if(!path||runtime_dir_is_safe()!=0)return -1;
    int status=read_policy_bytes_status(path,&data,&size);
    if(status==NF_READ_BYTES_MISSING)return 0;
    if(status!=NF_READ_BYTES_OK)return -1;
    int rc=nf_custom_ip_load(p,data,size,wall,mono,set);free(data);return rc;
}
int nf_ps5_save_custom(const nf_firewall_policy *p,uint64_t wall,uint64_t mono,const nf_dynamic_ipset *set) {
    if(!nf_policy_custom_count(p))return 0;
    const char *path=custom_path(p->runtime.mode);
    if(!path||runtime_dir_is_safe()!=0)return -1;
    char *previous=NULL;size_t previous_size=0;
    int existing=read_policy_bytes_status(path,&previous,&previous_size);
    if(existing==NF_READ_BYTES_ERROR)return -1;
    char *data=NULL;size_t size=0;
    if(nf_custom_ip_render(p,set,wall,mono,&data,&size)!=0){free(previous);return -1;}
    if(existing==NF_READ_BYTES_MISSING&&size==sizeof(NF_CUSTOM_IP_HEADER)-1){
        free(previous);free(data);return 0;
    }
    if(existing==NF_READ_BYTES_OK){
        int same=previous_size==size&&!memcmp(previous,data,size);
        free(previous);previous=NULL;
        if(same){free(data);return 0;}
    }
    free(previous);
    char tmp[256];int n=snprintf(tmp,sizeof(tmp),"%s.tmp.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp)){free(data);return -1;}
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0){free(data);return -1;}
    int rc=write_all(fd,(const uint8_t *)data,size);free(data);
    if(rc==0)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(rc==0)rc=rename(tmp,path);
    if(rc!=0)unlink(tmp);
    return rc;
}

static const char *notfound_path(nf_mode mode) {
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/deny-custom-notfound.db":
           mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_PS5_RUNTIME_DIR "/allow-custom-notfound.db":NULL;
}
int nf_ps5_load_notfound(nf_mode mode,nf_domain_list *out) {
    const char *path=notfound_path(mode);
    if(!path||!out||runtime_dir_is_safe()!=0)return -1;
    char *data=NULL;size_t size=0;
    int status=read_policy_bytes_status(path,&data,&size);
    if(status==NF_READ_BYTES_MISSING)return 0;
    if(status!=NF_READ_BYTES_OK)return -1;
    int rc=nf_custom_notfound_parse(data,size,out);free(data);return rc;
}
int nf_ps5_save_notfound(nf_mode mode,const nf_domain_list *list) {
    const char *path=notfound_path(mode);
    if(!path||!list||!list->count||runtime_dir_is_safe()!=0)return -1;
    char *old=NULL;size_t old_size=0;
    int existing=read_policy_bytes_status(path,&old,&old_size);
    if(existing==NF_READ_BYTES_ERROR)return -1;
    char *data=NULL;size_t size=0;
    if(nf_custom_notfound_render(list,&data,&size)!=0){free(old);return -1;}
    if(existing==NF_READ_BYTES_OK){
        int same=old_size==size&&!memcmp(old,data,size);
        free(old);old=NULL;
        if(same){free(data);return 0;}
    }
    free(old);
    char tmp[256];int n=snprintf(tmp,sizeof(tmp),"%s.tmp.%u",path,(unsigned)getpid());
    if(n<0||(size_t)n>=sizeof(tmp)){free(data);return -1;}
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0){free(data);return -1;}
    int rc=write_all(fd,(const uint8_t *)data,size);free(data);
    if(rc==0)rc=fsync(fd);
    if(close(fd)!=0)rc=-1;
    if(rc==0)rc=rename(tmp,path);
    if(rc!=0)unlink(tmp);
    return rc;
}

int nf_ps5_lock_acquire(const char *path, int *fd_out) {
    if (!path || !fd_out || runtime_dir_is_safe() != 0)
        return -1;

    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    if (fcntl(fd, F_SETLK, &lock) != 0) {
        close(fd);
        return -1;
    }

    *fd_out = fd;
    return 0;
}

void nf_ps5_lock_release(int *fd) {
    if (!fd || *fd < 0)
        return;
    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_UNLCK;
    lock.l_whence = SEEK_SET;
    (void)fcntl(*fd, F_SETLK, &lock);
    close(*fd);
    *fd = -1;
}

int nf_ps5_status_init(nf_ps5_status_context *ctx,
                       const char *path,
                       uint32_t heartbeat_ms) {
    if (!ctx || !path || heartbeat_ms < 50u || heartbeat_ms > 5000u ||
        runtime_dir_is_safe() != 0)
        return -1;

    memset(ctx, 0, sizeof(*ctx));
    if (snprintf(ctx->path, sizeof(ctx->path), "%s", path) < 0 ||
        strlen(path) >= sizeof(ctx->path))
        return -1;

    int mib[] = {CTL_KERN, KERN_BOOTTIME};
    struct timeval boot;
    size_t size = sizeof(boot);
    memset(&boot, 0, sizeof(boot));
    if (sysctl(mib, sizeof(mib) / sizeof(mib[0]),
               &boot, &size, NULL, 0) != 0 ||
        size != sizeof(boot) || boot.tv_sec <= 0 ||
        boot.tv_usec < 0 || boot.tv_usec >= 1000000)
        return -1;

    ctx->boot_sec = (uint64_t)boot.tv_sec;
    ctx->boot_usec = (uint64_t)boot.tv_usec;
    ctx->heartbeat_ms = heartbeat_ms;
    return 0;
}

int nf_ps5_publish_status_kind(void *opaque,
                               nf_controller_state state,
                               nf_status_policy_kind policy_kind,
                               uint64_t sequence) {
    nf_ps5_status_context *ctx = opaque;
    if (!ctx || sequence == 0 || runtime_dir_is_safe() != 0)
        return -1;

    if (state != NF_STATE_VERIFIED)
        policy_kind = NF_STATUS_POLICY_NONE;

    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0)
        return -1;

    nf_status_record record = {
        .boot_sec = ctx->boot_sec,
        .boot_usec = ctx->boot_usec,
        .writer_pid = (uint32_t)getpid(),
        .state = state,
        .policy_kind = policy_kind,
        .monotonic_ms =
            (uint64_t)now.tv_sec * 1000u +
            (uint64_t)now.tv_nsec / 1000000u,
        .sequence = sequence,
        .heartbeat_ms = ctx->heartbeat_ms,
    };

    uint8_t wire[NF_STATUS_WIRE_SIZE];
    if (nf_status_encode(&record, wire) != NF_STATUS_OK)
        return -1;

    char temporary[320];
    int n = snprintf(temporary, sizeof(temporary),
                     "%s.tmp.%u", ctx->path, record.writer_pid);
    if (n < 0 || (size_t)n >= sizeof(temporary))
        return -1;

    int fd = open(temporary,
                  O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW,
                  0600);
    if (fd < 0)
        return -1;

    if (write_all(fd, wire, sizeof(wire)) != 0 ||
        fsync(fd) != 0) {
        (void)close(fd);
        unlink(temporary);
        return -1;
    }
    if (close(fd) != 0) {
        unlink(temporary);
        return -1;
    }

    if (rename(temporary, ctx->path) != 0) {
        unlink(temporary);
        return -1;
    }
    return 0;
}

int nf_ps5_publish_status(void *opaque,
                          nf_controller_state state,
                          nf_runtime_result reason,
                          uint64_t sequence) {
    (void)reason;
    return nf_ps5_publish_status_kind(
        opaque, state,
        state == NF_STATE_VERIFIED ?
            NF_STATUS_POLICY_ROUTE_ISOLATION_V1 :
            NF_STATUS_POLICY_NONE,
        sequence);
}

void nf_ps5_status_remove(const nf_ps5_status_context *ctx) {
    if (ctx && ctx->path[0])
        (void)unlink(ctx->path);
}
