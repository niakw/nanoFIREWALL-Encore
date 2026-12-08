#include "safeguard_state.h"
#include "third_party/sha256/sha256.h"
#include "domain_ip_database.h"
#include <stdint.h>
#include <string.h>

static void digest(const void *data,size_t size,unsigned char out[32]){
    SHA256_CTX ctx;sha256_init(&ctx);
    sha256_update(&ctx,(const BYTE *)data,size);
    sha256_final(&ctx,out);
}
static int valid_mode(nf_mode mode){
    return mode>=NF_MODE_OBSERVE&&mode<=NF_MODE_RULES;
}
int nf_safeguard_mode_encode(nf_mode mode,unsigned char out[NF_SAFEGUARD_MODE_RECORD_SIZE]){
    if(!out||!valid_mode(mode))return -1;
    memset(out,0,NF_SAFEGUARD_MODE_RECORD_SIZE);
    memcpy(out,"NFM1",4);out[4]=(unsigned char)mode;
    digest(out,8,out+8);
    return 0;
}
int nf_safeguard_mode_decode(const void *data,size_t length,nf_mode *mode){
    if(!data||!mode||length!=NF_SAFEGUARD_MODE_RECORD_SIZE)return -1;
    const unsigned char *p=data;
    nf_mode candidate=(nf_mode)p[4];
    if(memcmp(p,"NFM1",4)||!valid_mode(candidate)||p[5]||p[6]||p[7])return -1;
    unsigned char hash[32];digest(p,8,hash);
    if(memcmp(hash,p+8,32))return -1;
    *mode=candidate;return 0;
}
int nf_safeguard_base_encode(nf_mode mode,const void *base,size_t base_size,
                             unsigned char out[NF_SAFEGUARD_BASE_RECORD_SIZE]){
    if(!out||!base||!base_size||base_size>NF_DOMAIN_IP_DB_MAX_BYTES||
       (mode!=NF_MODE_ALLOW_INTERNET_EXCEPT&&mode!=NF_MODE_BLOCK_INTERNET_EXCEPT))
        return -1;
    memset(out,0,NF_SAFEGUARD_BASE_RECORD_SIZE);
    memcpy(out,"NFB1",4);out[4]=(unsigned char)mode;
    for(unsigned i=0;i<4;++i)out[8+i]=(unsigned char)(base_size>>(8u*i));
    SHA256_CTX ctx;sha256_init(&ctx);
    sha256_update(&ctx,out,12);sha256_update(&ctx,(const BYTE *)base,base_size);
    sha256_final(&ctx,out+12);
    return 0;
}
int nf_safeguard_base_matches(nf_mode mode,const void *base,size_t base_size,
                              const void *record,size_t record_size){
    if(!record||record_size!=NF_SAFEGUARD_BASE_RECORD_SIZE)return 0;
    unsigned char expected[NF_SAFEGUARD_BASE_RECORD_SIZE];
    if(nf_safeguard_base_encode(mode,base,base_size,expected)!=0)return 0;
    return memcmp(record,expected,sizeof(expected))==0;
}
