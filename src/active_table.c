#include "active_table.h"
#include "active_base.h"
#include "third_party/sha256/sha256.h"
#include <stdlib.h>
#include <string.h>

/* NFT1: magic[4], mode[1], custom-present[1], reserved[2], count[4],
 * prepared-at[8], valid-until[8], SHA256(official)[32],
 * SHA256(custom-or-zero)[32], content SHA256[32].
 * Body: canonical sorted unique CIDRs as family,prefix,address[16]. */
#define HEADER 124u
#define KEY 18u
#define CONTENT_PREFIX 92u
#define WALL_MIN 1577836800ULL

static uint32_t get32(const unsigned char *p){
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void put32(unsigned char *p,uint32_t x){
    for(unsigned i=0;i<4u;++i)p[i]=(unsigned char)(x>>(8u*i));
}
static uint64_t get64(const unsigned char *p){
    uint64_t x=0;for(unsigned i=0;i<8u;++i)x|=(uint64_t)p[i]<<(8u*i);return x;
}
static void put64(unsigned char *p,uint64_t x){
    for(unsigned i=0;i<8u;++i)p[i]=(unsigned char)(x>>(8u*i));
}
static void digest(const void *data,size_t size,unsigned char out[32]){
    SHA256_CTX ctx;sha256_init(&ctx);sha256_update(&ctx,data,size);sha256_final(&ctx,out);
}
static void content_digest(const unsigned char *data,size_t size,unsigned char out[32]){
    SHA256_CTX ctx;sha256_init(&ctx);sha256_update(&ctx,data,CONTENT_PREFIX);
    sha256_update(&ctx,data+HEADER,size-HEADER);sha256_final(&ctx,out);
}
static int mode_ok(nf_mode mode){
    return mode==NF_MODE_ALLOW_INTERNET_EXCEPT||mode==NF_MODE_BLOCK_INTERNET_EXCEPT;
}
static int key_valid(const unsigned char *k){
    unsigned bits=k[0]==4u?32u:k[0]==6u?128u:0u;
    if(!bits||!k[1]||k[1]>bits)return 0;
    for(unsigned i=k[1];i<128u;++i)
        if(k[2u+i/8u]&(1u<<(7u-i%8u)))return 0;
    return 1;
}
static int key_order(const unsigned char *a,const unsigned char *b){
    if(a[0]!=b[0])return a[0]<b[0]?-1:1;
    int r=memcmp(a+2,b+2,16);if(r)return r;
    return (a[1]>b[1])-(a[1]<b[1]);
}
static int encode_cidr(const nf_cidr *cidr,unsigned char *k){
    if(!cidr||cidr->any)return 0;
    k[0]=(unsigned char)cidr->family;k[1]=cidr->prefix_length;
    memcpy(k+2,cidr->address,16);return key_valid(k);
}
static int source_args(const void *official,size_t official_size,
                       const void *custom,size_t custom_size,int custom_present){
    if(!official||!official_size||official_size>NF_ACTIVE_BASE_MAX)return 0;
    if(custom_present!=0&&custom_present!=1)return 0;
    if(custom_present)return custom&&custom_size&&custom_size<=NF_CONFIG_MAX_BYTES;
    return !custom&&custom_size==0;
}
int nf_active_table_encode(
    nf_mode mode,
    const void *official,size_t official_size,
    const void *custom,size_t custom_size,int custom_present,
    uint64_t prepared_at_wall,uint64_t valid_until_wall,
    const nf_cidr *entries,size_t count,
    char **out,size_t *out_size){
    if(!mode_ok(mode)||!out||!out_size||
       !source_args(official,official_size,custom,custom_size,custom_present)||
       prepared_at_wall<WALL_MIN||
       (valid_until_wall&&valid_until_wall<=prepared_at_wall)||
       count>NF_CIDR_TABLE_MAX_ENTRIES||(count&&!entries))return -1;
    size_t size=HEADER+count*KEY;
    if(size>NF_ACTIVE_TABLE_MAX)return -1;
    unsigned char *buf=calloc(1,size);if(!buf)return -1;
    memcpy(buf,"NFT1",4);buf[4]=(unsigned char)mode;buf[5]=(unsigned char)custom_present;
    put32(buf+8,(uint32_t)count);put64(buf+12,prepared_at_wall);put64(buf+20,valid_until_wall);
    digest(official,official_size,buf+28);
    if(custom_present)digest(custom,custom_size,buf+60);
    size_t pos=HEADER;
    for(size_t i=0;i<count;++i,pos+=KEY)
        if(!encode_cidr(&entries[i],buf+pos)||
           (i&&key_order(buf+pos-KEY,buf+pos)>=0)){free(buf);return -1;}
    content_digest(buf,size,buf+92);
    *out=(char *)buf;*out_size=size;return 0;
}
int nf_active_table_decode(
    nf_mode mode,
    const void *official,size_t official_size,
    const void *custom,size_t custom_size,int custom_present,
    uint64_t now_wall,
    const void *data,size_t size,
    nf_cidr **entries,size_t *count,nf_action *action){
    if(!mode_ok(mode)||!entries||!count||!action||!data||
       !source_args(official,official_size,custom,custom_size,custom_present)||
       now_wall<WALL_MIN||size<HEADER||size>NF_ACTIVE_TABLE_MAX)return -1;
    const unsigned char *buf=data;
    if(memcmp(buf,"NFT1",4)||buf[4]!=(unsigned char)mode||
       buf[5]!=(unsigned char)custom_present||buf[6]||buf[7])return -1;
    size_t n=get32(buf+8);
    if(n>NF_CIDR_TABLE_MAX_ENTRIES||size!=HEADER+n*KEY)return -1;
    uint64_t prepared=get64(buf+12),until=get64(buf+20);
    if(prepared<WALL_MIN||prepared>now_wall||(until&&now_wall>=until))return -1;
    unsigned char hash[32];digest(official,official_size,hash);
    if(memcmp(hash,buf+28,32))return -1;
    if(custom_present){
        digest(custom,custom_size,hash);
        if(memcmp(hash,buf+60,32))return -1;
    }else{
        static const unsigned char zero[32]={0};
        if(memcmp(zero,buf+60,32))return -1;
    }
    content_digest(buf,size,hash);if(memcmp(hash,buf+92,32))return -1;
    nf_cidr *out=n?calloc(n,sizeof(*out)):NULL;if(n&&!out)return -1;
    size_t pos=HEADER;
    for(size_t i=0;i<n;++i,pos+=KEY){
        const unsigned char *k=buf+pos;
        if(!key_valid(k)||(i&&key_order(k-KEY,k)>=0)){free(out);return -1;}
        out[i].family=(nf_rule_family)k[0];out[i].prefix_length=k[1];
        memcpy(out[i].address,k+2,16);
    }
    *entries=out;*count=n;
    *action=mode==NF_MODE_BLOCK_INTERNET_EXCEPT?NF_ACTION_ALLOW:NF_ACTION_DENY;
    return 0;
}
