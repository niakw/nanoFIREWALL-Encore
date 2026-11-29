#include "../src/active_table.h"
#include "../src/active_base.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void){
    static const char official[]="official-active-v1";
    static const char custom[]="# custom-cache\n";
    nf_cidr entries[2]={
        {.family=NF_RULE_AF_IPV4,.address={8,8,8,0},.prefix_length=24},
        {.family=NF_RULE_AF_IPV6,.address={0x26,0x06,0x47,0},.prefix_length=32}
    };
    const uint64_t wall=1700000000ULL;
    char *data=NULL;size_t size=0;
    assert(nf_active_table_encode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall,wall+300,entries,2,&data,&size)==0);
    nf_cidr *decoded=NULL;size_t count=0;nf_action action=0;
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall+100,data,size,&decoded,&count,&action)==0);
    assert(count==2&&action==NF_ACTION_DENY);
    for(size_t i=0;i<count;++i){
        assert(entries[i].family==decoded[i].family);
        assert(entries[i].prefix_length==decoded[i].prefix_length);
        assert(!memcmp(entries[i].address,decoded[i].address,16));
    }
    free(decoded);decoded=NULL;
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,"changed",7,1,
        wall+100,data,size,&decoded,&count,&action)!=0);
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall-1,data,size,&decoded,&count,&action)!=0);
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall+300,data,size,&decoded,&count,&action)!=0);
    data[size-1]^=1;
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall+100,data,size,&decoded,&count,&action)!=0);
    data[size-1]^=1;free(data);data=NULL;


    /* NFA1 is generated state and may legitimately exceed the user INI cap.
     * NFT1 only hashes this source; its own output still stays under
     * NF_ACTIVE_TABLE_MAX. */
    size_t large_official_size=NF_CONFIG_MAX_BYTES+1u;
    assert(large_official_size<=NF_ACTIVE_BASE_MAX);
    unsigned char *large_official=malloc(large_official_size);assert(large_official);
    memset(large_official,0x5a,large_official_size);
    assert(nf_active_table_encode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        large_official,large_official_size,NULL,0,0,
        wall,0,entries,2,&data,&size)==0);
    assert(nf_active_table_decode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        large_official,large_official_size,NULL,0,0,
        wall+1,data,size,&decoded,&count,&action)==0);
    assert(count==2&&action==NF_ACTION_DENY);
    free(decoded);decoded=NULL;free(data);data=NULL;free(large_official);

    nf_cidr reversed[2]={entries[1],entries[0]};
    assert(nf_active_table_encode(NF_MODE_ALLOW_INTERNET_EXCEPT,
        official,sizeof(official)-1,custom,sizeof(custom)-1,1,
        wall,wall+300,reversed,2,&data,&size)!=0);

    assert(nf_active_table_encode(NF_MODE_BLOCK_INTERNET_EXCEPT,
        official,sizeof(official)-1,NULL,0,0,wall,0,entries,2,&data,&size)==0);
    assert(nf_active_table_decode(NF_MODE_BLOCK_INTERNET_EXCEPT,
        official,sizeof(official)-1,NULL,0,0,wall+1000,
        data,size,&decoded,&count,&action)==0);
    assert(count==2&&action==NF_ACTION_ALLOW);
    free(decoded);free(data);
    return 0;
}
