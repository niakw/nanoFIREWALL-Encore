#include "../src/safeguard_state.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void){
    unsigned char mode_record[NF_SAFEGUARD_MODE_RECORD_SIZE];
    nf_mode decoded=NF_MODE_OBSERVE;
    assert(nf_safeguard_mode_encode(NF_MODE_NO_INTERNET,mode_record)==0);
    assert(nf_safeguard_mode_decode(mode_record,sizeof(mode_record),&decoded)==0);
    assert(decoded==NF_MODE_NO_INTERNET);
    assert(nf_safeguard_mode_decode(mode_record,sizeof(mode_record)-1,&decoded)!=0);
    mode_record[4]=NF_MODE_ALLOW_INTERNET_EXCEPT;
    assert(nf_safeguard_mode_decode(mode_record,sizeof(mode_record),&decoded)!=0);
    assert(nf_safeguard_mode_encode(NF_MODE_ALLOW_INTERNET_EXCEPT,mode_record)==0);
    assert(nf_safeguard_mode_decode(mode_record,sizeof(mode_record),&decoded)==0);
    assert(decoded==NF_MODE_ALLOW_INTERNET_EXCEPT);
    unsigned char receipt[NF_SAFEGUARD_BASE_RECORD_SIZE];
    char base[]="# nanoFirewall domain-ip v1\n";
    assert(nf_safeguard_base_encode(NF_MODE_ALLOW_INTERNET_EXCEPT,base,strlen(base),receipt)==0);
    assert(nf_safeguard_base_matches(NF_MODE_ALLOW_INTERNET_EXCEPT,base,strlen(base),receipt,sizeof(receipt)));
    assert(!nf_safeguard_base_matches(NF_MODE_BLOCK_INTERNET_EXCEPT,base,strlen(base),receipt,sizeof(receipt)));
    base[3]^=1;
    assert(!nf_safeguard_base_matches(NF_MODE_ALLOW_INTERNET_EXCEPT,base,strlen(base),receipt,sizeof(receipt)));
    base[3]^=1;receipt[12]^=1;
    assert(!nf_safeguard_base_matches(NF_MODE_ALLOW_INTERNET_EXCEPT,base,strlen(base),receipt,sizeof(receipt)));
    puts("safeguard state records: PASS");
    return 0;
}
