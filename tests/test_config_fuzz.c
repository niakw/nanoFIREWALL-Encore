#include "../src/config.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t state=0x9e3779b9u;
static uint32_t rnd(void) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

int main(void) {
    char data[512];
    for (int n=0;n<20000;++n) {
        size_t len=rnd()%sizeof(data);
        for(size_t i=0;i<len;++i)
            data[i]=(char)(rnd()&0x7f);
        nf_config c;
        nf_config_result result=nf_config_parse(data,len,&c);
        assert(result>=NF_CONFIG_OK && result<=NF_CONFIG_STRICT_WITHOUT_LAN);
        if(result==NF_CONFIG_OK) {
            assert(c.mode==NF_MODE_OBSERVE || c.mode==NF_MODE_STRICT);
            assert(c.trusted_interface_count<=NF_CONFIG_MAX_TRUSTED_INTERFACES);
            assert(c.reconcile_ms>=NF_CONFIG_MIN_RECONCILE_MS);
            assert(c.reconcile_ms<=NF_CONFIG_MAX_RECONCILE_MS);
            if(c.mode==NF_MODE_STRICT)
                assert(c.trusted_interface_count>0);
            for(size_t i=0;i<c.trusted_interface_count;++i) {
                size_t l=strlen(c.trusted_interfaces[i]);
                assert(l>0 && l<=NF_CONFIG_INTERFACE_NAME_MAX);
            }
        }
    }
    puts("configuration malformed corpus: PASS (20000 cases)");
    return 0;
}
