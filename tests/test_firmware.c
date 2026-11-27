#include "../src/firmware.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    nf_firmware_version v;
    assert(nf_firmware_decode(0x13600000u,&v)==0);
    assert(v.major==13 && v.minor==60);
    assert(nf_firmware_decode(0x01140000u,&v)==0);
    assert(v.major==1 && v.minor==14);
    assert(nf_firmware_decode(0,&v)!=0);
    assert(nf_firmware_decode(0x1a600000u,&v)!=0);
    assert(nf_firmware_decode(0x13600000u,NULL)!=0);
    puts("firmware decode tests: PASS");
    return 0;
}
