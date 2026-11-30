#include "../src/legacy_route_cleanup_guard.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
int main(void) {
    const uint32_t OWN=0x880au, UP=1u, HOST=4u;
    const unsigned lo=2u;
    assert(nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,lo,lo,32,32,1));
    assert(nf_legacy_route_cleanup_allowed(OWN|UP,OWN,UP,HOST,lo,lo,24,32,1));
    assert(nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,lo,lo,128,128,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,3,lo,32,32,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,lo,lo,32,32,0));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,lo,lo,24,32,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP,OWN,UP,HOST,lo,lo,32,32,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP|HOST|0x10000u,OWN,UP,HOST,lo,lo,32,32,1));
    assert(!nf_legacy_route_cleanup_allowed((OWN^0x8000u)|UP|HOST,OWN,UP,HOST,lo,lo,32,32,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|HOST,OWN,UP,HOST,lo,lo,32,32,1));
    assert(!nf_legacy_route_cleanup_allowed(OWN|UP|HOST,OWN,UP,HOST,0,lo,32,32,1));
    puts("legacy-route-cleanup strict ownership signature: PASS");
    return 0;
}
