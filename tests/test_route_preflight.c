#include "../src/route_preflight.h"
#include <assert.h>
#include <stdio.h>

/* Uses only the real production helper, never a duplicated test algorithm.
 * The ifindex numbers stand for wlan0, wlan1, eth0 and an unknown interface.
 * No PS5 network API or actual route changes are made. */
static void check_interface_switch(void) {
    const uint32_t wlan0=3u,wlan1=4u,eth0=1u;
    assert(nf_route_preflight_check(1u,0u,wlan0)==NF_ROUTE_PREFLIGHT_REMOVE);
    assert(nf_route_preflight_check(0u,0u,0u)==NF_ROUTE_PREFLIGHT_ABSENT);
    assert(nf_route_preflight_check(1u,0u,wlan1)==NF_ROUTE_PREFLIGHT_REMOVE);
    assert(nf_route_preflight_check(1u,0u,eth0)==NF_ROUTE_PREFLIGHT_REMOVE);
    assert(nf_route_preflight_check(1u,0u,42u)==NF_ROUTE_PREFLIGHT_REMOVE);
}
static void check_fail_closed(void) {
    assert(nf_route_preflight_check(2u,0u,3u)==NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS);
    assert(nf_route_preflight_check(1u,1u,3u)==NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY);
    assert(nf_route_preflight_check(0u,1u,0u)==NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY);
    assert(nf_route_preflight_check(1u,0u,0u)==NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE);
    assert(nf_route_preflight_check(0u,0u,0u)==NF_ROUTE_PREFLIGHT_ABSENT);
}
static void check_labels(void) {
    assert(nf_route_preflight_name(NF_ROUTE_PREFLIGHT_REMOVE)[0]=='O');
    assert(nf_route_preflight_name(NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY)[0]=='G');
}
int main(void) {
    check_interface_switch();
    check_fail_closed();
    check_labels();
    puts("route-preflight: OK (Wi-Fi/Ethernet switches and unsafe cases)");
    return 0;
}
