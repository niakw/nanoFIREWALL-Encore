#include "../src/interface_addresses.h"
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

static void ipv4_prefix_is_extracted(void) {
    struct sockaddr_in a, m;
    memset(&a,0,sizeof(a)); memset(&m,0,sizeof(m));
    a.sin_family=AF_INET; m.sin_family=AF_INET;
    assert(inet_pton(AF_INET,"192.168.50.42",&a.sin_addr)==1);
    assert(inet_pton(AF_INET,"255.255.255.0",&m.sin_addr)==1);
    nf_interface_address_record r;
    assert(nf_interface_address_from_sockaddrs(
        7,(struct sockaddr*)&a,(struct sockaddr*)&m,&r)==NF_ADDR_OK);
    assert(r.present && r.family==NF_AF_IPV4);
    assert(r.route_ifindex==7 && r.prefix_length==24);
    uint8_t expected[4]={192,168,50,42};
    assert(memcmp(r.address,expected,4)==0);
}

static void ipv6_prefix_is_extracted(void) {
    struct sockaddr_in6 a, m;
    memset(&a,0,sizeof(a)); memset(&m,0,sizeof(m));
    a.sin6_family=AF_INET6; m.sin6_family=AF_INET6;
    assert(inet_pton(AF_INET6,"fd12:3456:789a::9",&a.sin6_addr)==1);
    assert(inet_pton(AF_INET6,"ffff:ffff:ffff:ffff::",&m.sin6_addr)==1);
    nf_interface_address_record r;
    assert(nf_interface_address_from_sockaddrs(
        11,(struct sockaddr*)&a,(struct sockaddr*)&m,&r)==NF_ADDR_OK);
    assert(r.present && r.family==NF_AF_IPV6);
    assert(r.route_ifindex==11 && r.prefix_length==64);
}

static void noncontiguous_mask_is_rejected(void) {
    struct sockaddr_in a, m;
    memset(&a,0,sizeof(a)); memset(&m,0,sizeof(m));
    a.sin_family=AF_INET; m.sin_family=AF_INET;
    uint8_t mask[4]={255,255,0,255};
    memcpy(&m.sin_addr,mask,4);
    nf_interface_address_record r;
    assert(nf_interface_address_from_sockaddrs(
        7,(struct sockaddr*)&a,(struct sockaddr*)&m,&r)==NF_ADDR_BAD_NETMASK);
}

static void family_mismatch_and_zero_index_fail(void) {
    struct sockaddr_in a;
    struct sockaddr_in6 m6;
    memset(&a,0,sizeof(a)); memset(&m6,0,sizeof(m6));
    a.sin_family=AF_INET; m6.sin6_family=AF_INET6;
    nf_interface_address_record r;
    assert(nf_interface_address_from_sockaddrs(
        7,(struct sockaddr*)&a,(struct sockaddr*)&m6,&r)==NF_ADDR_BAD_NETMASK);
    assert(nf_interface_address_from_sockaddrs(
        0,(struct sockaddr*)&a,(struct sockaddr*)&a,&r)==NF_ADDR_BAD_INPUT);
}

static void unsupported_family_is_skipped(void) {
    struct sockaddr a, m;
    memset(&a,0,sizeof(a)); memset(&m,0,sizeof(m));
    a.sa_family=AF_UNIX; m.sa_family=AF_UNIX;
    nf_interface_address_record r;
    assert(nf_interface_address_from_sockaddrs(
        7,&a,&m,&r)==NF_ADDR_SKIP_UNSUPPORTED);
}

int main(void) {
    ipv4_prefix_is_extracted();
    ipv6_prefix_is_extracted();
    noncontiguous_mask_is_rejected();
    family_mismatch_and_zero_index_fail();
    unsupported_family_is_skipped();
    puts("interface address evidence tests: PASS");
    return 0;
}
