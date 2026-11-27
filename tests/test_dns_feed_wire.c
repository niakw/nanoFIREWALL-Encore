#include "../src/dns_feed_wire.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    nf_dns_feed_record in={.sequence=7};
    strcpy(in.hostname,"WWW.Example.COM.");
    uint8_t wire[NF_DNS_FEED_WIRE_SIZE];
    assert(nf_dns_feed_encode(&in,wire)==NF_DNS_FEED_OK);

    nf_dns_feed_record out;
    assert(nf_dns_feed_decode(wire,sizeof(wire),6,&out)==NF_DNS_FEED_OK);
    assert(out.sequence==7);
    assert(strcmp(out.hostname,"www.example.com")==0);
    assert(nf_dns_feed_decode(wire,sizeof(wire),7,&out)==NF_DNS_FEED_REPLAY);

    uint8_t corrupt[NF_DNS_FEED_WIRE_SIZE];
    memcpy(corrupt,wire,sizeof(wire));
    corrupt[20]^=1;
    assert(nf_dns_feed_decode(corrupt,sizeof(corrupt),0,&out)==
           NF_DNS_FEED_BAD_CHECKSUM);

    nf_dns_feed_record bad={.sequence=1};
    strcpy(bad.hostname,"bad/name");
    assert(nf_dns_feed_encode(&bad,wire)==NF_DNS_FEED_BAD_HOSTNAME);

    puts("dns feed wire tests: PASS");
    return 0;
}
