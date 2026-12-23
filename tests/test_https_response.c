#include "../src/native_https_ps5.h"
#include <assert.h>
#include <string.h>
static int parse(const char *s,size_t cap,size_t *n) {
    char buffer[1024];assert(strlen(s)<sizeof(buffer));strcpy(buffer,s);
    return nf_https_content_length(buffer,cap,n);
}
static int ready(unsigned major,unsigned minor) {
    nf_https_context c={.major=(uint16_t)major,.minor=(uint16_t)minor};
    return nf_https_ready(&c);
}
static void test_firmware_gate(void) {
    assert(ready(13,60));
    assert(ready(14,0)&&ready(14,10)&&ready(14,20)&&ready(14,22)&&ready(14,23));
    assert(!nf_https_ready(NULL));
    assert(!ready(0,0)&&!ready(13,0)&&!ready(13,40)&&!ready(13,61));
    assert(!ready(14,1)&&!ready(14,21)&&!ready(14,24)&&!ready(14,60)&&!ready(15,0));
    /* An unlisted firmware is refused before any network call. */
    nf_https_context c={.major=15,.minor=0};
    char out[8];size_t n=1;
    assert(nf_https_fetch(&c,"deny-ip.db",out,sizeof(out),&n)!=0&&n==0);
}
int main(void) {
    test_firmware_gate();
    size_t n=0;
    assert(parse("HTTP/1.1 200 OK\r\ncontent-length: 123\r\n\r\n",123,&n)==0&&n==123);
    assert(parse("HTTP/1.0 200 OK\r\nContent-Length: 123\r\n\r\n",122,&n)!=0);
    assert(parse("HTTP/1.1 302 Found\r\nContent-Length: 1\r\n\r\n",123,&n)!=0);
    assert(parse("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",123,&n)!=0);
    assert(parse("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",123,&n)!=0);
    assert(parse("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\n",123,&n)!=0);
    assert(parse("HTTP/1.1 200 OK\r\n\r\n",123,&n)!=0);
    assert(parse("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",SIZE_MAX,&n)!=0);
    return 0;
}
