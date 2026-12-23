#include "../src/native_https_ps5.h"
#include <assert.h>
#include <string.h>
static int parse(const char *s,size_t cap,size_t *n) {
    char buffer[1024];assert(strlen(s)<sizeof(buffer));strcpy(buffer,s);
    return nf_https_content_length(buffer,cap,n);
}
static int cancel_fetch(void *ctx) {
    ++*(unsigned *)ctx;
    return 1;
}
static void test_fetch_admission(void) {
    unsigned calls=0;
    nf_https_context c={.stop=cancel_fetch,.stop_ctx=&calls};
    char out[8];size_t n=1;
    assert(nf_https_fetch(NULL,"deny-ip.db",out,sizeof(out),&n)!=0&&n==0);
    n=1;
    assert(nf_https_fetch(&c,"other.db",out,sizeof(out),&n)!=0&&n==0&&calls==0);
    /* With no firmware data, every supported file reaches cancellation before DNS. */
    const char *names[]={"domain-ip-manifest.tsv","deny-ip.db","allow-ip.db"};
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);++i) {
        n=1;
        assert(nf_https_fetch(&c,names[i],out,sizeof(out),&n)!=0&&n==0);
        assert(calls==i+1);
    }
}
int main(void) {
    test_fetch_admission();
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
