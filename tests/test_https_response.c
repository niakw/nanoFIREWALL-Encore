#include "../src/native_https_ps5.h"
#include <assert.h>
#include <string.h>
static int parse(const char *s,size_t cap,size_t *n) {
    char buffer[1024];assert(strlen(s)<sizeof(buffer));strcpy(buffer,s);
    return nf_https_content_length(buffer,cap,n);
}
int main(void) {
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
