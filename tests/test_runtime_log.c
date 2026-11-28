#define _POSIX_C_SOURCE 200809L
#include "../src/runtime_log.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    char dir[]="/tmp/nf-log-XXXXXX";
    assert(mkdtemp(dir));
    char path[256], prev[256];
    assert(snprintf(path,sizeof(path),"%s/current",dir)>0);
    assert(snprintf(prev,sizeof(prev),"%s/previous",dir)>0);
    assert(nf_log_open(path,prev)==0);
    assert(nf_log_puts("first session")>0);
    nf_log_close();
    assert(nf_log_open(path,prev)==0);
    assert(nf_log_printf("second session %d\n",42)>0);
    nf_log_close();
    char line[256];
    FILE *f=fopen(prev,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"first session"));fclose(f);
    f=fopen(path,"r");assert(f);assert(fgets(line,sizeof(line),f));
    assert(strstr(line,"second session 42"));fclose(f);
    assert(unlink(path)==0);assert(symlink(prev,path)==0);
    assert(nf_log_open(path,prev)!=0);
    assert(unlink(path)==0);assert(unlink(prev)==0);assert(rmdir(dir)==0);
    return 0;
}
