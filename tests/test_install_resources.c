#define _POSIX_C_SOURCE 200809L
#include "../src/install_resources.h"
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(int dir,const char *name,const char *expected) {
    char data[64]={0};
    int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW);
    assert(fd>=0);
    assert(read(fd,data,sizeof(data))==(ssize_t)strlen(expected));
    assert(!strcmp(data,expected));
    assert(close(fd)==0);
}

int main(int argc,char **argv) {
    assert(argc==2);
    int dir=nf_bootstrap_open_dir(argv[1],"runtime");
    assert(dir>=0);
    const unsigned char first[]="original", second[]="second";
    const nf_bootstrap_asset assets[]={
        {"config.ini",first,sizeof(first)-1},
        {"data.db",second,sizeof(second)-1}
    };
    assert(nf_bootstrap_install_at(dir,assets,2)==1);
    check(dir,"config.ini","original");
    check(dir,"data.db","second");
    assert(nf_bootstrap_install_at(dir,assets,2)==0);
    int fd=openat(dir,"config.ini",O_WRONLY|O_TRUNC);
    assert(fd>=0 && write(fd,"custom",6)==6 && close(fd)==0);
    assert(nf_bootstrap_install_at(dir,assets,2)==0);
    check(dir,"config.ini","custom");
    assert(unlinkat(dir,"data.db",0)==0);
    assert(nf_bootstrap_install_at(dir,assets,2)==1);
    check(dir,"config.ini","custom");
    /* Recover an interrupted publication with the owned temporary hardlink. */
    assert(linkat(dir,"data.db",dir,".nf-install-data.db",0)==0);
    assert(nf_bootstrap_install_at(dir,assets,2)==0);
    check(dir,"data.db","second");
    assert(unlinkat(dir,"data.db",0)==0);
    assert(symlinkat("config.ini",dir,"data.db")==0);
    assert(nf_bootstrap_install_at(dir,assets,2)==-1);
    check(dir,"config.ini","custom");
    assert(unlinkat(dir,"data.db",0)==0);
    fd=openat(dir,".nf-install-data.db",O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(fd>=0 && write(fd,"partial",7)==7 && close(fd)==0);
    assert(nf_bootstrap_install_at(dir,assets,2)==1);
    check(dir,"data.db","second");
    assert(unlinkat(dir,"data.db",0)==0);
    assert(nf_bootstrap_publish_missing_at(dir,"data.db",second,sizeof(second)-1)==0);
    check(dir,"data.db","second");
    assert(nf_bootstrap_publish_missing_at(dir,"data.db",first,sizeof(first)-1)==-1);
    check(dir,"data.db","second");
    assert(unlinkat(dir,"data.db",0)==0);
    assert(symlinkat("config.ini",dir,"data.db")==0);
    assert(nf_bootstrap_publish_missing_at(dir,"data.db",first,sizeof(first)-1)==-1);
    assert(unlinkat(dir,"data.db",0)==0);
    assert(nf_bootstrap_publish_missing_at(dir,"data.db",NULL,0)==-1);
    assert(unlinkat(dir,"config.ini",0)==0);
    assert(unlinkat(dir,"data.db",0)!=0);
    assert(close(dir)==0);
    return 0;
}
