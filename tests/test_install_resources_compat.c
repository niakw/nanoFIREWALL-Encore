#define _POSIX_C_SOURCE 200809L
#include "../src/install_resources.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Force the very *at failure seen on the console. The compatibility path
 * must use only ordinary absolute-path file operations. */
int __wrap_mkdirat(int d,const char *p,mode_t m){
    (void)d;(void)p;(void)m;errno=ESRCH;return -1;
}
int __wrap_openat(int d,const char *p,int f,...){
    (void)d;(void)p;(void)f;errno=ESRCH;return -1;
}
int __wrap_fstatat(int d,const char *p,struct stat *s,int f){
    (void)d;(void)p;(void)s;(void)f;errno=ESRCH;return -1;
}
int __wrap_linkat(int a,const char *b,int c,const char *d,int f){
    (void)a;(void)b;(void)c;(void)d;(void)f;errno=ESRCH;return -1;
}
int __wrap_unlinkat(int d,const char *p,int f){
    (void)d;(void)p;(void)f;errno=ESRCH;return -1;
}
extern int __real_link(const char *from,const char *to);
static int inject_db_link_failure;
int __wrap_link(const char *from,const char *to){
    if(inject_db_link_failure && strstr(to,"/data.db")){
        inject_db_link_failure=0;errno=ENOSPC;return -1;
    }
    return __real_link(from,to);
}
static void path(char *out,size_t cap,const char *dir,const char *name){
    int n=snprintf(out,cap,"%s/%s",dir,name);
    assert(n>0 && (size_t)n<cap);
}
static void check(const char *dir,const char *name,const char *expected){
    char p[512],buf[128]={0};
    path(p,sizeof(p),dir,name);
    int fd=open(p,O_RDONLY|O_NOFOLLOW);
    assert(fd>=0);
    assert(read(fd,buf,sizeof(buf))==(ssize_t)strlen(expected));
    assert(!strcmp(buf,expected));
    assert(close(fd)==0);
}
static void write_file(const char *dir,const char *name,const char *bytes){
    char p[512];path(p,sizeof(p),dir,name);
    int fd=open(p,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    assert(fd>=0 && write(fd,bytes,strlen(bytes))==(ssize_t)strlen(bytes));
    assert(close(fd)==0);
}
int main(int argc,char **argv){
    assert(argc==2);
    char dir[512],other[512],p[512];
    const unsigned char a[]="config-constant",b[]="db-constant";
    const nf_bootstrap_asset assets[]={
        {"config.ini",a,sizeof(a)-1},{"data.db",b,sizeof(b)-1}
    };
    const char *existing[]={"config.ini","data.db","safeguard-mode.bin"};
    const char *marker="nanoFirewall-ELF-install-v1\n";

    path(dir,sizeof(dir),argv[1],"runtime");
    assert(nf_bootstrap_open_dir(argv[1],"runtime")==-1 && errno==ESRCH);
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"runtime")==1);
    assert(nf_bootstrap_any_existing_path(dir,existing,3)==0);
    assert(nf_bootstrap_path_marker_present(dir)==0);
    assert(nf_bootstrap_install_path(dir,assets,2)==1);
    check(dir,"config.ini","config-constant");
    check(dir,"data.db","db-constant");
    assert(nf_bootstrap_path_marker_present(dir)==0);
    assert(nf_bootstrap_any_existing_path(dir,existing,3)==1);

    /* A personalized configuration prevents a later implicit rebootstrap. */
    path(p,sizeof(p),dir,"config.ini");
    int fd=open(p,O_WRONLY|O_TRUNC);
    assert(fd>=0 && write(fd,"custom",6)==6 && close(fd)==0);
    assert(nf_bootstrap_any_existing_path(dir,existing,3)==1);
    check(dir,"config.ini","custom");

    /* Interruption between resources: an exact embedded asset may resume. */
    path(other,sizeof(other),argv[1],"interrupted");
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"interrupted")==1);
    write_file(other,"bootstrap-incomplete.state",marker);
    write_file(other,"config.ini","config-constant");
    assert(nf_bootstrap_path_marker_present(other)==1);
    assert(nf_bootstrap_install_path(other,assets,2)==1);
    check(other,"data.db","db-constant");
    assert(nf_bootstrap_path_marker_present(other)==0);

    /* A fault while linking must leave a durable marker and no partial DB. */
    path(other,sizeof(other),argv[1],"fault");
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"fault")==1);
    inject_db_link_failure=1;
    assert(nf_bootstrap_install_path(other,assets,2)==-1);
    assert(nf_bootstrap_path_marker_present(other)==1);
    check(other,"config.ini","config-constant");
    path(p,sizeof(p),other,"data.db");
    assert(access(p,F_OK)!=0);
    assert(nf_bootstrap_install_path(other,assets,2)==1);
    check(other,"data.db","db-constant");
    assert(nf_bootstrap_path_marker_present(other)==0);

    /* Never overwrite a changed file during marked first-install recovery. */
    path(other,sizeof(other),argv[1],"tampered");
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"tampered")==1);
    write_file(other,"bootstrap-incomplete.state",marker);
    write_file(other,"config.ini","tampered");
    assert(nf_bootstrap_install_path(other,assets,2)==-1);
    check(other,"config.ini","tampered");

    /* Symlink-to-file and symlink-to-directory remain strict refusals. */
    path(other,sizeof(other),argv[1],"symlink-target");
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"symlink-target")==1);
    path(p,sizeof(p),other,"config.ini");
    assert(symlink("../runtime/config.ini",p)==0);
    assert(nf_bootstrap_install_path(other,assets,2)==-1);
    path(other,sizeof(other),argv[1],"symlink-directory");
    assert(symlink("runtime",other)==0);
    assert(nf_bootstrap_prepare_dir_compat(argv[1],"symlink-directory")==-1);
    /* The compatibility directory gate must reject a symlink or regular file
     * through open(O_NOFOLLOW) + fstat(), without a prior pathname check. */
    assert(nf_bootstrap_path_marker_present(other)==-1);
    path(other,sizeof(other),argv[1],"regular-instead-of-directory");
    write_file(argv[1],"regular-instead-of-directory","not a directory");
    assert(nf_bootstrap_path_marker_present(other)==-1 && errno==ENOTDIR);
    puts("PS5 absolute-path bootstrap, recovery and no-overwrite: PASS");
    return 0;
}
