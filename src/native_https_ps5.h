#ifndef NF_NATIVE_HTTPS_PS5_H
#define NF_NATIVE_HTTPS_PS5_H
#include <stddef.h>
#include <stdint.h>
typedef struct { uint16_t major,minor; } nf_https_context;
int nf_https_ready(const nf_https_context *);
int nf_https_fetch(void *,const char *,char *,size_t,size_t *);
#endif
