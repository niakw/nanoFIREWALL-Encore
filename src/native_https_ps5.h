#ifndef NF_NATIVE_HTTPS_PS5_H
#define NF_NATIVE_HTTPS_PS5_H
#include <stddef.h>
#include <stdint.h>
typedef struct { uint16_t major,minor; int (*stop)(void *); void *stop_ctx; } nf_https_context;
int nf_https_ready(const nf_https_context *);
int nf_https_fetch(void *,const char *,char *,size_t,size_t *);
/* Strict fixed-length HTTPS response parser, pure and host-testable. */
int nf_https_content_length(char *,size_t,size_t *);
#endif
