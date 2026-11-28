#ifndef NF_SECURE_ZERO_H
#define NF_SECURE_ZERO_H

#include <stddef.h>

/* Volatile byte stores are used deliberately: unlike a final memset(), these
 * writes are observable side effects and cannot be removed as dead stores. */
static inline void nf_secure_zero(void *ptr,size_t size) {
    volatile unsigned char *p=(volatile unsigned char *)ptr;
    while(size--)
        *p++=0;
}

#endif
