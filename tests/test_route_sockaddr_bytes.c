#include "../src/route_sockaddr_bytes.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void test_ipv4(void){
 uint8_t full[16]={16,2,0,0,192,0,2,42};
 uint8_t out[16]={0};
 assert(nf_route_sockaddr_copy_address(full,16,4,out,4,16)==0);
 assert(memcmp(out,(uint8_t[]){192,0,2,42},4)==0);
 full[8]=1;assert(nf_route_sockaddr_copy_address(full,16,4,out,4,16)==-1);
 full[8]=0;assert(nf_route_sockaddr_copy_address(full,17,4,out,4,16)==-1);
 uint8_t compact[8]={6,2,0,0,192,0};
 assert(nf_route_sockaddr_copy_address(compact,6,4,out,4,16)==0);
 assert(memcmp(out,(uint8_t[]){192,0,0,0},4)==0);
 assert(nf_route_sockaddr_copy_address(compact,2,4,out,4,16)==0);
 assert(memcmp(out,(uint8_t[]){0,0,0,0},4)==0);
 assert(nf_route_sockaddr_copy_address(compact,1,4,out,4,16)==-1);
 uint8_t mask[16]={16,0,0,0,255,255,255};
 assert(nf_route_sockaddr_copy_address(mask,16,4,out,4,16)==0);
 assert(memcmp(out,(uint8_t[]){255,255,255,0},4)==0);
}
static void test_ipv6(void){
 uint8_t full[28]={0};full[0]=28;full[1]=28;
 full[8]=0x20;full[9]=0x01;full[10]=0x0d;full[11]=0xb8;
 uint8_t out[16]={0};
 assert(nf_route_sockaddr_copy_address(full,28,8,out,16,28)==0);
 assert(out[0]==0x20&&out[1]==0x01&&out[2]==0x0d&&out[3]==0xb8);
 full[27]=3;
 assert(nf_route_sockaddr_copy_address(full,28,8,out,16,28)==-1);
 full[27]=0;
 assert(nf_route_sockaddr_copy_address(full,24,8,out,16,28)==0);
 /* Scoped destinations are valid for non-public link-local or local
  * multicast IPv6, but cannot be treated as public deny-route owners. */
 full[8]=0xfe;full[9]=0x80;full[10]=0;full[11]=0;
 full[27]=3;
 assert(nf_route_sockaddr_copy_ipv6_destination(full,28,8,out,28)==0);
 assert(out[0]==0xfe && out[1]==0x80);
 assert(nf_route_sockaddr_copy_address(full,28,8,out,16,28)==-1);
 full[8]=0xff;full[9]=0x02;
 assert(nf_route_sockaddr_copy_ipv6_destination(full,28,8,out,28)==0);
 full[8]=0x20;full[9]=0x01;
 assert(nf_route_sockaddr_copy_ipv6_destination(full,28,8,out,28)==-1);
 full[8]=0xff;full[9]=0x0e;
 assert(nf_route_sockaddr_copy_ipv6_destination(full,28,8,out,28)==-1);
 full[27]=0;
 assert(nf_route_sockaddr_copy_ipv6_destination(full,28,8,out,28)==0);
 assert(nf_route_sockaddr_copy_address(full,29,8,out,16,28)==-1);
}
int main(void){test_ipv4();test_ipv6();puts("BSD sockaddr compact/full zero-tail: PASS");return 0;}
