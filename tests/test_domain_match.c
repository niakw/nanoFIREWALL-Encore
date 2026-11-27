#include "../src/domain_list.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    nf_domain_list list; nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"google.com")==NF_DOMAIN_OK);
    assert(nf_domain_list_add(&list,"*.github.com")==NF_DOMAIN_OK);
    assert(nf_domain_list_add(&list,"api.*.example.com")==NF_DOMAIN_OK);

    size_t i=99;
    assert(nf_domain_list_match(&list,"GOOGLE.COM.",&i)==1 && i==0);
    assert(nf_domain_list_match(&list,"raw.github.com",&i)==1 && i==1);
    assert(nf_domain_list_match(&list,"github.com",&i)==0);
    assert(nf_domain_list_match(&list,"api.eu.example.com",&i)==1 && i==2);
    assert(nf_domain_list_match(&list,"api.example.com",&i)==0);
    assert(nf_domain_list_match(&list,"bad/name",&i)==0);

    nf_domain_list_free(&list);
    puts("domain match tests: PASS");
    return 0;
}
